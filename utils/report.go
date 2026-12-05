package utils

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	SourceA   = "A"
	SourcePTR = "PTR"
)

// Finding is one hostname seen on one IP address, with enough context to
// pivot on it: where it came from, who it belongs to and where it lives.
type Finding struct {
	Host       string  `json:"host"`
	Apex       string  `json:"apex"`
	Source     string  `json:"source"`
	IP         string  `json:"ip"`
	PTR        string  `json:"ptr,omitempty"`
	Network    string  `json:"network"`
	GenericPTR bool    `json:"generic_ptr,omitempty"`
	VtScore    *uint64 `json:"vt_score,omitempty"`

	// set when the finding comes from a template (see ApplyTemplates)
	TemplateID string `json:"template_id,omitempty"`
	Matcher    string `json:"matcher,omitempty"`
	Severity   string `json:"severity,omitempty"`

	// set when a state file is in use (see State)
	FirstSeen string `json:"first_seen,omitempty"`
	New       bool   `json:"new,omitempty"`

	// evidence: when the record was collected and where it can be checked
	CollectedAt string `json:"collected_at,omitempty"`
	SourceURL   string `json:"source_url,omitempty"`
}

// BuildFindings flattens the records into findings, keeping only the wanted
// source ("a", "ptr" or "all") and the hostnames matching re (when not nil).
func BuildFindings(records []Record, source string, re *regexp.Regexp) []Finding {
	var findings []Finding
	keep := func(host string) bool { return re == nil || re.MatchString(host) }

	for _, rec := range records {
		ptr := strings.Join(rec.PTRs, ",")
		if source != "ptr" {
			for _, d := range rec.Domains {
				if keep(d) {
					findings = append(findings, Finding{Host: d, Apex: Apex(d), Source: SourceA, IP: rec.IP, PTR: ptr, Network: rec.Network})
				}
			}
		}
		if source != "a" {
			for _, p := range rec.PTRs {
				if keep(p) {
					findings = append(findings, Finding{Host: p, Apex: Apex(p), Source: SourcePTR, IP: rec.IP, PTR: p, Network: rec.Network, GenericPTR: IsGenericPTR(p, rec.IP)})
				}
			}
		}
	}
	return findings
}

// HostList returns the unique hostnames of the findings, grouped by
// registrable domain. Auto-generated PTR names are replaced by their
// registrable domain unless allPTR is set.
func HostList(findings []Finding, allPTR bool) []string {
	seen := map[string]bool{}
	var hosts []string
	for _, f := range findings {
		host := f.Host
		if f.GenericPTR && !allPTR {
			host = f.Apex
		}
		if !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
		}
	}
	sortHosts(hosts)
	return hosts
}

// sortHosts orders hostnames by registrable domain, then by name, so that
// siblings (and look-alikes of the same brand) end up next to each other.
func sortHosts(hosts []string) {
	sort.Slice(hosts, func(i, j int) bool {
		ai, aj := Apex(hosts[i]), Apex(hosts[j])
		if ai != aj {
			return ai < aj
		}
		return hosts[i] < hosts[j]
	})
}

// RenderList writes one hostname per line, ready to pipe into other tools.
func RenderList(w io.Writer, findings []Finding, allPTR bool) {
	for _, host := range HostList(findings, allPTR) {
		fmt.Fprintln(w, host)
	}
}

// RenderJSON writes one JSON object per finding (JSON Lines).
func RenderJSON(w io.Writer, findings []Finding) error {
	enc := json.NewEncoder(w)
	for _, f := range findings {
		if err := enc.Encode(f); err != nil {
			return err
		}
	}
	return nil
}

// RenderCSV writes the findings as CSV with a header line.
func RenderCSV(w io.Writer, findings []Finding) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"host", "apex", "source", "ip", "ptr", "network", "generic_ptr", "vt_score", "template_id", "matcher", "severity", "first_seen", "new", "collected_at", "source_url"})
	for _, f := range findings {
		score := ""
		if f.VtScore != nil {
			score = strconv.FormatUint(*f.VtScore, 10)
		}
		_ = cw.Write([]string{f.Host, f.Apex, f.Source, f.IP, f.PTR, f.Network, strconv.FormatBool(f.GenericPTR), score, f.TemplateID, f.Matcher, f.Severity, f.FirstSeen, strconv.FormatBool(f.New), f.CollectedAt, f.SourceURL})
	}
	cw.Flush()
	return cw.Error()
}

// RenderReport writes the human view: findings grouped by network and IP,
// followed by the summary.
func RenderReport(w io.Writer, findings []Finding, allPTR bool) {
	type ipGroup struct {
		ip      string
		ptrs    []Finding
		domains []Finding
	}

	var networks []string
	byNetwork := map[string][]*ipGroup{}
	byIP := map[string]*ipGroup{}
	for _, f := range findings {
		g, ok := byIP[f.IP]
		if !ok {
			g = &ipGroup{ip: f.IP}
			byIP[f.IP] = g
			if _, seen := byNetwork[f.Network]; !seen {
				networks = append(networks, f.Network)
			}
			byNetwork[f.Network] = append(byNetwork[f.Network], g)
		}
		if f.Source == SourcePTR {
			g.ptrs = append(g.ptrs, f)
		} else {
			g.domains = append(g.domains, f)
		}
	}

	for _, g := range byIP {
		g.ptrs = mergeByHost(g.ptrs)
		g.domains = mergeByHost(g.domains)
	}

	for _, network := range networks {
		groups := byNetwork[network]
		fmt.Fprintf(w, "\n== %s (%d IPs with DNS records)\n", network, len(groups))

		hidden := 0
		hiddenApex := map[string]int{}
		for _, g := range groups {
			var ptrLabels []string
			interesting := len(g.domains) > 0
			for _, p := range g.ptrs {
				if p.GenericPTR {
					ptrLabels = append(ptrLabels, p.Host+" (auto)"+labels(p))
				} else {
					ptrLabels = append(ptrLabels, p.Host+labels(p))
					interesting = true
				}
				if p.TemplateID != "" {
					interesting = true
				}
			}

			if !interesting && !allPTR {
				hidden++
				for _, p := range g.ptrs {
					hiddenApex[p.Apex]++
				}
				continue
			}

			line := g.ip
			if len(ptrLabels) > 0 {
				line += "  PTR " + strings.Join(ptrLabels, ", ")
			}
			if len(g.domains) > 1 {
				line += fmt.Sprintf("  [%d domains]", len(g.domains))
			}
			fmt.Fprintln(w, "\n"+line)

			sort.Slice(g.domains, func(i, j int) bool {
				if g.domains[i].Apex != g.domains[j].Apex {
					return g.domains[i].Apex < g.domains[j].Apex
				}
				return g.domains[i].Host < g.domains[j].Host
			})
			for _, d := range g.domains {
				fmt.Fprintf(w, "    %s%s%s\n", d.Host, vtLabel(d), labels(d))
			}
		}

		if hidden > 0 {
			fmt.Fprintf(w, "\n(%d IPs with only an auto-generated PTR hidden: %s; use -all-ptr to list them)\n", hidden, topLine(hiddenApex, 3))
		}
	}

	RenderSummary(w, findings)
}

// templateLabel shows which template flagged a finding, and how seriously.
func templateLabel(f Finding) string {
	if f.TemplateID == "" {
		return ""
	}
	// in the report the id already carries the severity (see mergeByHost)
	return fmt.Sprintf("  [%s]", f.TemplateID)
}

// labels are the tags shown after a hostname in the report.
func labels(f Finding) string {
	label := templateLabel(f)
	if f.New {
		label += "  [new]"
	}
	return label
}

// mergeByHost folds the findings of one IP that share a hostname (one per
// template that flagged it) into a single finding listing every template.
func mergeByHost(findings []Finding) []Finding {
	index := map[string]int{}
	var merged []Finding
	for _, f := range findings {
		if f.TemplateID != "" {
			f.TemplateID = f.Severity + ":" + f.TemplateID
		}
		i, ok := index[f.Host]
		if !ok {
			index[f.Host] = len(merged)
			merged = append(merged, f)
			continue
		}
		if f.TemplateID != "" {
			merged[i].TemplateID += ", " + f.TemplateID
		}
	}
	return merged
}

func vtLabel(f Finding) string {
	if f.VtScore == nil {
		return ""
	}
	return fmt.Sprintf("  (VT %d)", *f.VtScore)
}

// RenderSummary writes the numbers an analyst looks at first: how much was
// found, who owns the address space, and where the hostnames concentrate.
func RenderSummary(w io.Writer, findings []Finding) {
	ips := map[string]bool{}
	networks := map[string]bool{}
	aHosts := map[string]bool{}
	ptrHosts := map[string]bool{}
	genericPTR := 0
	apexHosts := map[string]map[string]bool{}
	tlds := map[string]int{}
	perIP := map[string]int{}
	ptrApex := map[string]int{}
	seenPTR := map[string]bool{}
	seenA := map[string]bool{}
	templates := map[string]int{}
	severities := map[string]int{}
	newHosts := map[string]bool{}
	tracked := false

	for _, f := range findings {
		ips[f.IP] = true
		networks[f.Network] = true

		if f.FirstSeen != "" {
			tracked = true
		}
		if f.New && !f.GenericPTR {
			newHosts[f.Host] = true
		}
		if f.TemplateID != "" {
			templates[f.TemplateID]++
			severities[f.Severity]++
		}

		// a finding flagged by several templates comes once per template
		key := f.IP + "|" + f.Host
		if f.Source == SourcePTR {
			if !seenPTR[key] {
				seenPTR[key] = true
				ptrApex[f.Apex]++
				if f.GenericPTR {
					genericPTR++
				}
			}
			if f.GenericPTR {
				continue
			}
			ptrHosts[f.Host] = true
		} else {
			if !aHosts[f.Host] {
				tlds[TLD(f.Host)]++
			}
			aHosts[f.Host] = true
			if !seenA[key] {
				seenA[key] = true
				perIP[f.IP]++
			}
		}

		if apexHosts[f.Apex] == nil {
			apexHosts[f.Apex] = map[string]bool{}
		}
		apexHosts[f.Apex][f.Host] = true
	}

	apexCount := map[string]int{}
	for apex, hosts := range apexHosts {
		if len(hosts) > 1 {
			apexCount[apex] = len(hosts)
		}
	}
	busyIPs := map[string]int{}
	for ip, n := range perIP {
		if n > 1 {
			busyIPs[ip] = n
		}
	}

	fmt.Fprintln(w, "\n== Summary")
	fmt.Fprintf(w, "  networks: %d   IPs with DNS records: %d\n", len(networks), len(ips))
	fmt.Fprintf(w, "  hostnames from A records: %d   from PTR: %d (+%d auto-generated PTRs)\n", len(aHosts), len(ptrHosts), genericPTR)
	fmt.Fprintf(w, "  registrable domains: %d\n", len(apexHosts))
	if tracked {
		fmt.Fprintf(w, "  new hostnames:     %d\n", len(newHosts))
	}
	if len(templates) > 0 {
		var bySeverity []string
		for i := len(Severities) - 1; i >= 0; i-- {
			if n := severities[Severities[i]]; n > 0 {
				bySeverity = append(bySeverity, fmt.Sprintf("%s (%d)", Severities[i], n))
			}
		}
		fmt.Fprintf(w, "  template matches:  %s\n", strings.Join(bySeverity, ", "))
		fmt.Fprintf(w, "  templates:         %s\n", topLine(templates, 8))
	}
	if len(ptrApex) > 0 {
		fmt.Fprintf(w, "  PTR owners:        %s\n", topLine(ptrApex, 5))
	}
	if len(tlds) > 0 {
		fmt.Fprintf(w, "  top TLDs (A):      %s\n", topLine(tlds, 8))
	}
	if len(busyIPs) > 0 {
		fmt.Fprintf(w, "  busiest IPs (A):   %s\n", topLine(busyIPs, 5))
	}
	if len(apexCount) > 0 {
		fmt.Fprintf(w, "  most subdomains:   %s\n", topLine(apexCount, 5))
	}
}

// topLine formats the n biggest entries of a counter as "key (count), ...".
func topLine(counter map[string]int, n int) string {
	keys := make([]string, 0, len(counter))
	for k := range counter {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if counter[keys[i]] != counter[keys[j]] {
			return counter[keys[i]] > counter[keys[j]]
		}
		return keys[i] < keys[j]
	})

	var parts []string
	for i, k := range keys {
		if i == n {
			parts = append(parts, fmt.Sprintf("+%d more", len(keys)-n))
			break
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", k, counter[k]))
	}
	return strings.Join(parts, ", ")
}
