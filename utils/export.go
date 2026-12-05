package utils

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

const sourceBase = "https://bgp.he.net/net/"

// AddEvidence stamps every finding with when it was collected and the page
// it was read from, so that a result can be traced back and checked.
func AddEvidence(findings []Finding, collectedAt string) {
	for i := range findings {
		findings[i].CollectedAt = collectedAt
		findings[i].SourceURL = sourceBase + findings[i].Network + "#_dnsrecords"
	}
}

// Defang rewrites a hostname, IP address or URL so that it cannot be clicked
// or resolved by accident when pasted into a report, a ticket or a chat.
func Defang(s string) string {
	s = strings.Replace(s, "https://", "hxxps://", 1)
	s = strings.Replace(s, "http://", "hxxp://", 1)
	return strings.ReplaceAll(s, ".", "[.]")
}

// DefangFindings returns a copy of the findings with every network
// identifier defanged. Use it for the JSON and CSV outputs only: the report
// and the list derive data from the hostnames and are defanged as text.
func DefangFindings(findings []Finding) []Finding {
	out := make([]Finding, len(findings))
	for i, f := range findings {
		f.Host, f.Apex, f.PTR = Defang(f.Host), Defang(f.Apex), Defang(f.PTR)
		f.IP, f.Network, f.SourceURL = Defang(f.IP), Defang(f.Network), Defang(f.SourceURL)
		out[i] = f
	}
	return out
}

// DefangWriter defangs everything written through it.
type DefangWriter struct{ W io.Writer }

func (d DefangWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(d.W, Defang(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ---------------------------------------------------------------- ECS

var severityNumber = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

// reverseName returns the in-addr.arpa / ip6.arpa name of an IP address.
func reverseName(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if addr.Is4() {
		o := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", o[3], o[2], o[1], o[0])
	}
	raw := addr.As16()
	var b strings.Builder
	for i := len(raw) - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "%x.%x.", raw[i]&0x0f, raw[i]>>4)
	}
	return b.String() + "ip6.arpa"
}

// RenderECS writes one Elastic Common Schema document per finding (JSON
// Lines), ready for Elasticsearch, Splunk or any pipeline that speaks ECS.
func RenderECS(w io.Writer, findings []Finding) error {
	enc := json.NewEncoder(w)
	for _, f := range findings {
		tld := TLD(f.Host)
		question := map[string]interface{}{
			"name":              f.Host,
			"type":              "A",
			"registered_domain": f.Apex,
			"top_level_domain":  tld,
		}
		if sub := strings.TrimSuffix(strings.TrimSuffix(f.Host, f.Apex), "."); sub != "" {
			question["subdomain"] = sub
		}
		dns := map[string]interface{}{"question": question}
		if f.Source == SourcePTR {
			question["name"] = reverseName(f.IP)
			question["type"] = "PTR"
			delete(question, "registered_domain")
			delete(question, "top_level_domain")
			delete(question, "subdomain")
			dns["answers"] = []map[string]string{{"type": "PTR", "data": f.Host}}
		} else {
			dns["answers"] = []map[string]string{{"type": "A", "data": f.IP}}
			dns["resolved_ip"] = []string{f.IP}
		}

		hosts := []string{f.Host}
		for _, ptr := range strings.Split(f.PTR, ",") {
			if ptr != "" && !Contains(hosts, ptr) {
				hosts = append(hosts, ptr)
			}
		}

		event := map[string]interface{}{
			"kind":      "enrichment",
			"category":  []string{"network"},
			"type":      []string{"info"},
			"module":    "hednsextractor",
			"dataset":   "hednsextractor.dns",
			"provider":  "bgp.he.net",
			"reference": f.SourceURL,
		}
		custom := map[string]interface{}{
			"source":      f.Source,
			"network":     f.Network,
			"apex":        f.Apex,
			"generic_ptr": f.GenericPTR,
		}
		if f.PTR != "" {
			custom["ptr"] = f.PTR
		}
		if f.FirstSeen != "" {
			custom["first_seen"] = f.FirstSeen
			custom["new"] = f.New
		}
		if f.VtScore != nil {
			custom["vt_score"] = *f.VtScore
		}

		doc := map[string]interface{}{
			"@timestamp":     f.CollectedAt,
			"ecs":            map[string]string{"version": "8.11.0"},
			"event":          event,
			"dns":            dns,
			"related":        map[string]interface{}{"ip": []string{f.IP}, "hosts": hosts},
			"observer":       map[string]string{"product": "HEDnsExtractor", "vendor": "HuntDownProject", "type": "dns", "version": version},
			"hednsextractor": custom,
		}
		if f.TemplateID != "" {
			event["kind"] = "alert"
			event["severity"] = severityNumber[f.Severity]
			doc["rule"] = map[string]string{"id": f.TemplateID, "name": f.Matcher, "ruleset": "hednsextractor-templates"}
			custom["severity"] = f.Severity
		}
		if err := enc.Encode(doc); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- STIX

// Namespace of the deterministic identifiers of STIX cyber-observables
// (STIX 2.1, section 2.9) and the one used for everything else emitted here.
var (
	stixObservableNS = mustUUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
	stixOwnNS        = uuid5(mustUUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8"), "https://github.com/HuntDownProject/HEDnsExtractor")
)

func mustUUID(s string) [16]byte {
	var u [16]byte
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		panic("invalid UUID " + s)
	}
	copy(u[:], raw)
	return u
}

// uuid5 is the name-based UUID of RFC 4122 (version 5, SHA-1).
func uuid5(namespace [16]byte, name string) [16]byte {
	h := sha1.New()
	h.Write(namespace[:])
	h.Write([]byte(name))
	var u [16]byte
	copy(u[:], h.Sum(nil))
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	return u
}

func uuidString(u [16]byte) string {
	x := hex.EncodeToString(u[:])
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}

// observableID is the identifier every STIX producer derives for the same
// value, so the objects merge with what a platform already knows.
func observableID(kind, value string) string {
	canonical, _ := json.Marshal(map[string]string{"value": value})
	return kind + "--" + uuidString(uuid5(stixObservableNS, string(canonical)))
}

func ownID(kind string, parts ...string) string {
	return kind + "--" + uuidString(uuid5(stixOwnNS, kind+"|"+strings.Join(parts, "|")))
}

type stixObject map[string]interface{}

// RenderSTIX writes the findings as one STIX 2.1 bundle: a domain-name and
// an IP address object per finding, the relationship between them, and an
// indicator for every hostname a template flagged.
//
// The indicators say "a template matched this name", which is a lead and
// not a confirmed detection: they are typed anomalous-activity and carry the
// template, the matcher and the severity as labels.
func RenderSTIX(w io.Writer, findings []Finding) error {
	const toolCreated = "2023-07-19T00:00:00.000Z"
	identity := ownID("identity", "hednsextractor")

	objects := []stixObject{{
		"type": "identity", "spec_version": "2.1", "id": identity,
		"created": toolCreated, "modified": toolCreated,
		"name": "HEDnsExtractor", "identity_class": "system",
		"description": "Hostnames extracted from the DNS records published by bgp.he.net.",
	}}
	seen := map[string]bool{identity: true}
	add := func(obj stixObject) {
		if id := obj["id"].(string); !seen[id] {
			seen[id] = true
			objects = append(objects, obj)
		}
	}

	collected := ""
	for _, f := range findings {
		collected = f.CollectedAt
		when := f.CollectedAt
		if f.FirstSeen != "" {
			when = f.FirstSeen
		}

		domain := observableID("domain-name", f.Host)
		add(stixObject{"type": "domain-name", "spec_version": "2.1", "id": domain, "value": f.Host})

		ipType := "ipv4-addr"
		if addr, err := netip.ParseAddr(f.IP); err == nil && addr.Is6() {
			ipType = "ipv6-addr"
		}
		ip := observableID(ipType, f.IP)
		add(stixObject{"type": ipType, "spec_version": "2.1", "id": ip, "value": f.IP})

		rel := stixObject{
			"type": "relationship", "spec_version": "2.1",
			"created": when, "modified": when, "created_by_ref": identity,
			"external_references": []map[string]string{{"source_name": "bgp.he.net", "url": f.SourceURL}},
		}
		if f.Source == SourcePTR {
			rel["id"] = ownID("relationship", "ptr", f.IP, f.Host)
			rel["relationship_type"] = "related-to"
			rel["source_ref"], rel["target_ref"] = ip, domain
			rel["description"] = "PTR record: the reverse name of the address."
		} else {
			rel["id"] = ownID("relationship", "a", f.Host, f.IP)
			rel["relationship_type"] = "resolves-to"
			rel["source_ref"], rel["target_ref"] = domain, ip
			rel["description"] = "A record: the hostname resolves to the address."
		}
		add(rel)

		if f.TemplateID == "" {
			continue
		}
		labels := []string{"template:" + f.TemplateID, "severity:" + f.Severity}
		for _, m := range strings.Split(f.Matcher, ",") {
			if m != "" {
				labels = append(labels, "matcher:"+m)
			}
		}
		indicator := ownID("indicator", f.TemplateID, f.Host)
		add(stixObject{
			"type": "indicator", "spec_version": "2.1", "id": indicator,
			"created": when, "modified": when, "created_by_ref": identity,
			"name":                fmt.Sprintf("%s flagged by %s", f.Host, f.TemplateID),
			"description":         fmt.Sprintf("The hostname matched the HEDnsExtractor template %q (%s) on %s. This is a name-based lead and has not been verified.", f.TemplateID, f.Matcher, f.IP),
			"indicator_types":     []string{"anomalous-activity"},
			"pattern":             fmt.Sprintf("[domain-name:value = '%s']", strings.ReplaceAll(f.Host, "'", "\\'")),
			"pattern_type":        "stix",
			"valid_from":          when,
			"labels":              labels,
			"external_references": []map[string]string{{"source_name": "bgp.he.net", "url": f.SourceURL}},
		})
		add(stixObject{
			"type": "relationship", "spec_version": "2.1", "id": ownID("relationship", "based-on", indicator, domain),
			"created": when, "modified": when, "created_by_ref": identity,
			"relationship_type": "based-on", "source_ref": indicator, "target_ref": domain,
		})
	}

	bundle := map[string]interface{}{
		"type":    "bundle",
		"id":      ownID("bundle", collected, fmt.Sprint(len(objects))),
		"objects": objects,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bundle)
}
