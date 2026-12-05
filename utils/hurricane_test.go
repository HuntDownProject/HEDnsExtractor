package utils

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

const netPage = `<html><body>
<div id="dnsrecords"><p>Found 3 records.</p>
<table><thead><tr><th>IP</th><th>PTR</th><th>A</th></tr></thead><tbody>
<tr><td><a href="/ip/191.96.225.0">191.96.225.0</a></td><td><a href="/dns/191-96-225-0.as270353.com.br">191-96-225-0.as270353.com.br</a></td><td></td></tr>
<tr><td><a href="/ip/191.96.225.7">191.96.225.7</a></td><td><a href="/dns/191-96-225-7.as270353.com.br">191-96-225-7.as270353.com.br</a></td><td><a href="/dns/loopcine.sbs">loopcine.sbs</a>, <a href="/dns/cplayyy.fun">cplayyy.fun</a></td></tr>
<tr><td><a href="/ip/191.96.225.9">191.96.225.9</a></td><td><a href="/dns/mail.example.com.br">Mail.Example.com.br.</a></td><td></td></tr>
</tbody></table></div></body></html>`

func parseFixture(t *testing.T) []Record {
	t.Helper()
	ClearResults()
	h := Hurricane{}
	rows, err := h.ParseHTML(strings.NewReader(netPage), "191.96.225.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if rows != 3 {
		t.Fatalf("rows = %d, want 3", rows)
	}
	return GetRecords()
}

func TestParseHTMLKeepsPTROnlyRows(t *testing.T) {
	records := parseFixture(t)
	if len(records) != 3 {
		t.Fatalf("records = %d, want 3", len(records))
	}
	if got := records[0].PTRs; !reflect.DeepEqual(got, []string{"191-96-225-0.as270353.com.br"}) {
		t.Errorf("PTR-only row lost: %v", got)
	}
	if got := records[1].Domains; !reflect.DeepEqual(got, []string{"loopcine.sbs", "cplayyy.fun"}) {
		t.Errorf("A domains = %v", got)
	}
	if got := records[2].PTRs; !reflect.DeepEqual(got, []string{"mail.example.com.br"}) {
		t.Errorf("PTR not normalized: %v", got)
	}
}

func TestFindingsAndHostList(t *testing.T) {
	records := parseFixture(t)

	all := BuildFindings(records, "all", nil)
	if len(all) != 5 {
		t.Fatalf("findings = %d, want 5", len(all))
	}

	want := []string{"as270353.com.br", "cplayyy.fun", "mail.example.com.br", "loopcine.sbs"}
	if got := HostList(all, false); !reflect.DeepEqual(got, want) {
		t.Errorf("HostList = %v, want %v", got, want)
	}
	if got := HostList(all, true); len(got) != 5 {
		t.Errorf("HostList with all PTRs = %v", got)
	}
	if got := HostList(BuildFindings(records, "ptr", nil), false); !reflect.DeepEqual(got, []string{"as270353.com.br", "mail.example.com.br"}) {
		t.Errorf("PTR only = %v", got)
	}
	if got := HostList(BuildFindings(records, "a", nil), false); !reflect.DeepEqual(got, []string{"cplayyy.fun", "loopcine.sbs"}) {
		t.Errorf("A only = %v", got)
	}

	var buf bytes.Buffer
	RenderReport(&buf, all, false)
	for _, s := range []string{"191.96.225.7", "loopcine.sbs", "mail.example.com.br", "1 IPs with only an auto-generated PTR hidden"} {
		if !strings.Contains(buf.String(), s) {
			t.Errorf("report misses %q:\n%s", s, buf.String())
		}
	}
}

func TestIsGenericPTR(t *testing.T) {
	cases := []struct {
		ptr, ip string
		want    bool
	}{
		{"191-96-225-7.as270353.com.br", "191.96.225.7", true},
		{"static.7.225.96.191.clients.example.net", "191.96.225.7", true},
		{"ip-191-096-225-007.example.net", "191.96.225.7", true},
		{"host7.225.96.pool.example.net", "191.96.225.7", true},
		{"mail.example.com", "191.96.225.7", false},
		{"mail1.example.com", "1.1.1.1", false},
		{"srv7.example.com", "191.96.225.7", false},
		{"example.com", "191.96.225.7", false},
	}
	for _, c := range cases {
		if got := IsGenericPTR(c.ptr, c.ip); got != c.want {
			t.Errorf("IsGenericPTR(%q, %q) = %v, want %v", c.ptr, c.ip, got, c.want)
		}
	}
}

func TestSplitNetwork(t *testing.T) {
	cases := map[string][]string{
		"191.96.0.0/16": {"191.96.0.0/17", "191.96.128.0/17"},
		"10.0.0.0/23":   {"10.0.0.0/24", "10.0.1.0/24"},
		"10.0.0.4/31":   {"10.0.0.4/32", "10.0.0.5/32"},
		"10.0.0.4/32":   nil,
		"2001:db8::/32": {"2001:db8::/33", "2001:db8:8000::/33"},
		"not-a-network": nil,
	}
	for cidr, want := range cases {
		if got := SplitNetwork(cidr); !reflect.DeepEqual(got, want) {
			t.Errorf("SplitNetwork(%q) = %v, want %v", cidr, got, want)
		}
	}
}

func TestCleanHost(t *testing.T) {
	good := map[string]string{
		"Mail.Example.com.":                                 "mail.example.com",
		"davinci.icmc.usp.br.181.107.143.in-addr.arpa":      "davinci.icmc.usp.br",
		"jandira.lac.usp.br.0-127.162.107.143.in-addr.arpa": "jandira.lac.usp.br",
		"intranet.ptr.usp.br:8080":                          "intranet.ptr.usp.br",
		"*.example.com":                                     "example.com",
		"163.com":                                           "163.com",
		"191-96-225-7.as270353.com.br":                      "191-96-225-7.as270353.com.br",
		"xn--80ak6aa92e.com":                                "xn--80ak6aa92e.com",
		"user.github.io":                                    "user.github.io",
	}
	for in, want := range good {
		if got, ok := CleanHost(in); !ok || got != want {
			t.Errorf("CleanHost(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}

	bad := []string{
		"", "pcc110", "143-107-239-11", "143.107.96.phd", "143.107.96.poli",
		"11.239.107.143.in-addr.arpa", "com.br", "1.2.3.4", "host..example.com",
		"bad host.example.com", "-bad.example.com",
	}
	for _, in := range bad {
		if got, ok := CleanHost(in); ok {
			t.Errorf("CleanHost(%q) = %q, want it rejected", in, got)
		}
	}
}

func mustTemplate(t *testing.T, src string) *Template {
	t.Helper()
	tpl, err := ParseTemplate([]byte(src))
	if err != nil {
		t.Fatalf("template did not parse: %v", err)
	}
	return tpl
}

func TestTemplateMatchers(t *testing.T) {
	findings := []Finding{
		{Host: "login.acme-support.top", Apex: "acme-support.top", Source: SourceA, IP: "10.0.0.1", PTR: "srv1.hoster.net"},
		{Host: "www.acme.com", Apex: "acme.com", Source: SourceA, IP: "10.0.0.2"},
		{Host: "acrne.com", Apex: "acrne.com", Source: SourceA, IP: "10.0.0.1", PTR: "srv1.hoster.net"},
		{Host: "4cme.net", Apex: "4cme.net", Source: SourceA, IP: "10.0.0.3", PTR: "10-0-0-3.isp.net"},
		{Host: "blog.example.org", Apex: "example.org", Source: SourceA, IP: "10.0.0.4", PTR: "mail.example.org"},
		{Host: "vpn.example.org", Apex: "example.org", Source: SourcePTR, IP: "10.0.0.5", PTR: "vpn.example.org"},
	}

	hosts := func(tpl *Template) []string {
		var out []string
		for _, f := range ApplyTemplates(findings, []*Template{tpl}, false) {
			if f.TemplateID != tpl.ID || f.Severity != tpl.Info.Severity {
				t.Errorf("finding not tagged: %+v", f)
			}
			out = append(out, f.Host)
		}
		return out
	}
	check := func(name string, got []string, want ...string) {
		t.Helper()
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}

	check("lookalike", hosts(mustTemplate(t, `
id: brand
info: {severity: high, tags: "phishing,brand"}
matchers:
  - type: lookalike
    brands: [acme]
exclude:
  apex: [acme.com]
`)), "login.acme-support.top", "acrne.com", "4cme.net")

	check("and", hosts(mustTemplate(t, `
id: both
matchers-condition: and
matchers:
  - type: regex
    regex: ['^login\.']
  - type: tld
    values: [top]
`)), "login.acme-support.top")

	check("ptr-mismatch", hosts(mustTemplate(t, `
id: foreign
matchers:
  - type: ptr-mismatch
`)), "login.acme-support.top", "acrne.com")

	check("density", hosts(mustTemplate(t, `
id: crowded
matchers:
  - type: density
    min: 2
`)), "login.acme-support.top", "acrne.com")

	check("source and negative", hosts(mustTemplate(t, `
id: ptr-only
source: ptr
matchers:
  - type: word
    words: [mail]
    negative: true
`)), "vpn.example.org")
}

func TestTemplateValidation(t *testing.T) {
	bad := map[string]string{
		"no id":           "matchers:\n  - type: ptr-mismatch\n",
		"no matchers":     "id: x\n",
		"unknown type":    "id: x\nmatchers:\n  - type: magic\n",
		"unknown key":     "id: x\nmatcher:\n  - type: ptr-mismatch\n",
		"bad regex":       "id: x\nmatchers:\n  - type: regex\n    regex: ['(']\n",
		"bad severity":    "id: x\ninfo: {severity: urgent}\nmatchers:\n  - type: ptr-mismatch\n",
		"short brand":     "id: x\nmatchers:\n  - type: lookalike\n    brands: [ab]\n",
		"density too low": "id: x\nmatchers:\n  - type: density\n    min: 1\n",
	}
	for name, src := range bad {
		if _, err := ParseTemplate([]byte(src)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestBundledTemplates(t *testing.T) {
	templates, errs := LoadTemplates([]string{"../templates"})
	for _, err := range errs {
		t.Error(err)
	}
	if len(templates) == 0 {
		t.Fatal("no bundled templates found")
	}
	if got := SelectTemplates(templates, []string{"phishing"}, []string{"high"}); len(got) != 2 {
		t.Errorf("phishing+high: got %d templates, want 2", len(got))
	}
}

func TestStateTellsWhatIsNew(t *testing.T) {
	path := t.TempDir() + "/state.json"
	day1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	day2 := day1.Add(24 * time.Hour)

	first := []Record{{IP: "10.0.0.1", Network: "10.0.0.0/24", Domains: []string{"old.example.com"}}}
	s, err := LoadState(path, day1)
	if err != nil || s.Existed() {
		t.Fatalf("first load: %v, existed=%v", err, s.Existed())
	}
	s.Observe(first)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	second := []Record{{IP: "10.0.0.1", Network: "10.0.0.0/24", Domains: []string{"old.example.com", "new.example.com"}}}
	s, err = LoadState(path, day2)
	if err != nil || !s.Existed() || s.Previous() != "2026-12-01T10:00:00Z" {
		t.Fatalf("second load: %v, existed=%v, previous=%q", err, s.Existed(), s.Previous())
	}
	s.Observe(second)
	findings := BuildFindings(second, "all", nil)
	s.Annotate(findings)

	fresh := OnlyNew(findings)
	if len(fresh) != 1 || fresh[0].Host != "new.example.com" || fresh[0].FirstSeen != "2026-12-02T10:00:00Z" {
		t.Errorf("new findings: %+v", fresh)
	}
	for _, f := range findings {
		if f.Host == "old.example.com" && (f.New || f.FirstSeen != "2026-12-01T10:00:00Z") {
			t.Errorf("old finding not kept: %+v", f)
		}
	}
}

func TestExports(t *testing.T) {
	// RFC 4122 test vector, as given by Python's uuid.uuid5(NAMESPACE_DNS, "python.org")
	dns := mustUUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
	if got := uuidString(uuid5(dns, "python.org")); got != "886313e1-3b8a-5372-9b90-0c9aee199e5d" {
		t.Errorf("uuid5 = %s", got)
	}
	if got := reverseName("143.107.88.2"); got != "2.88.107.143.in-addr.arpa" {
		t.Errorf("reverseName = %s", got)
	}
	if got := Defang("https://login.example.com"); got != "hxxps://login[.]example[.]com" {
		t.Errorf("Defang = %s", got)
	}

	findings := []Finding{
		{Host: "login.acme.top", Apex: "acme.top", Source: SourceA, IP: "10.0.0.1", Network: "10.0.0.0/24", TemplateID: "brand", Matcher: "lookalike", Severity: "high"},
		{Host: "ns1.example.org", Apex: "example.org", Source: SourcePTR, IP: "10.0.0.2", PTR: "ns1.example.org", Network: "10.0.0.0/24"},
	}
	AddEvidence(findings, "2026-12-05T10:00:00Z")

	var buf strings.Builder
	if err := RenderSTIX(&buf, findings); err != nil {
		t.Fatal(err)
	}
	var bundle struct {
		Type    string                   `json:"type"`
		ID      string                   `json:"id"`
		Objects []map[string]interface{} `json:"objects"`
	}
	if err := json.Unmarshal([]byte(buf.String()), &bundle); err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	ids := map[string]bool{}
	for _, o := range bundle.Objects {
		count[o["type"].(string)]++
		id := o["id"].(string)
		if ids[id] || !strings.HasPrefix(id, o["type"].(string)+"--") {
			t.Errorf("bad or repeated id %s", id)
		}
		ids[id] = true
	}
	for _, o := range bundle.Objects {
		if o["type"] == "relationship" && (!ids[o["source_ref"].(string)] || !ids[o["target_ref"].(string)]) {
			t.Errorf("relationship points outside the bundle: %v", o)
		}
	}
	want := map[string]int{"identity": 1, "domain-name": 2, "ipv4-addr": 2, "relationship": 3, "indicator": 1}
	for kind, n := range want {
		if count[kind] != n {
			t.Errorf("%s: got %d, want %d (all: %v)", kind, count[kind], n, count)
		}
	}

	buf.Reset()
	if err := RenderECS(&buf, findings); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("ECS: got %d documents", len(lines))
	}
	var doc map[string]map[string]interface{}
	_ = json.Unmarshal([]byte(lines[0]), &struct{}{})
	if err := json.Unmarshal([]byte(strings.Replace(lines[0], `"@timestamp":"2026-12-05T10:00:00Z",`, "", 1)), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["event"]["kind"] != "alert" || doc["rule"]["id"] != "brand" || doc["event"]["severity"].(float64) != 4 {
		t.Errorf("ECS alert document: %v", lines[0])
	}
	if !strings.Contains(lines[1], `"name":"2.0.0.10.in-addr.arpa"`) || !strings.Contains(lines[1], `"kind":"enrichment"`) {
		t.Errorf("ECS PTR document: %v", lines[1])
	}
}
