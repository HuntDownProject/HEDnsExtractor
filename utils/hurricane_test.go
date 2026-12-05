package utils

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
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
