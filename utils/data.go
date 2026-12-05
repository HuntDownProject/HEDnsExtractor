package utils

import (
	"net/netip"
	"path/filepath"
	"sort"
	"sync"

	folderutil "github.com/projectdiscovery/utils/folder"
)

// Result is the legacy flat view (one entry per hostname) used by the API server.
type Result struct {
	IPAddr  string
	PTR     string
	Domain  string
	VtScore uint64
}

// Record is one row of the "DNS Records" tab of bgp.he.net: an IP address,
// its reverse DNS names (PTR) and the hostnames that resolve to it (A).
type Record struct {
	IP      string
	Network string
	PTRs    []string
	Domains []string
}

var (
	configDir             = folderutil.AppConfigDirOrDefault(".", "hednsextractor")
	DefaultConfigLocation = filepath.Join(configDir, "config.yaml")

	Hosts    []string
	Networks []string
	Domains  []string

	// Mutex to protect access to the Results map and the records
	ResultsMutex sync.RWMutex
)

var Results = make(map[string]Result)

var records = make(map[string]*Record)

// AddRecord stores (or merges) a row keyed by IP address. It also feeds the
// legacy Results map so existing consumers keep working.
func AddRecord(network, ip string, ptrs, domains []string) {
	ResultsMutex.Lock()
	defer ResultsMutex.Unlock()

	rec, ok := records[ip]
	if !ok {
		rec = &Record{IP: ip, Network: network}
		records[ip] = rec
	} else if moreSpecific(network, rec.Network) {
		rec.Network = network
	}
	rec.PTRs = mergeUnique(rec.PTRs, ptrs)
	rec.Domains = mergeUnique(rec.Domains, domains)

	ptr := ""
	if len(rec.PTRs) > 0 {
		ptr = rec.PTRs[0]
	}
	for _, d := range domains {
		Results[d] = Result{IPAddr: ip, PTR: ptr, Domain: d}
	}
	for _, p := range ptrs {
		if _, exists := Results[p]; !exists && !IsGenericPTR(p, ip) {
			Results[p] = Result{IPAddr: ip, PTR: p, Domain: p}
		}
	}
}

// GetRecords returns a copy of all records sorted by IP address.
func GetRecords() []Record {
	ResultsMutex.RLock()
	defer ResultsMutex.RUnlock()

	out := make([]Record, 0, len(records))
	for _, r := range records {
		c := *r
		c.PTRs = append([]string(nil), r.PTRs...)
		c.Domains = append([]string(nil), r.Domains...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i].IP, out[j].IP) })
	return out
}

func ipLess(a, b string) bool {
	ia, errA := netip.ParseAddr(a)
	ib, errB := netip.ParseAddr(b)
	if errA != nil || errB != nil {
		return a < b
	}
	return ia.Less(ib)
}

// moreSpecific reports whether network a has a longer prefix than network b.
func moreSpecific(a, b string) bool {
	pa, errA := netip.ParsePrefix(a)
	pb, errB := netip.ParsePrefix(b)
	if errA != nil || errB != nil {
		return false
	}
	return pa.Bits() > pb.Bits()
}

func mergeUnique(dst, src []string) []string {
	for _, s := range src {
		if s != "" && !Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

// AddResult safely adds a result to the Results map
func AddResult(domain string, result Result) {
	ResultsMutex.Lock()
	defer ResultsMutex.Unlock()
	Results[domain] = result
}

// GetResult safely gets a result from the Results map
func GetResult(domain string) (Result, bool) {
	ResultsMutex.RLock()
	defer ResultsMutex.RUnlock()
	result, ok := Results[domain]
	return result, ok
}

// GetAllResults safely gets all results from the Results map
func GetAllResults() map[string]Result {
	ResultsMutex.RLock()
	defer ResultsMutex.RUnlock()

	// Create a copy of the map to avoid race conditions
	resultsCopy := make(map[string]Result, len(Results))
	for k, v := range Results {
		resultsCopy[k] = v
	}

	return resultsCopy
}

// ClearResults safely clears the Results map and the records
func ClearResults() {
	ResultsMutex.Lock()
	defer ResultsMutex.Unlock()
	Results = make(map[string]Result)
	records = make(map[string]*Record)
}
