package utils

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/corpix/uarand"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/retryablehttp-go"
)

// CustomTransport struct that embeds http.RoundTripper
type CustomTransport struct {
	Transport http.RoundTripper
	UserAgent string
}

// RoundTrip method to add the custom User-Agent header
func (c *CustomTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", c.UserAgent)
	return c.Transport.RoundTrip(req)
}

type Hurricane struct {
}

const urlBase = "https://bgp.he.net/"

// MaxRecordsPerPage is the number of rows bgp.he.net returns at most in the
// "DNS Records" tab of a network. A page with this many rows is truncated.
const MaxRecordsPerPage = 1000

var (
	reNetwork = regexp.MustCompile(`(?m)href="/net/([^"]+)"`)

	// CrawlErrors counts the requests to bgp.he.net that failed in this run.
	// When it is not zero the results are incomplete.
	CrawlErrors int

	httpClient   *retryablehttp.Client
	clientOnce   sync.Once
	requestMutex sync.Mutex
	lastRequest  time.Time
)

func (h *Hurricane) RunCrawler() error {
	// Process domains
	for _, domain := range Domains {
		gologger.Verbose().Msgf("Identifying networks for domain: %s", domain)
		if err := h.ExtractDomain(domain); err != nil {
			gologger.Error().Msgf("Error processing domain %s: %s", domain, err)
			CrawlErrors++
			continue
		}
	}

	// Process hosts (IP addresses)
	for _, host := range Hosts {
		gologger.Verbose().Msgf("Identifying networks for IP: %s", host)
		if err := h.ExtractNetwork(host); err != nil {
			gologger.Error().Msgf("Error processing IP %s: %s", host, err)
			CrawlErrors++
			continue
		}
	}

	// Process networks to extract domains
	if !OptionCmd.Onlynetworks {
		for _, network := range Networks {
			gologger.Verbose().Msgf("Identifying domains for network: %s", network)
			if err := h.ExtractDomains(network); err != nil {
				gologger.Error().Msgf("Error processing network %s: %s", network, err)
				CrawlErrors++
				continue
			}
		}
	}

	return nil
}

func (h *Hurricane) client() *retryablehttp.Client {
	clientOnce.Do(func() {
		httpClient = retryablehttp.NewClient(retryablehttp.DefaultOptionsSpraying)
		httpClient.HTTPClient.Transport = &CustomTransport{
			Transport: http.DefaultTransport,
			UserAgent: uarand.GetRandom(),
		}
	})
	httpClient.HTTPClient.Timeout = time.Duration(OptionCmd.Timeout) * time.Second
	return httpClient
}

// Request fetches a page from bgp.he.net and returns its body.
func (h *Hurricane) Request(url string) (string, error) {
	requestMutex.Lock()
	defer requestMutex.Unlock()

	// be polite with the server: space out consecutive requests
	if delay := time.Duration(OptionCmd.Delay) * time.Millisecond; delay > 0 && !lastRequest.IsZero() {
		if wait := delay - time.Since(lastRequest); wait > 0 {
			time.Sleep(wait)
		}
	}
	defer func() { lastRequest = time.Now() }()

	resp, err := h.client().Get(url)
	if err != nil {
		return "", fmt.Errorf("could not get the response from the server: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("could not read the response from the server: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected HTTP status %d for %s", resp.StatusCode, url)
	}

	return string(body), nil
}

func (h *Hurricane) addNetworks(origin, html string) {
	for _, match := range reNetwork.FindAllStringSubmatch(html, -1) {
		if !Contains(Networks, match[1]) {
			if !OptionCmd.Onlydomains {
				gologger.Info().Msgf("[%s] network: %s", origin, match[1])
			}
			Networks = append(Networks, match[1])
		}
	}
}

// ExtractDomain finds the networks that host a domain.
func (h *Hurricane) ExtractDomain(domain string) error {
	if domain == "" {
		return nil
	}

	html, err := h.Request(urlBase + "dns/" + domain)
	if err != nil {
		return err
	}
	h.addNetworks(domain, html)
	return nil
}

// ExtractNetwork finds the networks that contain an IP address.
func (h *Hurricane) ExtractNetwork(ip string) error {
	if ip == "" {
		return nil
	}

	html, err := h.Request(urlBase + "ip/" + ip)
	if err != nil {
		return err
	}
	h.addNetworks(ip, html)
	return nil
}

// ExtractDomains collects every DNS record (PTR and A) of a network.
//
// bgp.he.net shows at most MaxRecordsPerPage rows per network, so whenever a
// page comes back full the network is split in two halves that are queried
// on their own, recursively, up to OptionCmd.SplitDepth levels.
func (h *Hurricane) ExtractDomains(ipRange string) error {
	if ipRange == "" {
		return nil
	}
	return h.extractDomains(ipRange, ipRange, 0)
}

func (h *Hurricane) extractDomains(root, ipRange string, depth int) error {
	html, err := h.Request(urlBase + "net/" + ipRange)
	if err != nil {
		return err
	}

	rows, err := h.ParseHTML(strings.NewReader(html), root)
	if err != nil {
		return err
	}
	gologger.Verbose().Msgf("[%s] %d records", ipRange, rows)

	if rows < MaxRecordsPerPage {
		return nil
	}

	halves := SplitNetwork(ipRange)
	if halves == nil || depth >= OptionCmd.SplitDepth {
		gologger.Warning().Msgf("[%s] hit the %d records limit of bgp.he.net, results are incomplete (raise -split-depth to go deeper)", ipRange, MaxRecordsPerPage)
		return nil
	}

	if depth == 0 {
		gologger.Info().Msgf("[%s] more than %d records, splitting the network to get them all", ipRange, MaxRecordsPerPage)
	}
	for _, half := range halves {
		if err := h.extractDomains(root, half, depth+1); err != nil {
			gologger.Error().Msgf("Error processing network %s: %s", half, err)
			CrawlErrors++
		}
	}
	return nil
}

// SplitNetwork divides a CIDR into its two halves. It returns nil when the
// network cannot be split.
func SplitNetwork(cidr string) []string {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil
	}
	prefix = prefix.Masked()
	bits := prefix.Bits() + 1
	if bits > prefix.Addr().BitLen() {
		return nil
	}

	// second half: set the first host bit
	raw := prefix.Addr().AsSlice()
	raw[(bits-1)/8] |= 1 << (7 - (bits-1)%8)
	upper, _ := netip.AddrFromSlice(raw)

	return []string{
		netip.PrefixFrom(prefix.Addr(), bits).String(),
		netip.PrefixFrom(upper, bits).String(),
	}
}

// ParseHTML reads the "DNS Records" table (IP | PTR | A) of a network page,
// stores every row and returns how many rows the table had.
func (h *Hurricane) ParseHTML(body io.Reader, network string) (int, error) {
	doc, err := goquery.NewDocumentFromReader(body)
	if err != nil {
		return 0, err
	}

	rows := 0
	doc.Find("#dnsrecords tr").Each(func(_ int, tr *goquery.Selection) {
		tds := tr.Find("td")
		if tds.Length() < 3 {
			return
		}
		ip := strings.TrimSpace(tds.Eq(0).Text())
		if ip == "" {
			return
		}
		rows++
		AddRecord(network, ip, cellHosts(tds.Eq(1)), cellHosts(tds.Eq(2)))
	})

	return rows, nil
}

// cellHosts returns the hostnames of a table cell: one per link, or the comma
// separated text when the cell has no links.
func cellHosts(td *goquery.Selection) []string {
	var hosts []string
	add := func(s string) {
		if strings.TrimSpace(s) == "" {
			return
		}
		host, ok := CleanHost(s)
		if !ok {
			gologger.Verbose().Msgf("ignoring malformed name: %s", strings.TrimSpace(s))
			return
		}
		if !Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}

	links := td.Find("a")
	if links.Length() > 0 {
		links.Each(func(_ int, a *goquery.Selection) { add(a.Text()) })
		return hosts
	}
	for _, part := range strings.Split(td.Text(), ",") {
		add(part)
	}
	return hosts
}
