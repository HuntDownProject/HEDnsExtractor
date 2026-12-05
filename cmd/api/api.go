package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HuntDownProject/hednsextractor/utils"
	"github.com/gorilla/mux"
)

const (
	// DefaultAddr keeps the API reachable from this machine only.
	DefaultAddr = "127.0.0.1:8080"

	maxBodyBytes      = 1 << 20 // 1 MiB
	maxTargets        = 50
	maxResolveTargets = 500
	maxRegexLength    = 500

	// how deep a network may be split to get past the 1000 records limit;
	// lower than the CLI default to bound the work of a single request
	apiSplitDepth = 5
	apiDelay      = 300 // milliseconds between requests to bgp.he.net
)

var (
	// the extraction code keeps its state in package globals, so only one
	// extraction may run at a time
	extractMutex sync.Mutex

	reHostname = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$`)
)

// API response structure
type ApiResponse struct {
	Status              string      `json:"status"`
	Message             string      `json:"message,omitempty"`
	Data                interface{} `json:"data,omitempty"`
	DomainCount         int         `json:"domain_count,omitempty"`
	ResolvedDomainCount int         `json:"resolved_domain_count,omitempty"`
}

// Request structure for submitting targets
type TargetRequest struct {
	Targets  []string `json:"targets"`
	VtScore  uint64   `json:"vt_score,omitempty"`
	VtApiKey string   `json:"vt_api_key,omitempty"`
	Regex    string   `json:"regex,omitempty"`
}

// Request structure for domain history search
type DomainHistoryRequest struct {
	Regex string `json:"regex"`
}

func main() {
	addr := os.Getenv("HEDNS_API_ADDR")
	if addr == "" {
		addr = DefaultAddr
	}
	token := os.Getenv("HEDNS_API_TOKEN")

	if token == "" && !isLoopback(addr) {
		log.Printf("WARNING: listening on %s without HEDNS_API_TOKEN: anyone who can reach this address can use the API", addr)
	}

	r := mux.NewRouter()
	r.HandleFunc("/api/v1/health", healthCheckHandler).Methods("GET")

	// everything but the health check needs the token (when one is set)
	api := r.PathPrefix("/api/v1").Subrouter()
	api.Use(authMiddleware(token))

	api.HandleFunc("/extract", extractHandler).Methods("POST")

	// Domain history routes
	api.HandleFunc("/domains/history", getDomainHistoryHandler).Methods("GET")
	api.HandleFunc("/domains/search", searchDomainHistoryHandler).Methods("POST")
	api.HandleFunc("/domains/clear", clearDomainHistoryHandler).Methods("POST")

	// Resolved domains routes
	api.HandleFunc("/resolved/domains", getResolvedDomainsHandler).Methods("GET")
	api.HandleFunc("/resolved/search", searchResolvedDomainsHandler).Methods("POST")
	api.HandleFunc("/resolved/clear", clearResolvedDomainsHandler).Methods("POST")
	api.HandleFunc("/resolved/resolve", resolveDomainsHandler).Methods("POST")

	server := &http.Server{
		Addr:              addr,
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	fmt.Printf("Starting HEDnsExtractor API server on %s...\n", addr)
	log.Fatal(server.ListenAndServe())
}

// isLoopback reports whether a listen address is only reachable locally.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// authMiddleware requires "Authorization: Bearer <token>" when a token is set.
func authMiddleware(token string) mux.MiddlewareFunc {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if token != "" {
				given := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				if subtle.ConstantTimeCompare([]byte(given), []byte(token)) != 1 {
					sendErrorResponse(w, "Missing or invalid API token", http.StatusUnauthorized)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// decodeBody parses a size-limited JSON request body.
func decodeBody(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		sendErrorResponse(w, "Invalid request body", http.StatusBadRequest)
		return false
	}
	return true
}

// compileRegex validates a user supplied regex. An empty pattern gives nil.
func compileRegex(w http.ResponseWriter, pattern string) (*regexp.Regexp, bool) {
	if pattern == "" {
		return nil, true
	}
	if len(pattern) > maxRegexLength {
		sendErrorResponse(w, "Regex too long", http.StatusBadRequest)
		return nil, false
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		sendErrorResponse(w, fmt.Sprintf("Invalid regex: %s", err), http.StatusBadRequest)
		return nil, false
	}
	return re, true
}

// cleanTargets normalizes the targets and rejects anything that is not a
// hostname (or, when allowNetworks is set, an IP address or a network).
func cleanTargets(targets []string, allowNetworks bool, limit int) ([]string, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("No targets provided")
	}
	if len(targets) > limit {
		return nil, fmt.Errorf("Too many targets (max %d)", limit)
	}

	clean := make([]string, 0, len(targets))
	for _, target := range targets {
		target = strings.ToLower(strings.TrimSpace(target))
		switch {
		case allowNetworks && (utils.IsIpAddr(target) || utils.IsIpNet(target)):
		case len(target) <= 253 && reHostname.MatchString(target):
		default:
			return nil, fmt.Errorf("Invalid target: %q", target)
		}
		clean = append(clean, target)
	}
	return clean, nil
}

func sendResponse(w http.ResponseWriter, response ApiResponse) {
	response.DomainCount = utils.GlobalDomainHistory.GetDomainCount()
	response.ResolvedDomainCount = utils.GlobalResolvedDomains.GetDomainCount()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("Error writing response: %s", err)
	}
}

// Helper function to send error responses
func sendErrorResponse(w http.ResponseWriter, message string, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(ApiResponse{Status: "error", Message: message})
}

// Health check endpoint
func healthCheckHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ApiResponse{Status: "success", Message: "HEDnsExtractor API is running"})
}

// resetState clears the globals an extraction works on.
func resetState() {
	utils.Hosts = []string{}
	utils.Networks = []string{}
	utils.Domains = []string{}
	utils.ClearResults()

	utils.OptionCmd.Vtscore = false
	utils.OptionCmd.VtApiKey = ""
	utils.OptionCmd.VtscoreValue = "0"
}

// Main extraction endpoint
func extractHandler(w http.ResponseWriter, r *http.Request) {
	var request TargetRequest
	if !decodeBody(w, r, &request) {
		return
	}

	targets, err := cleanTargets(request.Targets, true, maxTargets)
	if err != nil {
		sendErrorResponse(w, err.Error(), http.StatusBadRequest)
		return
	}

	re, ok := compileRegex(w, request.Regex)
	if !ok {
		return
	}

	// one extraction at a time: nothing of a request leaks into another one
	extractMutex.Lock()
	defer extractMutex.Unlock()
	resetState()
	defer resetState()

	utils.OptionCmd.Silent = true
	utils.OptionCmd.Timeout = 10
	utils.OptionCmd.SplitDepth = apiSplitDepth
	utils.OptionCmd.Delay = apiDelay

	useVt := request.VtApiKey != ""
	if useVt {
		utils.OptionCmd.Vtscore = true
		utils.OptionCmd.VtApiKey = request.VtApiKey
		utils.OptionCmd.VtscoreValue = strconv.FormatUint(request.VtScore, 10)
	}

	for _, target := range targets {
		utils.IdentifyTarget(target)
	}

	hurricane := utils.Hurricane{}
	if err := hurricane.RunCrawler(); err != nil {
		log.Printf("Error running crawler: %s", err)
		sendErrorResponse(w, "Error running crawler", http.StatusInternalServerError)
		return
	}

	results := make(map[string]utils.Result)
	for domain, result := range utils.GetAllResults() {
		if re != nil && !re.MatchString(result.Domain) && !re.MatchString(result.PTR) {
			continue
		}

		if useVt {
			virustotal := utils.Virustotal{}
			result.VtScore = virustotal.GetVtReport(result.Domain)
			if result.VtScore < request.VtScore {
				continue
			}
		}

		utils.GlobalDomainHistory.AddDomain(result.Domain, result.IPAddr, result.PTR, result.VtScore)
		results[domain] = result
	}

	// Probing every hostname found with httpx is active scanning, so it only
	// happens when the operator of the server asked for it.
	if os.Getenv("HEDNS_AUTO_RESOLVE") == "1" {
		domainList := make([]string, 0, len(results))
		for domain := range results {
			if len(domainList) == maxResolveTargets {
				break
			}
			domainList = append(domainList, domain)
		}
		go func() {
			if err := utils.GlobalResolvedDomains.ResolveDomains(domainList); err != nil {
				log.Printf("Error resolving domains: %s", err)
			}
		}()
	}

	sendResponse(w, ApiResponse{Status: "success", Data: results})
}

// Get all domains in history
func getDomainHistoryHandler(w http.ResponseWriter, r *http.Request) {
	sendResponse(w, ApiResponse{Status: "success", Data: utils.GlobalDomainHistory.GetDomains()})
}

// Search domains in history using regex
func searchDomainHistoryHandler(w http.ResponseWriter, r *http.Request) {
	var request DomainHistoryRequest
	if !decodeBody(w, r, &request) {
		return
	}
	if _, ok := compileRegex(w, request.Regex); !ok {
		return
	}

	sendResponse(w, ApiResponse{Status: "success", Data: utils.GlobalDomainHistory.SearchDomains(request.Regex)})
}

// Clear domain history
func clearDomainHistoryHandler(w http.ResponseWriter, r *http.Request) {
	utils.GlobalDomainHistory.ClearHistory()
	sendResponse(w, ApiResponse{Status: "success", Message: "Domain history cleared"})
}

// Get all resolved domains
func getResolvedDomainsHandler(w http.ResponseWriter, r *http.Request) {
	sendResponse(w, ApiResponse{Status: "success", Data: utils.GlobalResolvedDomains.GetDomains()})
}

// Search resolved domains using regex
func searchResolvedDomainsHandler(w http.ResponseWriter, r *http.Request) {
	var request DomainHistoryRequest
	if !decodeBody(w, r, &request) {
		return
	}
	if _, ok := compileRegex(w, request.Regex); !ok {
		return
	}

	sendResponse(w, ApiResponse{Status: "success", Data: utils.GlobalResolvedDomains.SearchDomains(request.Regex)})
}

// Clear resolved domains history
func clearResolvedDomainsHandler(w http.ResponseWriter, r *http.Request) {
	utils.GlobalResolvedDomains.ClearHistory()
	sendResponse(w, ApiResponse{Status: "success", Message: "Resolved domains history cleared"})
}

// Resolve domains using httpx
func resolveDomainsHandler(w http.ResponseWriter, r *http.Request) {
	var request TargetRequest
	if !decodeBody(w, r, &request) {
		return
	}

	targets, err := cleanTargets(request.Targets, false, maxResolveTargets)
	if err != nil {
		sendErrorResponse(w, err.Error(), http.StatusBadRequest)
		return
	}

	if err := utils.GlobalResolvedDomains.ResolveDomains(targets); err != nil {
		log.Printf("Error resolving domains: %s", err)
		sendErrorResponse(w, "Error resolving domains", http.StatusInternalServerError)
		return
	}

	sendResponse(w, ApiResponse{Status: "success", Data: utils.GlobalResolvedDomains.GetDomains()})
}
