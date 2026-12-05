package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/gorilla/mux"
)

// Configuration
const (
	WebAppPort     = 3000
	DefaultAPIPort = 8080
)

// getAPIHost returns the API host from environment variable or default
func getAPIHost() string {
	apiHost := os.Getenv("API_HOST")
	if apiHost == "" {
		return "localhost"
	}
	return apiHost
}

// getAPIPort returns the API port from environment variable or default
func getAPIPort() int {
	apiPortStr := os.Getenv("API_PORT")
	if apiPortStr == "" {
		return DefaultAPIPort
	}

	apiPort, err := strconv.Atoi(apiPortStr)
	if err != nil {
		return DefaultAPIPort
	}

	return apiPort
}

func main() {
	r := mux.NewRouter()

	// Serve static files
	fs := http.FileServer(http.Dir("./web/static"))
	r.PathPrefix("/static/").Handler(http.StripPrefix("/static/", fs))

	// Serve the main page
	r.HandleFunc("/", serveTemplate)

	// Proxy API requests to the API server
	r.PathPrefix("/api/").HandlerFunc(proxyAPIRequest)

	// Start server
	apiHost := getAPIHost()
	apiPort := getAPIPort()

	// only reachable from this machine unless WEBAPP_ADDR says otherwise
	addr := os.Getenv("WEBAPP_ADDR")
	if addr == "" {
		addr = fmt.Sprintf("127.0.0.1:%d", WebAppPort)
	}

	fmt.Printf("Starting HEDnsExtractor Web App on %s...\n", addr)
	fmt.Printf("API server is expected at %s:%d\n", apiHost, apiPort)
	fmt.Printf("Open your browser and navigate to http://localhost:%d\n", WebAppPort)
	log.Fatal(http.ListenAndServe(addr, r))
}

func serveTemplate(w http.ResponseWriter, r *http.Request) {
	// Get the absolute path to the template file
	cwd, _ := os.Getwd()
	templatePath := filepath.Join(cwd, "web", "templates", "index.html")

	// Serve the template
	http.ServeFile(w, r, templatePath)
}

// proxyAPIRequest forwards requests to the API server
func proxyAPIRequest(w http.ResponseWriter, r *http.Request) {
	// Get API host and port
	apiHost := getAPIHost()
	apiPort := getAPIPort()

	// Create a new URL from the raw RequestURI
	apiURL := fmt.Sprintf("http://%s:%d%s", apiHost, apiPort, r.URL.Path)

	// Create a new request
	proxyReq, err := http.NewRequest(r.Method, apiURL, r.Body)
	if err != nil {
		http.Error(w, "Error creating proxy request", http.StatusInternalServerError)
		return
	}

	// Copy headers
	for header, values := range r.Header {
		for _, value := range values {
			proxyReq.Header.Add(header, value)
		}
	}

	// The web app talks to the API with the token of the server, so the
	// browser never needs to know it
	if token := os.Getenv("HEDNS_API_TOKEN"); token != "" {
		proxyReq.Header.Set("Authorization", "Bearer "+token)
	}

	// Send the request to the API server
	client := &http.Client{}
	resp, err := client.Do(proxyReq)
	if err != nil {
		http.Error(w, "Error connecting to API server. Make sure it's running.", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Copy the response headers
	for header, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(header, value)
		}
	}

	// Set the status code
	w.WriteHeader(resp.StatusCode)

	// Copy the response body
	io.Copy(w, resp.Body)
}
