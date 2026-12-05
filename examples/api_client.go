package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
)

// Request structure for submitting targets
type TargetRequest struct {
	Targets  []string `json:"targets"`
	VtScore  uint64   `json:"vt_score,omitempty"`
	VtApiKey string   `json:"vt_api_key,omitempty"`
	Regex    string   `json:"regex,omitempty"`
}

// API response structure
type ApiResponse struct {
	Status  string                 `json:"status"`
	Message string                 `json:"message,omitempty"`
	Data    map[string]interface{} `json:"data,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run api_client.go <domain|ip|network>")
		os.Exit(1)
	}

	// Create request payload
	request := TargetRequest{Targets: []string{os.Args[1]}}

	// Add VirusTotal API key if provided as environment variable
	vtApiKey := os.Getenv("VT_API_KEY")
	if vtApiKey != "" {
		request.VtApiKey = vtApiKey
		request.VtScore = 0 // Show all results
	}

	// Convert request to JSON
	jsonData, err := json.Marshal(request)
	if err != nil {
		fmt.Printf("Error marshaling JSON: %v\n", err)
		os.Exit(1)
	}

	// Make API request
	req, err := http.NewRequest("POST", "http://localhost:8080/api/v1/extract", bytes.NewBuffer(jsonData))
	if err != nil {
		fmt.Printf("Error creating request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")

	// Send the API token when the server requires one
	if token := os.Getenv("HEDNS_API_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Printf("Error making request: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	// Read response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Printf("Error reading response: %v\n", err)
		os.Exit(1)
	}

	// Parse response
	var apiResponse ApiResponse
	err = json.Unmarshal(body, &apiResponse)
	if err != nil {
		fmt.Printf("Error parsing response: %v\n", err)
		os.Exit(1)
	}

	// Check for error
	if apiResponse.Status == "error" {
		fmt.Printf("API Error: %s\n", apiResponse.Message)
		os.Exit(1)
	}

	// Print results
	fmt.Println("Results:")
	fmt.Println("--------")

	if len(apiResponse.Data) == 0 {
		fmt.Println("No results found.")
		return
	}

	// Pretty print the results
	prettyJSON, err := json.MarshalIndent(apiResponse.Data, "", "  ")
	if err != nil {
		fmt.Printf("Error formatting JSON: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(string(prettyJSON))
}
