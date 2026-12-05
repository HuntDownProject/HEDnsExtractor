package utils

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ResolvedDomain represents a domain resolved by httpx
type ResolvedDomain struct {
	Domain    string    `json:"domain"`
	IP        string    `json:"ip"`
	Title     string    `json:"title"`
	Location  string    `json:"location"`
	Timestamp time.Time `json:"timestamp"`
}

// ResolvedDomains stores the history of all resolved domains
type ResolvedDomains struct {
	Entries []ResolvedDomain `json:"entries"`
	mutex   sync.RWMutex
}

// Global resolved domains instance
var GlobalResolvedDomains = &ResolvedDomains{
	Entries: []ResolvedDomain{},
}

// AddDomain adds a resolved domain to the history
func (rd *ResolvedDomains) AddDomain(domain, ip, title, location string) {
	rd.mutex.Lock()
	defer rd.mutex.Unlock()

	// Check if domain already exists
	for i, entry := range rd.Entries {
		if entry.Domain == domain {
			// Update existing entry
			rd.Entries[i].IP = ip
			rd.Entries[i].Title = title
			rd.Entries[i].Location = location
			rd.Entries[i].Timestamp = time.Now()
			return
		}
	}

	// Add new entry
	rd.Entries = append(rd.Entries, ResolvedDomain{
		Domain:    domain,
		IP:        ip,
		Title:     title,
		Location:  location,
		Timestamp: time.Now(),
	})
}

// GetDomains returns all resolved domains
func (rd *ResolvedDomains) GetDomains() []ResolvedDomain {
	rd.mutex.RLock()
	defer rd.mutex.RUnlock()

	// Return a copy to avoid race conditions
	result := make([]ResolvedDomain, len(rd.Entries))
	copy(result, rd.Entries)
	return result
}

// SearchDomains searches resolved domains using a regex pattern
func (rd *ResolvedDomains) SearchDomains(pattern string) []ResolvedDomain {
	rd.mutex.RLock()
	defer rd.mutex.RUnlock()

	if pattern == "" {
		// Return all domains if no pattern is provided
		result := make([]ResolvedDomain, len(rd.Entries))
		copy(result, rd.Entries)
		return result
	}

	// Compile regex
	re, err := regexp.Compile(pattern)
	if err != nil {
		return []ResolvedDomain{}
	}

	// Filter domains
	var result []ResolvedDomain
	for _, entry := range rd.Entries {
		if re.MatchString(entry.Domain) {
			result = append(result, entry)
		}
	}

	return result
}

// ClearHistory clears all resolved domains history
func (rd *ResolvedDomains) ClearHistory() {
	rd.mutex.Lock()
	defer rd.mutex.Unlock()
	rd.Entries = []ResolvedDomain{}
}

// GetDomainCount returns the total number of resolved domains
func (rd *ResolvedDomains) GetDomainCount() int {
	rd.mutex.RLock()
	defer rd.mutex.RUnlock()
	return len(rd.Entries)
}

// Check if httpx is installed
func isHttpxInstalled() bool {
	_, err := exec.LookPath("httpx")
	return err == nil
}

// ResolveDomains resolves domains using httpx
func (rd *ResolvedDomains) ResolveDomains(domains []string) error {
	if len(domains) == 0 {
		return nil
	}

	// Check if httpx is installed
	if !isHttpxInstalled() {
		// If httpx is not installed, add domains with placeholder data
		for _, domain := range domains {
			rd.AddDomain(domain, "N/A", "httpx not installed", "N/A")
		}
		// Don't return an error, just log it
		fmt.Println("httpx is not installed, using placeholder data")
		return nil
	}

	// Create a temporary file with domains
	tempInput := strings.Join(domains, "\n")

	// Prepare httpx command
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "httpx", "-title", "-tech-detect", "-location", "-random-agent", "-silent", "-json")
	cmd.Stdin = strings.NewReader(tempInput)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// Run httpx command
	err := cmd.Run()
	if err != nil {
		// If httpx fails, add domains with placeholder data
		for _, domain := range domains {
			rd.AddDomain(domain, "N/A", "httpx error", "N/A")
		}
		// Don't return an error, just log it
		fmt.Printf("error running httpx: %v, stderr: %s\n", err, stderr.String())
		return nil
	}

	// Parse httpx output
	scanner := bufio.NewScanner(&stdout)
	for scanner.Scan() {
		line := scanner.Text()

		// Parse JSON output
		var result map[string]interface{}
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			continue
		}

		// Extract information
		domain, _ := result["url"].(string)
		domain = strings.TrimPrefix(domain, "http://")
		domain = strings.TrimPrefix(domain, "https://")
		domain = strings.Split(domain, "/")[0]

		ip, _ := result["host"].(string)
		title, _ := result["title"].(string)
		location, _ := result["location"].(string)

		// Add to resolved domains
		rd.AddDomain(domain, ip, title, location)
	}

	return nil
}
