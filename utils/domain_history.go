package utils

import (
	"regexp"
	"sync"
	"time"
)

// DomainEntry represents a single domain entry in the history
type DomainEntry struct {
	Domain    string    `json:"domain"`
	IPAddr    string    `json:"ip_addr,omitempty"`
	PTR       string    `json:"ptr,omitempty"`
	VtScore   uint64    `json:"vt_score,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// DomainHistory stores the history of all domains encountered
type DomainHistory struct {
	Entries []DomainEntry `json:"entries"`
	mutex   sync.RWMutex
}

// Global domain history instance
var GlobalDomainHistory = &DomainHistory{
	Entries: []DomainEntry{},
}

// AddDomain adds a domain to the history
func (dh *DomainHistory) AddDomain(domain, ipAddr, ptr string, vtScore uint64) {
	dh.mutex.Lock()
	defer dh.mutex.Unlock()

	// Check if domain already exists
	for i, entry := range dh.Entries {
		if entry.Domain == domain {
			// Update existing entry
			dh.Entries[i].IPAddr = ipAddr
			dh.Entries[i].PTR = ptr
			dh.Entries[i].VtScore = vtScore
			dh.Entries[i].Timestamp = time.Now()
			return
		}
	}

	// Add new entry
	dh.Entries = append(dh.Entries, DomainEntry{
		Domain:    domain,
		IPAddr:    ipAddr,
		PTR:       ptr,
		VtScore:   vtScore,
		Timestamp: time.Now(),
	})
}

// GetDomains returns all domains in the history
func (dh *DomainHistory) GetDomains() []DomainEntry {
	dh.mutex.RLock()
	defer dh.mutex.RUnlock()

	// Return a copy to avoid race conditions
	result := make([]DomainEntry, len(dh.Entries))
	copy(result, dh.Entries)
	return result
}

// SearchDomains searches domains using a regex pattern
func (dh *DomainHistory) SearchDomains(pattern string) []DomainEntry {
	dh.mutex.RLock()
	defer dh.mutex.RUnlock()

	if pattern == "" {
		// Return all domains if no pattern is provided
		result := make([]DomainEntry, len(dh.Entries))
		copy(result, dh.Entries)
		return result
	}

	// Compile regex
	re, err := regexp.Compile(pattern)
	if err != nil {
		return []DomainEntry{}
	}

	// Filter domains
	var result []DomainEntry
	for _, entry := range dh.Entries {
		if re.MatchString(entry.Domain) {
			result = append(result, entry)
		}
	}

	return result
}

// ClearHistory clears all domain history
func (dh *DomainHistory) ClearHistory() {
	dh.mutex.Lock()
	defer dh.mutex.Unlock()
	dh.Entries = []DomainEntry{}
}

// GetDomainCount returns the total number of domains in history
func (dh *DomainHistory) GetDomainCount() int {
	dh.mutex.RLock()
	defer dh.mutex.RUnlock()
	return len(dh.Entries)
}
