package utils

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// State remembers when every hostname was first seen on every IP address,
// across runs, so a run can tell what is new. Entries are only ever added: a
// run that fails halfway cannot make the next one report old names as new.
type State struct {
	Version int               `json:"version"`
	Updated string            `json:"updated"`
	Seen    map[string]string `json:"seen"`

	path     string
	now      string
	existed  bool
	previous string
}

const stateTimeFormat = time.RFC3339

// LoadState reads the state file, or starts an empty state when the file
// does not exist yet. now is the timestamp given to everything first seen in
// this run.
func LoadState(path string, now time.Time) (*State, error) {
	s := &State{Version: 1, Seen: map[string]string{}, path: path, now: now.UTC().Format(stateTimeFormat)}

	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, err
	}
	if s.Seen == nil {
		s.Seen = map[string]string{}
	}
	s.existed = true
	s.previous = s.Updated
	return s, nil
}

// Existed reports whether the state file was there before this run. When it
// was not, this run is the baseline and everything in it is new.
func (s *State) Existed() bool { return s.existed }

// Previous is when the state was last saved, or "" on the first run.
func (s *State) Previous() string { return s.previous }

func stateKey(host, ip string) string { return host + "|" + ip }

// Observe records every hostname of the records that was not known yet.
func (s *State) Observe(records []Record) {
	for _, rec := range records {
		for _, host := range rec.Domains {
			s.observe(host, rec.IP)
		}
		for _, host := range rec.PTRs {
			s.observe(host, rec.IP)
		}
	}
}

func (s *State) observe(host, ip string) {
	if key := stateKey(host, ip); s.Seen[key] == "" {
		s.Seen[key] = s.now
	}
}

// Annotate fills FirstSeen and New on the findings. Call it after Observe.
func (s *State) Annotate(findings []Finding) {
	for i := range findings {
		first := s.Seen[stateKey(findings[i].Host, findings[i].IP)]
		findings[i].FirstSeen = first
		findings[i].New = first == s.now
	}
}

// Save writes the state file, replacing the old one in a single step.
func (s *State) Save() error {
	s.Updated = s.now
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(s.path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// OnlyNew keeps the findings first seen in this run.
func OnlyNew(findings []Finding) []Finding {
	var kept []Finding
	for _, f := range findings {
		if f.New {
			kept = append(kept, f)
		}
	}
	return kept
}
