package utils

import "github.com/projectdiscovery/goflags"

type options struct {
	Silent       bool
	Verbose      bool
	Onlydomains  bool
	Onlynetworks bool
	Workflow     string
	Vtscore      bool
	VtscoreValue string
	VtApiKey     string
	Target       string
	ASN          string
	Timeout      int
	Domain       string
	Config       string
	Source       string
	Regex        string
	JSON         bool
	CSV          bool
	Output       string
	AllPTR       bool
	SplitDepth   int
	Delay        int
	Templates    goflags.StringSlice
	Tags         goflags.StringSlice
	Severity     goflags.StringSlice
	Validate     bool
	State        string
	NewOnly      bool
	STIX         bool
	ECS          bool
	Defang       bool
}

var OptionCmd = &options{}
