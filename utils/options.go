package utils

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
}

var OptionCmd = &options{}
