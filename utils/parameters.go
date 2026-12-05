package utils

import (
	"bufio"
	"os"

	fileutil "github.com/projectdiscovery/utils/file"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
)

func ParseStdin() {
	// Look into stdin to grab the IPv4s and Networks
	if fileutil.HasStdin() {
		s := bufio.NewScanner(os.Stdin)
		for s.Scan() {
			IdentifyTarget(s.Text())
		}
	}
}

func LoadParameters() {
	// Load parameters from a file
	flagSet := goflags.NewFlagSet()
	flagSet.Marshal = true
	flagSet.SetDescription("HEDnsExtractor - A suite for hunting suspicious targets, expose domains and phishing discovery!")
	flagSet.BoolVar(&OptionCmd.Onlydomains, "only-domains", false, "show only domains")
	flagSet.BoolVar(&OptionCmd.Onlynetworks, "only-networks", false, "show only networks")
	flagSet.StringVar(&OptionCmd.Workflow, "workflow", "", "Workflow config")
	flagSet.StringVar(&OptionCmd.Target, "target", "", "Domain, IP Address or Network to query (e.g., example.com, 8.8.8.8, 192.168.1.0/24)")
	flagSet.StringVar(&OptionCmd.Regex, "regex", "", "only show hostnames matching this regex")
	flagSet.IntVar(&OptionCmd.Timeout, "timeout", 10, "Timeout in seconds")
	flagSet.BoolVar(&OptionCmd.Silent, "silent", false, "show silent output")
	flagSet.BoolVar(&OptionCmd.Verbose, "verbose", false, "show verbose output")

	flagSet.CreateGroup("source", "Source",
		flagSet.StringVar(&OptionCmd.Source, "source", "all", "DNS records to use: a, ptr or all"),
		flagSet.BoolVar(&OptionCmd.AllPTR, "all-ptr", false, "list auto-generated PTR names (e.g. 1-2-3-4.isp.net) instead of collapsing them"),
		flagSet.IntVar(&OptionCmd.SplitDepth, "split-depth", 8, "how many times a network may be halved to get past the 1000 records limit of bgp.he.net (0 disables)"),
		flagSet.IntVar(&OptionCmd.Delay, "delay", 300, "delay between requests to bgp.he.net in milliseconds"),
	)

	flagSet.CreateGroup("output", "Output",
		flagSet.BoolVar(&OptionCmd.JSON, "json", false, "write one JSON object per line (JSONL)"),
		flagSet.BoolVar(&OptionCmd.CSV, "csv", false, "write CSV"),
		flagSet.StringVarP(&OptionCmd.Output, "output", "o", "", "file to write the results to (default stdout)"),
	)

	flagSet.CreateGroup("configuration", "Configuration",
		flagSet.StringVar(&OptionCmd.Config, "config", DefaultConfigLocation, "flag config file"),
	)

	flagSet.CreateGroup("config", "Virustotal",
		flagSet.BoolVar(&OptionCmd.Vtscore, "vt", false, "show Virustotal score"),
		flagSet.StringVar(&OptionCmd.VtApiKey, "vt-api-key", "", "Virustotal API Key"),
		flagSet.StringVar(&OptionCmd.VtscoreValue, "vt-score", "0", "Minimum Virustotal score to show"),
	)

	if err := flagSet.Parse(); err != nil {
		gologger.Fatal().Msgf("Could not parse flags: %s\n", err)
	}

	if OptionCmd.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	} else if OptionCmd.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	} else {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	}

	switch OptionCmd.Source {
	case "all", "a", "ptr":
	default:
		gologger.Fatal().Msgf("Invalid value for -source: %s (use a, ptr or all)", OptionCmd.Source)
	}

	if OptionCmd.JSON && OptionCmd.CSV {
		gologger.Fatal().Msgf("Use either -json or -csv, not both")
	}

	if OptionCmd.Vtscore && OptionCmd.VtApiKey == "" {
		gologger.Fatal().Msgf("A Virustotal API Key is needed in config file: %s\n", DefaultConfigLocation)
	}

	// Look into target parameter to grab the IPv4s and Networks
	if OptionCmd.Target != "" {
		gologger.Verbose().Msgf("Identifying networks for %s", OptionCmd.Target)
		IdentifyTarget(OptionCmd.Target)
	}
}
