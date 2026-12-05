package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strconv"

	"github.com/HuntDownProject/hednsextractor/utils"
	"github.com/projectdiscovery/gologger"
)

func main() {

	// Parse the stdin
	utils.ParseStdin()

	// Load parameters from command line and configuration file
	utils.LoadParameters()

	// Show Banner
	utils.ShowBanner()

	// read the Workflow from yaml
	var workflow utils.Workflow
	if utils.OptionCmd.Workflow != "" {
		workflow.GetConf(utils.OptionCmd.Workflow)

		for i := range workflow.Domains {
			utils.IdentifyTarget(workflow.Domains[i])
		}

		for i := range workflow.Ipaddrs {
			utils.IdentifyTarget(workflow.Ipaddrs[i])
		}

		for i := range workflow.Networks {
			utils.IdentifyTarget(workflow.Networks[i])
		}
	}

	// the -regex flag wins over the regex of the workflow
	pattern := utils.OptionCmd.Regex
	if pattern == "" {
		pattern = workflow.Regex
	}
	var re *regexp.Regexp
	if pattern != "" {
		var err error
		if re, err = regexp.Compile(pattern); err != nil {
			gologger.Fatal().Msgf("Invalid regex: %s\n", err)
		}
	}

	var minScore uint64
	if utils.OptionCmd.Vtscore {
		var err error
		if minScore, err = strconv.ParseUint(utils.OptionCmd.VtscoreValue, 10, 64); err != nil {
			gologger.Fatal().Msg("Invalid parameter value for vt-score")
		}
	}

	if len(utils.Domains)+len(utils.Hosts)+len(utils.Networks) == 0 {
		gologger.Fatal().Msg("No target given: use -target, -workflow or pipe targets through stdin")
	}

	hurricane := utils.Hurricane{}
	_ = hurricane.RunCrawler()

	// results go to stdout (or -output), everything else to stderr
	out := bufio.NewWriter(os.Stdout)
	if utils.OptionCmd.Output != "" {
		file, err := os.Create(utils.OptionCmd.Output)
		if err != nil {
			gologger.Fatal().Msgf("Could not create the output file: %s\n", err)
		}
		defer file.Close()
		out = bufio.NewWriter(file)
	}
	defer out.Flush()

	if utils.OptionCmd.Onlynetworks {
		for _, network := range utils.Networks {
			fmt.Fprintln(out, network)
		}
		return
	}

	findings := utils.BuildFindings(utils.GetRecords(), utils.OptionCmd.Source, re)

	if utils.OptionCmd.Vtscore {
		gologger.Info().Msgf("Filtering with Virustotal with a mininum score %d", minScore)
		findings = filterByVirustotal(findings, minScore)
	}

	switch {
	case utils.OptionCmd.JSON:
		if err := utils.RenderJSON(out, findings); err != nil {
			gologger.Fatal().Msgf("Could not write the results: %s\n", err)
		}
	case utils.OptionCmd.CSV:
		if err := utils.RenderCSV(out, findings); err != nil {
			gologger.Fatal().Msgf("Could not write the results: %s\n", err)
		}
	case utils.OptionCmd.Silent:
		utils.RenderList(out, findings, utils.OptionCmd.AllPTR)
	default:
		utils.RenderReport(out, findings, utils.OptionCmd.AllPTR)
	}

	// machine formats still get the overview, on stderr
	if (utils.OptionCmd.JSON || utils.OptionCmd.CSV) && !utils.OptionCmd.Silent {
		utils.RenderSummary(os.Stderr, findings)
	}

	if utils.OptionCmd.Output != "" {
		gologger.Info().Msgf("Results written to %s", utils.OptionCmd.Output)
	}
}

// filterByVirustotal scores every hostname once and drops the ones below the
// minimum. Auto-generated PTR names are not worth a lookup and are dropped.
func filterByVirustotal(findings []utils.Finding, minScore uint64) []utils.Finding {
	virustotal := utils.Virustotal{}
	scores := map[string]uint64{}

	var kept []utils.Finding
	for _, f := range findings {
		if f.GenericPTR {
			continue
		}
		score, ok := scores[f.Host]
		if !ok {
			score = virustotal.GetVtReport(f.Host)
			scores[f.Host] = score
		}
		if score < minScore {
			continue
		}
		f.VtScore = &score
		kept = append(kept, f)
	}
	return kept
}
