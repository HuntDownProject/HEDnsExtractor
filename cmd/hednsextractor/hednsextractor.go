package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"time"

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

	templates := loadTemplates()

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
	var file *os.File
	if utils.OptionCmd.Output != "" {
		var err error
		if file, err = os.Create(utils.OptionCmd.Output); err != nil {
			gologger.Fatal().Msgf("Could not create the output file: %s\n", err)
		}
		out = bufio.NewWriter(file)
	}
	// finish closes the output and ends the run. A run in which requests to
	// bgp.he.net failed exits with status 2: its results are incomplete, and
	// a script must be able to tell that from "nothing found".
	finish := func() {
		_ = out.Flush()
		if file != nil {
			_ = file.Close()
			gologger.Info().Msgf("Results written to %s", utils.OptionCmd.Output)
		}
		if utils.CrawlErrors > 0 {
			gologger.Error().Msgf("%d request(s) to bgp.he.net failed: the results are incomplete", utils.CrawlErrors)
			os.Exit(2)
		}
	}

	if utils.OptionCmd.Onlynetworks {
		for _, network := range utils.Networks {
			fmt.Fprintln(out, network)
		}
		finish()
		return
	}

	now := time.Now()
	records := utils.GetRecords()
	findings := utils.BuildFindings(records, utils.OptionCmd.Source, re)
	utils.AddEvidence(findings, now.UTC().Format(time.RFC3339))

	// the state tracks everything the crawl saw, whatever the filters of
	// this run, so that changing a filter does not make old names "new"
	if utils.OptionCmd.State != "" {
		state, err := utils.LoadState(utils.OptionCmd.State, now)
		if err != nil {
			gologger.Fatal().Msgf("Could not read the state file: %s\n", err)
		}
		state.Observe(records)
		state.Annotate(findings)
		if err := state.Save(); err != nil {
			gologger.Fatal().Msgf("Could not write the state file: %s\n", err)
		}
		if state.Existed() {
			gologger.Info().Msgf("Comparing with the state of %s", state.Previous())
		} else {
			gologger.Info().Msgf("State file created: this run is the baseline, everything in it is new")
		}
		if utils.OptionCmd.NewOnly {
			findings = utils.OnlyNew(findings)
		}
	}

	// templates first, so that only what they flag is looked up on Virustotal
	if len(templates) > 0 {
		findings = utils.ApplyTemplates(findings, templates, utils.OptionCmd.AllPTR)
	}

	if utils.OptionCmd.Vtscore {
		gologger.Info().Msgf("Filtering with Virustotal with a mininum score %d", minScore)
		findings = filterByVirustotal(findings, minScore)
	}

	// the report and the list work on the real names and are defanged as
	// text; JSON and CSV get defanged values
	var text io.Writer = out
	data := findings
	if utils.OptionCmd.Defang {
		text = utils.DefangWriter{W: out}
		data = utils.DefangFindings(findings)
	}

	var err error
	machine := true
	switch {
	case utils.OptionCmd.JSON:
		err = utils.RenderJSON(out, data)
	case utils.OptionCmd.CSV:
		err = utils.RenderCSV(out, data)
	case utils.OptionCmd.ECS:
		err = utils.RenderECS(out, findings)
	case utils.OptionCmd.STIX:
		err = utils.RenderSTIX(out, findings)
	case utils.OptionCmd.Silent:
		machine = false
		utils.RenderList(text, findings, utils.OptionCmd.AllPTR)
	default:
		machine = false
		utils.RenderReport(text, findings, utils.OptionCmd.AllPTR)
	}
	if err != nil {
		gologger.Fatal().Msgf("Could not write the results: %s\n", err)
	}

	// machine formats still get the overview, on stderr
	if machine && !utils.OptionCmd.Silent {
		utils.RenderSummary(os.Stderr, findings)
	}

	finish()
}

// loadTemplates reads the templates given with -t, narrowed down by -tags and
// -severity. With -validate it reports on every file and exits.
func loadTemplates() []*utils.Template {
	if len(utils.OptionCmd.Templates) == 0 {
		return nil
	}

	templates, errs := utils.LoadTemplates(utils.OptionCmd.Templates)
	for _, err := range errs {
		gologger.Error().Msgf("Invalid template: %s", err)
	}

	if utils.OptionCmd.Validate {
		for _, t := range templates {
			fmt.Printf("ok  %-28s %-8s %s\n", t.ID, t.Info.Severity, t.Path)
		}
		if len(errs) > 0 {
			os.Exit(1)
		}
		os.Exit(0)
	}

	if len(errs) > 0 {
		gologger.Fatal().Msgf("%d invalid template(s), fix them or check with -validate", len(errs))
	}

	templates = utils.SelectTemplates(templates, utils.OptionCmd.Tags, utils.OptionCmd.Severity)
	if len(templates) == 0 {
		gologger.Fatal().Msg("No template left to run: check -t, -tags and -severity")
	}
	gologger.Info().Msgf("Templates loaded: %d", len(templates))
	return templates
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
