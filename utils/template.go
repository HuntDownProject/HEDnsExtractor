package utils

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/idna"
	"gopkg.in/yaml.v2"
)

// A Template describes what to look for in the hostnames of a network. It
// carries no targets: the same template runs against any -target, the way a
// nuclei template runs against any host.
type Template struct {
	ID        string       `yaml:"id"`
	Info      TemplateInfo `yaml:"info"`
	Source    string       `yaml:"source"`
	Condition string       `yaml:"matchers-condition"`
	Matchers  []*Matcher   `yaml:"matchers"`
	Exclude   Exclude      `yaml:"exclude"`

	Path string `yaml:"-"`
}

type TemplateInfo struct {
	Name        string     `yaml:"name"`
	Author      string     `yaml:"author"`
	Severity    string     `yaml:"severity"`
	Description string     `yaml:"description"`
	Tags        StringList `yaml:"tags"`
	Reference   StringList `yaml:"reference"`
}

// Matcher is one test on a finding. The fields it uses depend on its type.
type Matcher struct {
	Type     string   `yaml:"type"`
	Name     string   `yaml:"name"`
	Part     string   `yaml:"part"`
	Regex    []string `yaml:"regex"`
	Words    []string `yaml:"words"`
	Values   []string `yaml:"values"`
	Brands   []string `yaml:"brands"`
	Distance *int     `yaml:"distance"`
	Min      int      `yaml:"min"`
	Negative bool     `yaml:"negative"`

	compiled []*regexp.Regexp
}

// Exclude removes findings before the matchers run: the allowlist.
type Exclude struct {
	Apex  []string `yaml:"apex"`
	Hosts []string `yaml:"hosts"`
	Regex []string `yaml:"regex"`

	compiled []*regexp.Regexp
}

// StringList accepts both "a,b,c" and a YAML list.
type StringList []string

func (s *StringList) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var list []string
	if err := unmarshal(&list); err != nil {
		var single string
		if err := unmarshal(&single); err != nil {
			return err
		}
		list = strings.Split(single, ",")
	}
	*s = (*s)[:0]
	for _, item := range list {
		if item = strings.TrimSpace(item); item != "" {
			*s = append(*s, item)
		}
	}
	return nil
}

// Severities, from the least to the most serious.
var Severities = []string{"info", "low", "medium", "high", "critical"}

const (
	MatcherRegex       = "regex"
	MatcherWord        = "word"
	MatcherTLD         = "tld"
	MatcherLookalike   = "lookalike"
	MatcherPTRMismatch = "ptr-mismatch"
	MatcherDensity     = "density"
)

var (
	reTemplateID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	matcherParts = []string{"host", "apex", "ptr", "tld", "ip"}
)

// LoadTemplates reads every template found in the given files and
// directories (searched recursively for .yaml and .yml files). It returns the
// valid templates and one error per file that could not be used.
func LoadTemplates(paths []string) ([]*Template, []error) {
	var files []string
	var errs []error

	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !info.IsDir() {
			files = append(files, path)
			continue
		}
		err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			ext := strings.ToLower(filepath.Ext(p))
			if !d.IsDir() && (ext == ".yaml" || ext == ".yml") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	sort.Strings(files)

	var templates []*Template
	seen := map[string]string{}
	for _, file := range files {
		tpl, err := LoadTemplate(file)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", file, err))
			continue
		}
		if other, dup := seen[tpl.ID]; dup {
			errs = append(errs, fmt.Errorf("%s: id %q is already used by %s", file, tpl.ID, other))
			continue
		}
		seen[tpl.ID] = file
		templates = append(templates, tpl)
	}
	return templates, errs
}

// LoadTemplate reads and validates one template file.
func LoadTemplate(path string) (*Template, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	tpl, err := ParseTemplate(data)
	if err != nil {
		return nil, err
	}
	tpl.Path = path
	return tpl, nil
}

// ParseTemplate decodes and validates a template. Unknown keys are errors,
// so a typo does not silently disable a matcher.
func ParseTemplate(data []byte) (*Template, error) {
	tpl := &Template{}
	if err := yaml.UnmarshalStrict(data, tpl); err != nil {
		return nil, err
	}
	if err := tpl.compile(); err != nil {
		return nil, err
	}
	return tpl, nil
}

func (t *Template) compile() error {
	if !reTemplateID.MatchString(t.ID) {
		return fmt.Errorf("id %q is missing or invalid (use lowercase letters, digits, - and _)", t.ID)
	}

	t.Info.Severity = strings.ToLower(strings.TrimSpace(t.Info.Severity))
	if t.Info.Severity == "" {
		t.Info.Severity = "info"
	}
	if !Contains(Severities, t.Info.Severity) {
		return fmt.Errorf("unknown severity %q (use %s)", t.Info.Severity, strings.Join(Severities, ", "))
	}

	t.Source = strings.ToLower(strings.TrimSpace(t.Source))
	switch t.Source {
	case "", "all", "a", "ptr":
	default:
		return fmt.Errorf("unknown source %q (use a, ptr or all)", t.Source)
	}

	t.Condition = strings.ToLower(strings.TrimSpace(t.Condition))
	switch t.Condition {
	case "":
		t.Condition = "or"
	case "or", "and":
	default:
		return fmt.Errorf("unknown matchers-condition %q (use or, and)", t.Condition)
	}

	if len(t.Matchers) == 0 {
		return fmt.Errorf("no matchers")
	}
	for i, m := range t.Matchers {
		if err := m.compile(); err != nil {
			return fmt.Errorf("matcher %d: %w", i+1, err)
		}
	}

	for i, host := range t.Exclude.Apex {
		t.Exclude.Apex[i] = NormalizeHost(host)
	}
	for i, host := range t.Exclude.Hosts {
		t.Exclude.Hosts[i] = NormalizeHost(host)
	}
	for _, pattern := range t.Exclude.Regex {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("exclude: %w", err)
		}
		t.Exclude.compiled = append(t.Exclude.compiled, re)
	}
	return nil
}

func (m *Matcher) compile() error {
	m.Type = strings.ToLower(strings.TrimSpace(m.Type))
	m.Part = strings.ToLower(strings.TrimSpace(m.Part))
	if m.Part == "" {
		m.Part = "host"
	}
	if !Contains(matcherParts, m.Part) {
		return fmt.Errorf("unknown part %q (use %s)", m.Part, strings.Join(matcherParts, ", "))
	}
	if m.Name == "" {
		m.Name = m.Type
	}

	switch m.Type {
	case MatcherRegex:
		if len(m.Regex) == 0 {
			return fmt.Errorf("regex matcher without regex")
		}
		for _, pattern := range m.Regex {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return err
			}
			m.compiled = append(m.compiled, re)
		}
	case MatcherWord:
		if len(m.Words) == 0 {
			return fmt.Errorf("word matcher without words")
		}
		for i, w := range m.Words {
			m.Words[i] = strings.ToLower(w)
		}
	case MatcherTLD:
		if len(m.Values) == 0 {
			return fmt.Errorf("tld matcher without values")
		}
		for i, v := range m.Values {
			m.Values[i] = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), ".")
		}
	case MatcherLookalike:
		if len(m.Brands) == 0 {
			return fmt.Errorf("lookalike matcher without brands")
		}
		for i, b := range m.Brands {
			m.Brands[i] = skeleton(b)
			if len(m.Brands[i]) < 3 {
				return fmt.Errorf("brand %q is too short to match reliably", b)
			}
		}
		if m.Distance == nil {
			one := 1
			m.Distance = &one
		}
		if *m.Distance < 0 || *m.Distance > 3 {
			return fmt.Errorf("distance must be between 0 and 3")
		}
	case MatcherPTRMismatch:
	case MatcherDensity:
		if m.Min < 2 {
			return fmt.Errorf("density matcher needs min of 2 or more")
		}
	case "":
		return fmt.Errorf("matcher without type")
	default:
		return fmt.Errorf("unknown matcher type %q", m.Type)
	}
	return nil
}

// HasTag reports whether the template has at least one of the tags.
func (t *Template) HasTag(tags []string) bool {
	for _, want := range tags {
		for _, have := range t.Info.Tags {
			if strings.EqualFold(strings.TrimSpace(want), have) {
				return true
			}
		}
	}
	return false
}

// SelectTemplates keeps the templates that have one of the tags and one of
// the severities. An empty filter keeps everything.
func SelectTemplates(templates []*Template, tags, severities []string) []*Template {
	var kept []*Template
	for _, t := range templates {
		if len(tags) > 0 && !t.HasTag(tags) {
			continue
		}
		if len(severities) > 0 {
			match := false
			for _, s := range severities {
				if strings.EqualFold(strings.TrimSpace(s), t.Info.Severity) {
					match = true
				}
			}
			if !match {
				continue
			}
		}
		kept = append(kept, t)
	}
	return kept
}

// matchContext is what a matcher may need to know beyond the finding itself.
type matchContext struct {
	hostsPerIP map[string]int
}

// ApplyTemplates runs the templates over the findings and returns one finding
// per template that matched it, tagged with the template id, the matchers
// that fired and the severity. Findings no template matches are dropped.
//
// Auto-generated PTR names describe an address pool, not a host, so they are
// skipped unless genericPTR is set: one "1-2-3-4.vpn.isp.net" per address
// would otherwise bury the real VPN servers.
func ApplyTemplates(findings []Finding, templates []*Template, genericPTR bool) []Finding {
	ctx := matchContext{hostsPerIP: map[string]int{}}
	seen := map[string]bool{}
	for _, f := range findings {
		if key := f.IP + "|" + f.Host; f.Source == SourceA && !seen[key] {
			seen[key] = true
			ctx.hostsPerIP[f.IP]++
		}
	}

	var matched []Finding
	for _, f := range findings {
		if f.GenericPTR && !genericPTR {
			continue
		}
		for _, t := range templates {
			names, ok := t.match(f, ctx)
			if !ok {
				continue
			}
			hit := f
			hit.TemplateID = t.ID
			hit.Matcher = strings.Join(names, ",")
			hit.Severity = t.Info.Severity
			matched = append(matched, hit)
		}
	}
	return matched
}

func (t *Template) match(f Finding, ctx matchContext) ([]string, bool) {
	if (t.Source == "a" && f.Source != SourceA) || (t.Source == "ptr" && f.Source != SourcePTR) {
		return nil, false
	}
	if Contains(t.Exclude.Apex, f.Apex) || Contains(t.Exclude.Hosts, f.Host) {
		return nil, false
	}
	for _, re := range t.Exclude.compiled {
		if re.MatchString(f.Host) {
			return nil, false
		}
	}

	var names []string
	for _, m := range t.Matchers {
		if m.match(f, ctx) != m.Negative {
			if !Contains(names, m.Name) {
				names = append(names, m.Name)
			}
		} else if t.Condition == "and" {
			return nil, false
		}
	}
	return names, len(names) > 0
}

func (m *Matcher) part(f Finding) string {
	switch m.Part {
	case "apex":
		return f.Apex
	case "ptr":
		return f.PTR
	case "tld":
		return TLD(f.Host)
	case "ip":
		return f.IP
	}
	return f.Host
}

func (m *Matcher) match(f Finding, ctx matchContext) bool {
	switch m.Type {
	case MatcherRegex:
		value := m.part(f)
		for _, re := range m.compiled {
			if re.MatchString(value) {
				return true
			}
		}
	case MatcherWord:
		value := m.part(f)
		for _, w := range m.Words {
			if strings.Contains(value, w) {
				return true
			}
		}
	case MatcherTLD:
		tld := TLD(f.Host)
		last := tld[strings.LastIndex(tld, ".")+1:]
		return Contains(m.Values, tld) || Contains(m.Values, last)
	case MatcherLookalike:
		for _, brand := range m.Brands {
			if looksLike(m.part(f), brand, *m.Distance) {
				return true
			}
		}
	case MatcherPTRMismatch:
		// the name resolves to an IP whose reverse name belongs to someone
		// else; provider-generated reverse names do not count
		if f.Source != SourceA || f.PTR == "" {
			return false
		}
		for _, ptr := range strings.Split(f.PTR, ",") {
			if IsGenericPTR(ptr, f.IP) || Apex(ptr) == f.Apex {
				return false
			}
		}
		return true
	case MatcherDensity:
		return f.Source == SourceA && ctx.hostsPerIP[f.IP] >= m.Min
	}
	return false
}

// confusables maps characters that are used to imitate a Latin letter.
var confusables = strings.NewReplacer(
	"0", "o", "1", "l", "3", "e", "4", "a", "5", "s", "7", "t", "8", "b",
	"а", "a", "е", "e", "о", "o", "р", "p", "с", "c", "х", "x", "у", "y", "і", "i", "ѕ", "s", "ј", "j", "ԁ", "d", "һ", "h",
	"á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a", "é", "e", "è", "e", "ê", "e", "ë", "e",
	"í", "i", "ì", "i", "ï", "i", "ó", "o", "ò", "o", "ô", "o", "õ", "o", "ö", "o",
	"ú", "u", "ù", "u", "ü", "u", "ç", "c", "ñ", "n", "ı", "i", "ł", "l",
)

var multiConfusables = strings.NewReplacer("rn", "m", "vv", "w", "cl", "d")

// skeleton reduces a label to the Latin letters it is meant to be read as:
// punycode is decoded and look-alike characters are replaced.
func skeleton(label string) string {
	label = strings.ToLower(strings.TrimSpace(label))
	if strings.HasPrefix(label, "xn--") {
		if decoded, err := idna.ToUnicode(label); err == nil {
			label = decoded
		}
	}
	return confusables.Replace(label)
}

// looksLike reports whether a hostname imitates a brand: one of its labels
// contains the brand once look-alike characters are undone, or one of its
// words is within the given edit distance of the brand.
func looksLike(host, brand string, distance int) bool {
	name := strings.TrimSuffix(strings.TrimSuffix(host, TLD(host)), ".")
	for _, label := range strings.Split(name, ".") {
		skel := skeleton(label)
		for _, form := range []string{skel, multiConfusables.Replace(skel)} {
			if strings.Contains(strings.ReplaceAll(form, "-", ""), brand) {
				return true
			}
			for _, word := range strings.Split(form, "-") {
				if word != "" && distance > 0 && editDistance(word, brand, distance) <= distance {
					return true
				}
			}
		}
	}
	return false
}

// editDistance is the Levenshtein distance between two strings. It returns
// max+1 as soon as the lengths alone put them further apart than max.
func editDistance(a, b string, max int) int {
	ra, rb := []rune(a), []rune(b)
	if d := len(ra) - len(rb); d > max || -d > max {
		return max + 1
	}
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}
