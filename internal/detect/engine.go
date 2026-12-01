// Package detect evaluates processes against JSON rules.
//
// A rule matches when every condition it sets holds. Within a list
// condition, any one entry is enough. String comparisons are
// case-insensitive. Conditions about the parent only fire when the parent
// was verified by lineage.Link, so a PID-reuse mix-up cannot raise an alert.
//
// Inputs are hardened against simple evasion before matching:
//   - "name" matches the process name OR its PE OriginalFileName, so a
//     renamed powershell.exe is still recognised.
//   - command_line_regex runs on a normalised command line (see
//     NormalizeCommandLine) and on the decoded payload of PowerShell
//     -EncodedCommand.
//
// A rule may carry an "except" block with the same conditions; when the
// except block matches, the rule does not fire. "except" may also be a list
// of blocks, for unrelated benign cases: the rule is skipped when any one of
// them matches.
package detect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/HPK13/proctrace/internal/event"
	"github.com/HPK13/proctrace/internal/lineage"
)

// Match holds a set of conditions. Empty fields are ignored.
type Match struct {
	Name          []string `json:"name,omitempty"`
	NameNot       []string `json:"name_not,omitempty"`
	RenamedFrom   []string `json:"renamed_from,omitempty"`
	ParentName    []string `json:"parent_name,omitempty"`
	ParentNameNot []string `json:"parent_name_not,omitempty"`
	PathPrefix    []string `json:"path_prefix,omitempty"`
	PathPrefixNot []string `json:"path_prefix_not,omitempty"`
	PathContains  []string `json:"path_contains,omitempty"`
	// Dir and DirNot compare the folder the executable is in, exactly.
	// Prefer them to path_prefix for "lives in System32": a prefix also
	// matches subfolders such as System32\spool\drivers\color, which
	// ordinary users can write to.
	Dir              []string `json:"dir,omitempty"`
	DirNot           []string `json:"dir_not,omitempty"`
	CommandLineRegex []string `json:"command_line_regex,omitempty"`
	NameLookalike    []string `json:"name_lookalike,omitempty"`
	LookalikeEdits   int      `json:"name_lookalike_edits,omitempty"` // exact edits for name_lookalike: 1 (default) or 2
	NameNonASCII     bool     `json:"name_non_ascii,omitempty"`
	ParentStatus     []string `json:"parent_status,omitempty"`

	// Creator conditions need the ETW collector, which reports the process
	// that really created this one.
	ParentSpoofed     bool     `json:"parent_spoofed,omitempty"`      // creator differs from the claimed parent
	CreatorName       []string `json:"creator_name,omitempty"`        // creator's name is in the list
	CreatorPathPrefix []string `json:"creator_path_prefix,omitempty"` // creator's path starts with a value
	CreatorDir        []string `json:"creator_dir,omitempty"`         // creator's folder is exactly a value
}

// Rule is one detection.
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Severity    string   `json:"severity"`
	Score       int      `json:"score"`
	Attack      []string `json:"attack,omitempty"`
	Disabled    bool     `json:"disabled,omitempty"`
	Match       Match    `json:"match"`
	Except      Excepts  `json:"except,omitempty"`
}

// Excepts holds a rule's exceptions. In JSON it is a single block or a list
// of blocks; the rule is skipped when any block matches.
type Excepts []Match

// UnmarshalJSON accepts both {...} and [{...}, ...].
func (x *Excepts) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if bytes.Equal(data, []byte("null")) {
		*x = nil
		return nil
	}
	if len(data) > 0 && data[0] == '{' {
		var m Match
		if err := json.Unmarshal(data, &m); err != nil {
			return err
		}
		*x = Excepts{m}
		return nil
	}
	var list []Match
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	*x = list
	return nil
}

// RuleFile is the on-disk format.
type RuleFile struct {
	Rules []Rule `json:"rules"`
}

type compiledMatch struct {
	Match
	cmd []*regexp.Regexp
}

type compiled struct {
	Rule
	match  compiledMatch
	except []compiledMatch
}

// Engine evaluates compiled rules.
type Engine struct {
	rules []compiled

	// Source and SHA256 identify the rule set, for logging at start-up so a
	// tampered rule file shows up in the agent's own log.
	Source string
	SHA256 string
}

// LoadFile reads and compiles a rule file.
func LoadFile(path string) (*Engine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Load(data, path)
}

// Load compiles rules from JSON; source names where they came from.
func Load(data []byte, source string) (*Engine, error) {
	var rf RuleFile
	if err := json.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	e, err := New(rf.Rules)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	sum := sha256.Sum256(data)
	e.Source, e.SHA256 = source, hex.EncodeToString(sum[:])
	return e, nil
}

func compileMatch(m Match, id string) (compiledMatch, error) {
	m.Dir, m.DirNot, m.CreatorDir = normDirs(m.Dir), normDirs(m.DirNot), normDirs(m.CreatorDir)
	c := compiledMatch{Match: m}
	if m.LookalikeEdits < 0 || m.LookalikeEdits > 2 {
		return c, fmt.Errorf("rule %s: name_lookalike_edits must be 1 or 2", id)
	}
	for _, expr := range m.CommandLineRegex {
		re, err := regexp.Compile("(?i)" + expr)
		if err != nil {
			return c, fmt.Errorf("rule %s: %w", id, err)
		}
		c.cmd = append(c.cmd, re)
	}
	return c, nil
}

// New compiles rules, rejecting duplicates and bad regexes.
func New(rules []Rule) (*Engine, error) {
	e := &Engine{}
	ids := map[string]bool{}
	for _, r := range rules {
		if r.Disabled {
			continue
		}
		if r.ID == "" {
			return nil, fmt.Errorf("rule %q has no id", r.Title)
		}
		if ids[r.ID] {
			return nil, fmt.Errorf("duplicate rule id %s", r.ID)
		}
		ids[r.ID] = true
		c := compiled{Rule: r}
		var err error
		if c.match, err = compileMatch(r.Match, r.ID); err != nil {
			return nil, err
		}
		if isEmpty(r.Match) {
			return nil, fmt.Errorf("rule %s: match has no conditions", r.ID)
		}
		for _, m := range r.Except {
			// An empty block never matches (see eval), so it is almost
			// certainly a typo, such as a misspelt condition name.
			if isEmpty(m) {
				return nil, fmt.Errorf("rule %s: except block has no conditions", r.ID)
			}
			ex, err := compileMatch(m, r.ID)
			if err != nil {
				return nil, err
			}
			c.except = append(c.except, ex)
		}
		e.rules = append(e.rules, c)
	}
	return e, nil
}

// Len reports how many rules are active.
func (e *Engine) Len() int { return len(e.rules) }

// subject is a process prepared for matching (computed once per process).
type subject struct {
	p           event.Process
	name        string // lower-case process name
	original    string // lower-case PE OriginalFileName without ".mui", or ""
	path        string // lower-case executable path
	parent      string // lower-case parent name if verified
	parentKnown bool
	cmd         string // normalised command line
	decoded     string // normalised -EncodedCommand payload, or ""
	creator     string // lower-case creator name, or ""
	creatorPath string // lower-case creator path, or ""
	dir         string // lower-case folder of path, or ""
	creatorDir  string // lower-case folder of creatorPath, or ""
}

func newSubject(p event.Process) subject {
	s := subject{
		p:    p,
		name: strings.ToLower(p.Name),
		path: normPath(p.Executable),
		cmd:  NormalizeCommandLine(p.CommandLine),

		creator:     strings.ToLower(p.CreatorName),
		creatorPath: normPath(p.CreatorExecutable),
	}
	s.dir, s.creatorDir = dirOf(s.path), dirOf(s.creatorPath)
	if p.PE != nil {
		s.original = normOriginal(p.PE.OriginalFileName)
	}
	if p.ParentStatus == lineage.StatusVerified && p.Parent != nil {
		s.parentKnown = true
		s.parent = strings.ToLower(p.Parent.Name)
	}
	if isPowerShell(s.name, s.original) {
		s.decoded = NormalizeCommandLine(DecodePowerShell(p.CommandLine))
	}
	return s
}

// Evaluate returns matching detections (highest score first) and a 0-100
// risk score: the top score plus 5 for each additional detection.
func (e *Engine) Evaluate(p event.Process) ([]event.Detection, int) {
	s := newSubject(p)
	var dets []event.Detection
	for _, r := range e.rules {
		reason, ok := r.match.eval(s)
		if !ok {
			continue
		}
		if r.excepted(s) {
			continue
		}
		dets = append(dets, event.Detection{
			RuleID: r.ID, Title: r.Title, Severity: r.Severity,
			Score: r.Score, Attack: r.Attack, Reason: reason,
		})
	}
	if len(dets) == 0 {
		return nil, 0
	}
	sort.SliceStable(dets, func(i, j int) bool { return dets[i].Score > dets[j].Score })
	score := min(dets[0].Score+5*(len(dets)-1), 100)
	return dets, score
}

// excepted reports whether any except block matches.
func (r compiled) excepted(s subject) bool {
	for _, ex := range r.except {
		if _, ok := ex.eval(s); ok {
			return true
		}
	}
	return false
}

// isEmpty reports whether a block sets no condition. Every Match field is
// omitempty, so an empty block marshals to {}; an empty list ("name": [])
// counts as unset too.
func isEmpty(m Match) bool {
	b, err := json.Marshal(m)
	return err == nil && string(b) == "{}"
}

// eval reports whether every set condition holds, and why.
func (m compiledMatch) eval(s subject) (string, bool) {
	var why []string

	if len(m.Name) > 0 {
		switch {
		case inFold(s.name, m.Name):
			why = append(why, "process "+s.p.Name)
		case s.original != "" && inFold(s.original, m.Name):
			why = append(why, fmt.Sprintf("process %s (originally %s)", s.p.Name, s.original))
		default:
			return "", false
		}
	}
	if len(m.NameNot) > 0 && inFold(s.name, m.NameNot) {
		return "", false
	}
	if len(m.RenamedFrom) > 0 {
		if s.original == "" || s.original == s.name || !inFold(s.original, m.RenamedFrom) {
			return "", false
		}
		why = append(why, fmt.Sprintf("renamed copy of %s running as %s", s.original, s.p.Name))
	}
	if len(m.ParentName) > 0 {
		if !s.parentKnown || !inFold(s.parent, m.ParentName) {
			return "", false
		}
		why = append(why, "parent "+s.p.Parent.Name)
	}
	if len(m.ParentNameNot) > 0 {
		if !s.parentKnown || inFold(s.parent, m.ParentNameNot) {
			return "", false
		}
		why = append(why, fmt.Sprintf("unexpected parent %s (expected %s)", s.p.Parent.Name, strings.Join(m.ParentNameNot, " or ")))
	}
	if len(m.PathPrefix) > 0 {
		if s.path == "" || !hasAnyPrefix(s.path, m.PathPrefix) {
			return "", false
		}
		why = append(why, "running from "+s.p.Executable)
	}
	if len(m.PathPrefixNot) > 0 {
		if s.path == "" || hasAnyPrefix(s.path, m.PathPrefixNot) {
			return "", false
		}
		why = append(why, "running from "+s.p.Executable)
	}
	if len(m.Dir) > 0 {
		if s.dir == "" || !inFold(s.dir, m.Dir) {
			return "", false
		}
		why = append(why, "running from "+s.p.Executable)
	}
	if len(m.DirNot) > 0 {
		if s.dir == "" || inFold(s.dir, m.DirNot) {
			return "", false
		}
		why = append(why, "running from "+s.p.Executable)
	}
	if len(m.PathContains) > 0 {
		hit := ""
		for _, v := range m.PathContains {
			if s.path != "" && strings.Contains(s.path, strings.ToLower(v)) {
				hit = v
				break
			}
		}
		if hit == "" {
			return "", false
		}
		why = append(why, "path contains "+hit)
	}
	if len(m.cmd) > 0 {
		hit := ""
		for _, re := range m.cmd {
			pattern := strings.TrimPrefix(re.String(), "(?i)")
			if s.cmd != "" && re.MatchString(s.cmd) {
				hit = "command line matches " + pattern
				break
			}
			if s.decoded != "" && re.MatchString(s.decoded) {
				hit = "decoded -EncodedCommand payload matches " + pattern
				break
			}
		}
		if hit == "" {
			return "", false
		}
		why = append(why, hit)
	}
	if len(m.NameLookalike) > 0 {
		edits := max(m.LookalikeEdits, 1)
		target := lookalike(s.name, m.NameLookalike, edits)
		if target == "" {
			return "", false
		}
		unit := "edit"
		if edits > 1 {
			unit = "edits"
		}
		why = append(why, fmt.Sprintf("name %q resembles %s (%d %s away)", s.p.Name, target, edits, unit))
	}
	if m.NameNonASCII {
		if !hasNonASCII(s.p.Name) {
			return "", false
		}
		why = append(why, fmt.Sprintf("name %q contains non-ASCII characters", s.p.Name))
	}
	if len(m.ParentStatus) > 0 {
		if !inFold(s.p.ParentStatus, m.ParentStatus) {
			return "", false
		}
		why = append(why, "parent status "+s.p.ParentStatus)
	}
	if m.ParentSpoofed {
		// PIDs 0 and 4 are the kernel, which creates the first processes itself.
		if s.p.CreatorPID <= 4 || s.p.PPID <= 0 || s.p.CreatorPID == s.p.PPID {
			return "", false
		}
		creator := fmt.Sprintf("PID %d", s.p.CreatorPID)
		if s.p.CreatorName != "" {
			creator = fmt.Sprintf("%s (PID %d)", s.p.CreatorName, s.p.CreatorPID)
		}
		parent := fmt.Sprintf("PID %d", s.p.PPID)
		if s.parentKnown {
			parent = fmt.Sprintf("%s (PID %d)", s.p.Parent.Name, s.p.PPID)
		}
		why = append(why, fmt.Sprintf("created by %s but claims parent %s", creator, parent))
	}
	if len(m.CreatorName) > 0 {
		if s.creator == "" || !inFold(s.creator, m.CreatorName) {
			return "", false
		}
		why = append(why, "creator "+s.p.CreatorName)
	}
	if len(m.CreatorPathPrefix) > 0 {
		if s.creatorPath == "" || !hasAnyPrefix(s.creatorPath, m.CreatorPathPrefix) {
			return "", false
		}
		why = append(why, "creator running from "+s.p.CreatorExecutable)
	}
	if len(m.CreatorDir) > 0 {
		if s.creatorDir == "" || !inFold(s.creatorDir, m.CreatorDir) {
			return "", false
		}
		why = append(why, "creator running from "+s.p.CreatorExecutable)
	}
	if len(why) == 0 { // a block with no conditions never matches
		return "", false
	}
	return strings.Join(why, "; "), true
}

func normPath(p string) string {
	p = strings.TrimPrefix(p, `\\?\`)
	return strings.ToLower(p)
}

// dirOf returns the folder part of a normalised path ("" if there is none).
func dirOf(p string) string {
	i := strings.LastIndexAny(p, `\/`)
	if i <= 0 {
		return ""
	}
	return p[:i]
}

// normDirs lower-cases folder values and drops trailing separators, so
// "C:\Windows\System32\" and "c:\windows\system32" mean the same.
func normDirs(list []string) []string {
	out := make([]string, 0, len(list))
	for _, d := range list {
		out = append(out, strings.TrimRight(strings.ToLower(strings.TrimSpace(d)), `\/`))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// normOriginal lower-cases an OriginalFileName and strips the ".mui" that
// some Windows binaries carry (powershell.exe reports "PowerShell.EXE.MUI").
func normOriginal(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimSuffix(s, ".mui")
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, pre := range prefixes {
		if strings.HasPrefix(s, strings.ToLower(pre)) {
			return true
		}
	}
	return false
}

func inFold(s string, list []string) bool {
	for _, v := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

func hasNonASCII(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII {
			return true
		}
	}
	return false
}

// lookalike returns the protected name that name imitates, if any: a
// different name exactly edits edits away, where an edit is one changed,
// added, removed or swapped-neighbour character. With edits = 1 that catches
// typosquats such as scvhost.exe (swap), svhost.exe (missing letter),
// svch0st.exe and "lsass .exe". Real Windows binaries such as sihost.exe and
// LsaIso.exe are two edits away, so rules using edits = 2 should exclude the
// Windows system folders. Names that are themselves protected (lsass.exe vs
// csrss.exe) never count.
func lookalike(name string, protected []string, edits int) string {
	for _, t := range protected {
		if name == strings.ToLower(t) {
			return ""
		}
	}
	for _, t := range protected {
		t = strings.ToLower(t)
		if editDistance(name, t) == edits {
			return t
		}
	}
	return ""
}

// editDistance is the optimal string alignment distance: Levenshtein plus
// transposition of two adjacent characters counted as a single edit.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	d := make([][]int, len(ra)+1)
	for i := range d {
		d[i] = make([]int, len(rb)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(ra)][len(rb)]
}
