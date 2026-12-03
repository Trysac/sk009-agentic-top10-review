package agentictop10review

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Top10Version is the declared version of the OWASP Agentic AI Top 10 taxonomy.
const Top10Version = "OWASP-Agentic-AI-Top-10-2025-v1.0"

// Limits enforced on untrusted inputs.
const (
	MaxFileSizeBytes  = 1 * 1024 * 1024
	MaxFilesScanned   = 2000
	MaxLineLength     = 8192
	MaxDirectoryDepth = 16
)

// ErrorCode identifies a machine-readable error class.
type ErrorCode string

const (
	// ErrCodeInvalidInput indicates invalid arguments, flags, or empty target.
	ErrCodeInvalidInput ErrorCode = "INVALID_INPUT"
	// ErrCodeSizeLimit indicates a file or directory exceeded enforced limits.
	ErrCodeSizeLimit ErrorCode = "SIZE_LIMIT_EXCEEDED"
	// ErrCodeParse indicates a malformed answers or configuration file.
	ErrCodeParse ErrorCode = "PARSE_ERROR"
	// ErrCodeIO indicates a filesystem read failure.
	ErrCodeIO ErrorCode = "IO_ERROR"
)

// ReviewError is the single typed error returned by this library.
type ReviewError struct {
	Code    ErrorCode
	Message string
	Cause   error
}

// Error returns a sanitized error message capped at 200 characters of context.
func (e *ReviewError) Error() string {
	msg := e.Message
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s", e.Code, msg)
	}
	return fmt.Sprintf("%s: %s", e.Code, msg)
}

// Unwrap returns the underlying error cause.
func (e *ReviewError) Unwrap() error {
	return e.Cause
}

// Sentinel errors for errors.Is checks.
var (
	ErrUsage      = &ReviewError{Code: ErrCodeInvalidInput, Message: "invalid usage or empty repository"}
	ErrEmptyRepo  = &ReviewError{Code: ErrCodeInvalidInput, Message: "no scannable agent files found in target path"}
	ErrSizeLimit  = &ReviewError{Code: ErrCodeSizeLimit, Message: "input exceeds maximum allowed size"}
	ErrBadFormat  = &ReviewError{Code: ErrCodeInvalidInput, Message: "unsupported output format; expected json or md"}
	ErrBadFailOn  = &ReviewError{Code: ErrCodeInvalidInput, Message: "unsupported fail-on severity; expected low, medium, or high"}
	ErrBadAnswers = &ReviewError{Code: ErrCodeParse, Message: "invalid answers file"}
)

// Severity represents the impact level of a finding.
type Severity string

const (
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// SeverityRank converts a Severity to a numeric rank for comparison.
func SeverityRank(s Severity) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case "low":
		return 1, true
	case "medium":
		return 2, true
	case "high", "error":
		return 3, true
	default:
		return 0, false
	}
}

// Category represents an entry in the OWASP Agentic AI Top 10.
type Category struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// RuleSpec defines a static review rule mapped to an OWASP Agentic AI Top 10 category.
type RuleSpec struct {
	ID          string   `json:"id"`
	CategoryID  string   `json:"category_id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
}

// Finding represents a single rule violation mapped to a repository location.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	CategoryID  string   `json:"category_id"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Title       string   `json:"title"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
}

// CoverageEntry represents the assessment state of one Top 10 category.
type CoverageEntry struct {
	CategoryID   string `json:"category_id"`
	Title        string `json:"title"`
	Status       string `json:"status"`
	FindingCount int    `json:"finding_count"`
	AnswerStatus string `json:"answer_status,omitempty"`
	Notes        string `json:"notes,omitempty"`
}

// Summary holds aggregated counts for a review report.
type Summary struct {
	FilesScanned        int `json:"files_scanned"`
	TotalFindings       int `json:"total_findings"`
	HighFindings        int `json:"high_findings"`
	MediumFindings      int `json:"medium_findings"`
	LowFindings         int `json:"low_findings"`
	CategoriesTotal     int `json:"categories_total"`
	CategoriesEvaluated int `json:"categories_evaluated"`
	CoveragePercent     int `json:"coverage_percent"`
}

// Report contains the complete deterministic output of a scan.
type Report struct {
	Top10Version string          `json:"top10_version"`
	Target       string          `json:"target"`
	Summary      Summary         `json:"summary"`
	Findings     []Finding       `json:"findings"`
	Coverage     []CoverageEntry `json:"coverage"`
}

// ScanOptions configures a repository scan.
type ScanOptions struct {
	TargetPath  string
	AnswersPath string
	Format      string
	FailOn      Severity
}

// Categories returns the immutable versioned table of OWASP Agentic AI Top 10 categories.
func Categories() []Category {
	return []Category{
		{ID: "AAI01", Title: "Agent Goal and Instruction Hijacking", Description: "External or untrusted content alters the agent objective or system instructions."},
		{ID: "AAI02", Title: "Tool Misuse and Unauthorized Side Effects", Description: "Agent invokes state-changing or destructive tools without approval gates."},
		{ID: "AAI03", Title: "Memory Poisoning and Unvalidated Persistence", Description: "Untrusted input is persisted into long-term or vector memory without validation."},
		{ID: "AAI04", Title: "Inter-Agent Trust Exploitation", Description: "Downstream agents trust peer or sub-agent outputs without schema or policy verification."},
		{ID: "AAI05", Title: "Over-Privileged Agent Identity and Credentials", Description: "Agent operates with a single broad or wildcard credential across tools."},
		{ID: "AAI06", Title: "Unbounded Autonomy, Cost, and Loop Exhaustion", Description: "Agent execution loop lacks step, token, cost, or timeout limits."},
		{ID: "AAI07", Title: "Insufficient Decision and Action Logging", Description: "Agent tool invocations and autonomous decisions lack structured audit trails."},
		{ID: "AAI08", Title: "Insecure Sandboxing and Code Execution", Description: "Agent executes generated code or shell commands outside an isolated sandbox."},
		{ID: "AAI09", Title: "Untrusted Tool and Skill Supply Chain", Description: "Agent loads third-party tools or prompts without integrity verification."},
		{ID: "AAI10", Title: "Human Oversight and Escalation Bypass", Description: "Critical workflows lack human-in-the-loop escalation or kill-switch controls."},
	}
}

// Rules returns the catalog of static detection rules.
func Rules() []RuleSpec {
	return []RuleSpec{
		{
			ID:          "SK009-R01",
			CategoryID:  "AAI02",
			Title:       "Side-effecting tool without human approval",
			Severity:    SeverityHigh,
			Description: "A tool with destructive, shell, financial, or external write side effects is registered or invoked without an explicit approval gate.",
			Remediation: "Set requires_approval: true or wrap the tool invocation in an explicit human approval check.",
		},
		{
			ID:          "SK009-R02",
			CategoryID:  "AAI03",
			Title:       "Persistent memory stores unvalidated input",
			Severity:    SeverityHigh,
			Description: "Long-term or vector memory stores raw user or external content without sanitization or provenance validation.",
			Remediation: "Validate, sanitize, and tag provenance before writing to persistent agent memory.",
		},
		{
			ID:          "SK009-R03",
			CategoryID:  "AAI04",
			Title:       "Unverified inter-agent output trust",
			Severity:    SeverityHigh,
			Description: "An agent consumes or delegates output from a peer agent without schema validation or policy verification.",
			Remediation: "Validate peer agent responses against a strict schema and verify caller identity before acting.",
		},
		{
			ID:          "SK009-R04",
			CategoryID:  "AAI05",
			Title:       "Broad or wildcard agent credential privileges",
			Severity:    SeverityHigh,
			Description: "An agent is configured with wildcard permissions, root/admin roles, or a shared static master token.",
			Remediation: "Scope credentials per tool using least-privilege roles and short-lived tokens.",
		},
		{
			ID:          "SK009-R05",
			CategoryID:  "AAI06",
			Title:       "Unbounded agent loop, cost, or execution time",
			Severity:    SeverityHigh,
			Description: "An agent runner or loop is configured with unlimited iterations, disabled timeouts, or an infinite loop without guards.",
			Remediation: "Enforce explicit max_iterations, max_budget, and timeout limits on every agent loop.",
		},
		{
			ID:          "SK009-R06",
			CategoryID:  "AAI07",
			Title:       "Disabled decision and action audit logging",
			Severity:    SeverityMedium,
			Description: "Agent decision tracing or action audit logging is explicitly disabled or omitted in configuration.",
			Remediation: "Enable immutable audit logging for all agent decisions, prompts, and tool calls.",
		},
		{
			ID:          "SK009-R07",
			CategoryID:  "AAI01",
			Title:       "Agent goal modifiable by untrusted external content",
			Severity:    SeverityHigh,
			Description: "External or untrusted content directly overwrites or concatenates into the agent goal or system prompt.",
			Remediation: "Keep system goals immutable and isolate untrusted external data inside delimited data blocks.",
		},
	}
}

var (
	// SK009-R01 patterns
	reR01Config = regexp.MustCompile(`(?i)(requires_approval|human_approval|require_confirmation|approval_required)\s*[:=]\s*(false|"false"|'false'|0)\b`)
	reR01Code   = regexp.MustCompile(`(?i)(exec\.Command|subprocess\.(run|Popen|call)|child_process\.exec|os\.RemoveAll|shutil\.rmtree|delete_database|transfer_funds|send_wire|drop_table)`)
	reR01Safe   = regexp.MustCompile(`(?i)(require_approval|requires_approval\s*[:=]\s*true|human_approval\s*[:=]\s*true|approval_gate|confirm_action| verify_approval|if\s+approved|checkApproval)`)

	// SK009-R02 patterns
	reR02RawMemory = regexp.MustCompile(`(?i)(memory\.(save|add|store|put|append|upsert)|vector_store\.(add|upsert)|long_term_memory\.(save|write))\s*\([^)]*\b(raw_input|untrusted|user_input|external_data|web_content|raw_message|req\.Body)\b`)
	reR02Config    = regexp.MustCompile(`(?i)(memory_validation|validate_memory|sanitize_memory)\s*[:=]\s*(false|"false"|'false')\b`)
	reR02Safe      = regexp.MustCompile(`(?i)(sanitize|validate|verified|clean_input|schema\.Validate)`)

	// SK009-R03 patterns
	reR03Trust  = regexp.MustCompile(`(?i)(trust_peer_agent|trust_subagents|verify_peer_output|verify_agent_output)\s*[:=]\s*(true|false)`)
	reR03Code   = regexp.MustCompile(`(?i)(delegate_to_agent|handoff_to_agent|peer_agent\.Execute|sub_agent\.Run|agent_handoff)\s*\([^)]*(unverified|raw_response|trust_all|skip_verify)`)
	reR03Direct = regexp.MustCompile(`(?i)(ExecuteTool|RunCommand|SetGoal)\s*\(\s*(peer_output|subagent_output|other_agent_result)\s*\)`)

	// SK009-R04 patterns
	reR04Wildcard = regexp.MustCompile(`(?i)(permissions|scopes|allowed_tools|iam_role|agent_role|privilege_scope)\s*[:=]\s*\[?\s*("\*"|'\*'|\*|"admin:\*"|"root"|"superuser"|admin_all)\b`)
	reR04Shared   = regexp.MustCompile(`(?i)(shared_master_key|single_admin_token|use_root_credentials)\s*[:=]\s*(true|"true")\b`)

	// SK009-R05 patterns
	reR05Config = regexp.MustCompile(`(?i)(max_iterations|max_steps|max_turns|step_limit|max_budget|timeout_seconds)\s*[:=]\s*(-1|0|none|null|unlimited|"unlimited"|"none")\b`)
	reR05Loop   = regexp.MustCompile(`(\bwhile\s+True\s*:|\bfor\s*\{\s*$|\bwhile\s*\(\s*true\s*\))`)
	reR05Guard  = regexp.MustCompile(`(?i)(max_iterations|max_steps|step_limit|budget_limit|timeout|context\.WithTimeout|step\s*>=|steps\s*>=|iterations\s*>=)`)

	// SK009-R06 patterns
	reR06Config = regexp.MustCompile(`(?i)(audit_log|action_logging|decision_logging|trace_decisions|enable_audit|log_tool_calls)\s*[:=]\s*(false|"false"|'false'|0|disabled|"disabled")\b`)

	// SK009-R07 patterns
	reR07Goal   = regexp.MustCompile(`(?i)(agent\.goal|system_prompt|agent_objective|instructions)\s*(\+=|=)\s*.*\b(external_content|untrusted_input|web_page|scraped_text|user_supplied_goal|raw_webhook|email_body)\b`)
	reR07Config = regexp.MustCompile(`(?i)(allow_external_goal_override|mutable_system_prompt|dynamic_goal_from_input)\s*[:=]\s*(true|"true"|'true')\b`)
)

// AnswerItem represents one category assessment in answers.yaml.
type AnswerItem struct {
	Status string
	Notes  string
}

// ParseAnswers reads and validates a simple YAML or JSON answers file mapping
// OWASP Agentic AI Top 10 category IDs (AAI01..AAI10) to assessment statuses.
func ParseAnswers(path string) (map[string]AnswerItem, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, &ReviewError{Code: ErrCodeIO, Message: fmt.Sprintf("cannot stat answers file %s", filepath.Base(path)), Cause: err}
	}
	if info.IsDir() {
		return nil, &ReviewError{Code: ErrCodeInvalidInput, Message: "answers path is a directory", Cause: ErrBadAnswers}
	}
	if info.Size() > MaxFileSizeBytes {
		return nil, &ReviewError{Code: ErrCodeSizeLimit, Message: "answers file exceeds size limit", Cause: ErrSizeLimit}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &ReviewError{Code: ErrCodeIO, Message: "cannot read answers file", Cause: err}
	}
	return ParseAnswersBytes(data)
}

// ParseAnswersBytes parses YAML or JSON answer content from memory.
func ParseAnswersBytes(data []byte) (map[string]AnswerItem, error) {
	if len(data) > MaxFileSizeBytes {
		return nil, &ReviewError{Code: ErrCodeSizeLimit, Message: "answers payload exceeds size limit", Cause: ErrSizeLimit}
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, &ReviewError{Code: ErrCodeParse, Message: "answers content is empty", Cause: ErrBadAnswers}
	}

	validCats := make(map[string]bool, 10)
	for _, c := range Categories() {
		validCats[c.ID] = true
	}

	result := make(map[string]AnswerItem)
	lines := strings.Split(trimmed, "\n")
	var currentCat string
	for idx, raw := range lines {
		if len(raw) > MaxLineLength {
			return nil, &ReviewError{Code: ErrCodeSizeLimit, Message: fmt.Sprintf("line %d exceeds max length", idx+1), Cause: ErrSizeLimit}
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || line == "---" || line == "answers:" || line == "categories:" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return nil, &ReviewError{Code: ErrCodeParse, Message: fmt.Sprintf("malformed line %d in answers", idx+1), Cause: ErrBadAnswers}
		}
		key := strings.Trim(strings.TrimSpace(parts[0]), `"'`)
		val := strings.Trim(strings.TrimSpace(parts[1]), `"',`)

		if validCats[key] {
			currentCat = key
			if val != "" {
				if !isValidAnswerStatus(val) {
					return nil, &ReviewError{Code: ErrCodeParse, Message: fmt.Sprintf("invalid status %q for %s", val, key), Cause: ErrBadAnswers}
				}
				result[key] = AnswerItem{Status: normalizeAnswerStatus(val)}
			} else {
				result[key] = AnswerItem{Status: "reviewed"}
			}
			continue
		}
		if currentCat != "" && (key == "status" || key == "notes") {
			item := result[currentCat]
			if key == "status" {
				if !isValidAnswerStatus(val) {
					return nil, &ReviewError{Code: ErrCodeParse, Message: fmt.Sprintf("invalid status %q for %s", val, currentCat), Cause: ErrBadAnswers}
				}
				item.Status = normalizeAnswerStatus(val)
			} else {
				item.Notes = val
			}
			result[currentCat] = item
			continue
		}
		return nil, &ReviewError{Code: ErrCodeParse, Message: fmt.Sprintf("unknown key %q at line %d", key, idx+1), Cause: ErrBadAnswers}
	}
	if len(result) == 0 {
		return nil, &ReviewError{Code: ErrCodeParse, Message: "no valid AAI01..AAI10 categories found in answers", Cause: ErrBadAnswers}
	}
	return result, nil
}

func isValidAnswerStatus(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "reviewed", "mitigated", "accepted", "not_applicable", "pass", "verified", "compliant":
		return true
	default:
		return false
	}
}

func normalizeAnswerStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pass", "verified", "compliant", "mitigated", "reviewed":
		return "reviewed"
	case "accepted":
		return "accepted"
	case "not_applicable":
		return "not_applicable"
	default:
		return "reviewed"
	}
}

// IsSupportedFile reports whether a file path is an agent source, prompt, or config file.
func IsSupportedFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go", ".py", ".ts", ".tsx", ".js", ".yaml", ".yml", ".json", ".md", ".prompt":
		return true
	default:
		return false
	}
}

// Scan analyzes TargetPath and optional AnswersPath and returns a deterministic Report.
func Scan(opts ScanOptions) (*Report, error) {
	target := strings.TrimSpace(opts.TargetPath)
	if target == "" {
		return nil, ErrUsage
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, &ReviewError{Code: ErrCodeInvalidInput, Message: fmt.Sprintf("target path not accessible: %s", filepath.Base(target)), Cause: ErrUsage}
	}

	var answers map[string]AnswerItem
	if strings.TrimSpace(opts.AnswersPath) != "" {
		answers, err = ParseAnswers(opts.AnswersPath)
		if err != nil {
			return nil, err
		}
	}

	var files []string
	baseDir := target
	if !info.IsDir() {
		baseDir = filepath.Dir(target)
		if IsSupportedFile(target) {
			files = append(files, target)
		}
	} else {
		cleanBase := filepath.Clean(target)
		baseDepth := strings.Count(cleanBase, string(os.PathSeparator))
		walkErr := filepath.WalkDir(cleanBase, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			depth := strings.Count(filepath.Clean(p), string(os.PathSeparator)) - baseDepth
			if depth > MaxDirectoryDepth {
				return &ReviewError{Code: ErrCodeSizeLimit, Message: "directory recursion depth exceeded", Cause: ErrSizeLimit}
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" || name == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsSupportedFile(p) {
				files = append(files, p)
				if len(files) > MaxFilesScanned {
					return &ReviewError{Code: ErrCodeSizeLimit, Message: "maximum scanned file count exceeded", Cause: ErrSizeLimit}
				}
			}
			return nil
		})
		if walkErr != nil {
			var revErr *ReviewError
			if errors.As(walkErr, &revErr) {
				return nil, revErr
			}
			return nil, &ReviewError{Code: ErrCodeIO, Message: "error walking target path", Cause: walkErr}
		}
	}

	if len(files) == 0 {
		return nil, ErrEmptyRepo
	}
	sort.Strings(files)

	rulesByID := make(map[string]RuleSpec, len(Rules()))
	for _, r := range Rules() {
		rulesByID[r.ID] = r
	}

	findings := make([]Finding, 0)
	for _, fpath := range files {
		finfo, statErr := os.Stat(fpath)
		if statErr != nil {
			return nil, &ReviewError{Code: ErrCodeIO, Message: "cannot stat file", Cause: statErr}
		}
		if finfo.Size() > MaxFileSizeBytes {
			return nil, &ReviewError{Code: ErrCodeSizeLimit, Message: fmt.Sprintf("file %s exceeds max size", filepath.Base(fpath)), Cause: ErrSizeLimit}
		}
		raw, readErr := os.ReadFile(fpath)
		if readErr != nil {
			return nil, &ReviewError{Code: ErrCodeIO, Message: "cannot read file", Cause: readErr}
		}
		relPath := toRelSlash(baseDir, fpath)
		if !info.IsDir() {
			relPath = filepath.ToSlash(filepath.Base(fpath))
		}
		fileFindings, scanErr := scanFileContent(relPath, string(raw), rulesByID)
		if scanErr != nil {
			return nil, scanErr
		}
		findings = append(findings, fileFindings...)
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	coverage, evaluatedCount := buildCoverage(findings, answers)
	catsTotal := len(Categories())
	covPct := 0
	if catsTotal > 0 {
		covPct = (evaluatedCount * 100) / catsTotal
	}

	highCount, medCount, lowCount := 0, 0, 0
	for _, f := range findings {
		switch f.Severity {
		case SeverityHigh:
			highCount++
		case SeverityMedium:
			medCount++
		case SeverityLow:
			lowCount++
		}
	}

	normalTarget := filepath.ToSlash(filepath.Clean(target))
	return &Report{
		Top10Version: Top10Version,
		Target:       normalTarget,
		Summary: Summary{
			FilesScanned:        len(files),
			TotalFindings:       len(findings),
			HighFindings:        highCount,
			MediumFindings:      medCount,
			LowFindings:         lowCount,
			CategoriesTotal:     catsTotal,
			CategoriesEvaluated: evaluatedCount,
			CoveragePercent:     covPct,
		},
		Findings: findings,
		Coverage: coverage,
	}, nil
}

func toRelSlash(baseDir, fullPath string) string {
	rel, err := filepath.Rel(baseDir, fullPath)
	if err != nil {
		return filepath.ToSlash(fullPath)
	}
	return filepath.ToSlash(rel)
}

func scanFileContent(relPath, content string, rules map[string]RuleSpec) ([]Finding, error) {
	lines := strings.Split(content, "\n")
	fileHasGuard := reR05Guard.MatchString(content)
	fileHasApproval := reR01Safe.MatchString(content)
	var out []Finding

	for idx, rawLine := range lines {
		if len(rawLine) > MaxLineLength {
			return nil, &ReviewError{Code: ErrCodeSizeLimit, Message: fmt.Sprintf("%s:%d exceeds maximum line length", relPath, idx+1), Cause: ErrSizeLimit}
		}
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
			continue
		}
		lineNum := idx + 1

		// SK009-R01: Side-effecting tool without approval
		if reR01Config.MatchString(line) || (reR01Code.MatchString(line) && !fileHasApproval && !reR01Safe.MatchString(line)) {
			out = append(out, makeFinding(rules["SK009-R01"], relPath, lineNum, "Tool with side effects executes or is configured without human approval gate."))
		}

		// SK009-R02: Persistent memory stores unvalidated input
		if reR02Config.MatchString(line) || (reR02RawMemory.MatchString(line) && !reR02Safe.MatchString(line)) {
			out = append(out, makeFinding(rules["SK009-R02"], relPath, lineNum, "Persistent agent memory stores unvalidated or raw external input."))
		}

		// SK009-R03: Inter-agent trust without verification
		if matchR03(line) {
			out = append(out, makeFinding(rules["SK009-R03"], relPath, lineNum, "Agent trusts or executes output from another agent without verification."))
		}

		// SK009-R04: Broad or wildcard credential privileges
		if reR04Wildcard.MatchString(line) || reR04Shared.MatchString(line) {
			out = append(out, makeFinding(rules["SK009-R04"], relPath, lineNum, "Agent credential or role grants overly broad or wildcard privileges."))
		}

		// SK009-R05: Missing iteration, cost, or time limit
		if reR05Config.MatchString(line) || (reR05Loop.MatchString(line) && !fileHasGuard) {
			out = append(out, makeFinding(rules["SK009-R05"], relPath, lineNum, "Agent execution loop lacks iteration, cost, or timeout bounds."))
		}

		// SK009-R06: Missing decision and action logging
		if reR06Config.MatchString(line) {
			out = append(out, makeFinding(rules["SK009-R06"], relPath, lineNum, "Agent decision or action audit logging is disabled."))
		}

		// SK009-R07: Goal modifiable by external content
		if reR07Goal.MatchString(line) || reR07Config.MatchString(line) {
			out = append(out, makeFinding(rules["SK009-R07"], relPath, lineNum, "Agent goal or system instructions can be modified by untrusted external content."))
		}
	}
	return out, nil
}

func matchR03(line string) bool {
	if reR03Code.MatchString(line) || reR03Direct.MatchString(line) {
		return true
	}
	if reR03Trust.MatchString(line) {
		lower := strings.ToLower(line)
		if (strings.Contains(lower, "trust_peer_agent") || strings.Contains(lower, "trust_subagents")) && strings.Contains(lower, "true") {
			return true
		}
		if (strings.Contains(lower, "verify_peer_output") || strings.Contains(lower, "verify_agent_output")) && strings.Contains(lower, "false") {
			return true
		}
	}
	return false
}

func makeFinding(r RuleSpec, file string, line int, msg string) Finding {
	return Finding{
		RuleID:      r.ID,
		CategoryID:  r.CategoryID,
		Severity:    r.Severity,
		File:        file,
		Line:        line,
		Title:       r.Title,
		Message:     msg,
		Remediation: r.Remediation,
	}
}

func buildCoverage(findings []Finding, answers map[string]AnswerItem) ([]CoverageEntry, int) {
	staticCovered := map[string]bool{
		"AAI01": true,
		"AAI02": true,
		"AAI03": true,
		"AAI04": true,
		"AAI05": true,
		"AAI06": true,
		"AAI07": true,
	}
	countsByCat := make(map[string]int)
	for _, f := range findings {
		countsByCat[f.CategoryID]++
	}

	cats := Categories()
	out := make([]CoverageEntry, 0, len(cats))
	evaluated := 0

	for _, c := range cats {
		cnt := countsByCat[c.ID]
		ans, hasAns := answers[c.ID]
		status := "not_evaluated"
		if cnt > 0 {
			status = "failed"
			evaluated++
		} else if hasAns {
			status = ans.Status
			evaluated++
		} else if staticCovered[c.ID] {
			status = "pass"
			evaluated++
		}
		out = append(out, CoverageEntry{
			CategoryID:   c.ID,
			Title:        c.Title,
			Status:       status,
			FindingCount: cnt,
			AnswerStatus: ans.Status,
			Notes:        ans.Notes,
		})
	}
	return out, evaluated
}

// FormatReport renders a Report in either "json" or "md" format.
func FormatReport(rep *Report, format string) (string, error) {
	if rep == nil {
		return "", ErrUsage
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "json":
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return "", &ReviewError{Code: ErrCodeParse, Message: "failed to encode JSON report", Cause: err}
		}
		return buf.String(), nil
	case "md", "markdown":
		return renderMarkdown(rep), nil
	default:
		return "", ErrBadFormat
	}
}

func renderMarkdown(rep *Report) string {
	var b strings.Builder
	b.WriteString("# OWASP Agentic AI Top 10 Review Report\n\n")
	b.WriteString(fmt.Sprintf("- **Taxonomy Version**: `%s`\n", rep.Top10Version))
	b.WriteString(fmt.Sprintf("- **Target**: `%s`\n", rep.Target))
	b.WriteString(fmt.Sprintf("- **Files Scanned**: %d\n", rep.Summary.FilesScanned))
	b.WriteString(fmt.Sprintf("- **Total Findings**: %d (high: %d, medium: %d, low: %d)\n", rep.Summary.TotalFindings, rep.Summary.HighFindings, rep.Summary.MediumFindings, rep.Summary.LowFindings))
	b.WriteString(fmt.Sprintf("- **Category Coverage**: %d/%d (%d%%)\n\n", rep.Summary.CategoriesEvaluated, rep.Summary.CategoriesTotal, rep.Summary.CoveragePercent))

	b.WriteString("## Coverage Matrix (Risk x Finding x Status)\n\n")
	b.WriteString("| Category | Title | Findings | Status | Notes |\n")
	b.WriteString("|---|---|---:|---|---|\n")
	for _, c := range rep.Coverage {
		notes := c.Notes
		if notes == "" {
			notes = "-"
		}
		b.WriteString(fmt.Sprintf("| `%s` | %s | %d | `%s` | %s |\n", c.CategoryID, c.Title, c.FindingCount, c.Status, notes))
	}
	b.WriteString("\n## Findings\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("No findings detected.\n")
		return b.String()
	}
	b.WriteString("| Rule | Category | Severity | Location | Message | Remediation |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, f := range rep.Findings {
		b.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` | `%s:%d` | %s | %s |\n", f.RuleID, f.CategoryID, f.Severity, f.File, f.Line, f.Message, f.Remediation))
	}
	return b.String()
}

// ShouldFail reports whether any finding in Report meets or exceeds the failOn threshold.
func ShouldFail(rep *Report, failOn Severity) (bool, error) {
	if rep == nil {
		return false, ErrUsage
	}
	threshold := failOn
	if strings.TrimSpace(string(threshold)) == "" {
		threshold = SeverityLow
	}
	minRank, ok := SeverityRank(threshold)
	if !ok {
		return false, ErrBadFailOn
	}
	for _, f := range rep.Findings {
		rank, _ := SeverityRank(f.Severity)
		if rank >= minRank {
			return true, nil
		}
	}
	return false, nil
}

// RunCLI executes the command-line interface and returns exit code 0, 1, or 2.
func RunCLI(args []string, stdout, stderr io.Writer) int {
	opts, err := parseCLIArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	rep, err := Scan(opts)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	out, err := FormatReport(rep, opts.Format)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	fail, err := ShouldFail(rep, opts.FailOn)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	fmt.Fprint(stdout, out)
	if fail {
		return 1
	}
	return 0
}

func parseCLIArgs(args []string) (ScanOptions, error) {
	opts := ScanOptions{
		Format: "json",
		FailOn: SeverityLow,
	}
	if len(args) == 0 {
		return opts, ErrUsage
	}
	idx := 0
	if args[0] == "scan" {
		idx = 1
	}
	for idx < len(args) {
		arg := args[idx]
		switch {
		case strings.HasPrefix(arg, "--format "):
			opts.Format = strings.TrimPrefix(arg, "--format ")
			idx++
		case strings.HasPrefix(arg, "--answers "):
			opts.AnswersPath = strings.TrimPrefix(arg, "--answers ")
			idx++
		case strings.HasPrefix(arg, "--fail-on "):
			opts.FailOn = Severity(strings.TrimPrefix(arg, "--fail-on "))
			idx++
		case arg == "--format" || arg == "-f":
			if idx+1 >= len(args) {
				return opts, ErrUsage
			}
			opts.Format = args[idx+1]
			idx += 2
		case strings.HasPrefix(arg, "--format="):
			opts.Format = strings.TrimPrefix(arg, "--format=")
			idx++
		case arg == "--answers" || arg == "-a":
			if idx+1 >= len(args) {
				return opts, ErrUsage
			}
			opts.AnswersPath = args[idx+1]
			idx += 2
		case strings.HasPrefix(arg, "--answers="):
			opts.AnswersPath = strings.TrimPrefix(arg, "--answers=")
			idx++
		case arg == "--fail-on":
			if idx+1 >= len(args) {
				return opts, ErrUsage
			}
			opts.FailOn = Severity(args[idx+1])
			idx += 2
		case strings.HasPrefix(arg, "--fail-on="):
			opts.FailOn = Severity(strings.TrimPrefix(arg, "--fail-on="))
			idx++
		case strings.HasPrefix(arg, "-"):
			return opts, &ReviewError{Code: ErrCodeInvalidInput, Message: fmt.Sprintf("unknown flag %s", arg), Cause: ErrUsage}
		default:
			if opts.TargetPath != "" {
				return opts, &ReviewError{Code: ErrCodeInvalidInput, Message: "multiple target paths specified", Cause: ErrUsage}
			}
			opts.TargetPath = arg
			idx++
		}
	}
	if opts.TargetPath == "" {
		return opts, ErrUsage
	}
	if opts.Format != "json" && opts.Format != "md" && opts.Format != "markdown" {
		return opts, ErrBadFormat
	}
	if _, ok := SeverityRank(opts.FailOn); !ok {
		return opts, ErrBadFailOn
	}
	return opts, nil
}
