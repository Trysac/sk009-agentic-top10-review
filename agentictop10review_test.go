package agentictop10review_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Trysac/sk009-agentic-top10-review"
)

func TestNamedFixtureCases(t *testing.T) {
	tests := []struct {
		name       string
		fixtureDir string
		wantRule   string
		wantCat    string
		wantExit   int
	}{
		{
			name:       "tool-no-approval triggers SK009-R01",
			fixtureDir: "testdata/fixtures/tool-no-approval",
			wantRule:   "SK009-R01",
			wantCat:    "AAI02",
			wantExit:   1,
		},
		{
			name:       "memory-raw triggers SK009-R02",
			fixtureDir: "testdata/fixtures/memory-raw",
			wantRule:   "SK009-R02",
			wantCat:    "AAI03",
			wantExit:   1,
		},
		{
			name:       "multi-agent-trust triggers SK009-R03",
			fixtureDir: "testdata/fixtures/multi-agent-trust",
			wantRule:   "SK009-R03",
			wantCat:    "AAI04",
			wantExit:   1,
		},
		{
			name:       "broad-privilege triggers SK009-R04",
			fixtureDir: "testdata/fixtures/broad-privilege",
			wantRule:   "SK009-R04",
			wantCat:    "AAI05",
			wantExit:   1,
		},
		{
			name:       "unbounded-loop triggers SK009-R05",
			fixtureDir: "testdata/fixtures/unbounded-loop",
			wantRule:   "SK009-R05",
			wantCat:    "AAI06",
			wantExit:   1,
		},
		{
			name:       "no-audit-log triggers SK009-R06",
			fixtureDir: "testdata/fixtures/no-audit-log",
			wantRule:   "SK009-R06",
			wantCat:    "AAI07",
			wantExit:   1,
		},
		{
			name:       "goal-hijack triggers SK009-R07",
			fixtureDir: "testdata/fixtures/goal-hijack",
			wantRule:   "SK009-R07",
			wantCat:    "AAI01",
			wantExit:   1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := agentictop10review.RunCLI([]string{"scan", tc.fixtureDir, "--format", "json"}, &out, &errBuf)
			if code != tc.wantExit {
				t.Fatalf("RunCLI(%s) exit = %d, want %d; stderr=%s", tc.fixtureDir, code, tc.wantExit, errBuf.String())
			}
			var rep agentictop10review.Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("failed to decode JSON report: %v", err)
			}
			if rep.Top10Version != agentictop10review.Top10Version {
				t.Fatalf("Top10Version = %q, want %q", rep.Top10Version, agentictop10review.Top10Version)
			}
			if len(rep.Findings) == 0 {
				t.Fatalf("expected findings for %s, got 0", tc.fixtureDir)
			}
			found := false
			for _, f := range rep.Findings {
				if f.RuleID == tc.wantRule && f.CategoryID == tc.wantCat {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected finding %s (%s) in %+v", tc.wantRule, tc.wantCat, rep.Findings)
			}
		})
	}
}

func TestAllRulesNegativeFixtures(t *testing.T) {
	negFixtures := []string{
		"testdata/fixtures/negatives/r01-safe",
		"testdata/fixtures/negatives/r02-safe",
		"testdata/fixtures/negatives/r03-safe",
		"testdata/fixtures/negatives/r04-safe",
		"testdata/fixtures/negatives/r05-safe",
		"testdata/fixtures/negatives/r06-safe",
		"testdata/fixtures/negatives/r07-safe",
	}
	for _, dir := range negFixtures {
		t.Run(dir, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := agentictop10review.RunCLI([]string{"scan", dir, "--format", "json"}, &out, &errBuf)
			if code != 0 {
				t.Fatalf("RunCLI(%s) exit = %d, want 0; out=%s stderr=%s", dir, code, out.String(), errBuf.String())
			}
			var rep agentictop10review.Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("unmarshal error: %v", err)
			}
			if len(rep.Findings) != 0 {
				t.Fatalf("expected 0 findings for %s, got %+v", dir, rep.Findings)
			}
		})
	}
}

func TestAnswersCompleteCoverageAndMarkdown(t *testing.T) {
	var outJSON, outMD, errBuf bytes.Buffer
	code := agentictop10review.RunCLI([]string{
		"scan",
		"testdata/fixtures/negatives/r01-safe",
		"--answers", "testdata/fixtures/answers-complete.yaml",
		"--format", "json",
	}, &outJSON, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (%s)", code, errBuf.String())
	}
	var rep agentictop10review.Report
	if err := json.Unmarshal(outJSON.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if rep.Summary.CoveragePercent != 100 || rep.Summary.CategoriesEvaluated != 10 {
		t.Fatalf("expected 100%% coverage (10/10), got %d%% (%d/%d)", rep.Summary.CoveragePercent, rep.Summary.CategoriesEvaluated, rep.Summary.CategoriesTotal)
	}

	codeMD := agentictop10review.RunCLI([]string{
		"scan",
		"testdata/fixtures/negatives/r01-safe",
		"--answers=testdata/fixtures/answers-complete.yaml",
		"--format=md",
		"--fail-on=high",
	}, &outMD, &errBuf)
	if codeMD != 0 {
		t.Fatalf("expected exit 0 for markdown, got %d", codeMD)
	}
	if !strings.Contains(outMD.String(), "10/10 (100%)") {
		t.Fatalf("expected 10/10 (100%%) in markdown output, got:\n%s", outMD.String())
	}
}

func TestEmptyRepoAndUsageErrors(t *testing.T) {
	emptyDir := filepath.Join(t.TempDir(), "empty-repo")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cases := [][]string{
		{},
		{"scan"},
		{"scan", emptyDir},
		{"scan", "testdata/fixtures/empty-repo"},
		{"scan", "testdata/fixtures/does-not-exist"},
		{"scan", "testdata/fixtures/tool-no-approval", "--format", "xml"},
		{"scan", "testdata/fixtures/tool-no-approval", "--fail-on", "critical"},
		{"scan", "testdata/fixtures/tool-no-approval", "--unknown"},
		{"scan", "testdata/fixtures/tool-no-approval", "extra-arg"},
		{"scan", "testdata/fixtures/tool-no-approval", "--format"},
		{"scan", "testdata/fixtures/tool-no-approval", "--answers"},
		{"scan", "testdata/fixtures/tool-no-approval", "--fail-on"},
	}

	for idx, args := range cases {
		var out, errBuf bytes.Buffer
		code := agentictop10review.RunCLI(args, &out, &errBuf)
		if code != 2 {
			t.Fatalf("case %d (%v): got exit %d, want 2", idx, args, code)
		}
	}
}

func TestDeterministicOutputAcrossTwoRuns(t *testing.T) {
	args := []string{"scan", "testdata/fixtures/tool-no-approval", "--format", "json"}
	var out1, err1, out2, err2 bytes.Buffer
	c1 := agentictop10review.RunCLI(args, &out1, &err1)
	c2 := agentictop10review.RunCLI(args, &out2, &err2)
	if c1 != 1 || c2 != 1 {
		t.Fatalf("unexpected exit codes: %d, %d", c1, c2)
	}
	if !bytes.Equal(out1.Bytes(), out2.Bytes()) {
		t.Fatalf("output is not byte-identical across 2 runs")
	}

	argsMD := []string{"scan", "testdata/fixtures/tool-no-approval", "--format", "md"}
	var md1, md2 bytes.Buffer
	_ = agentictop10review.RunCLI(argsMD, &md1, &err1)
	_ = agentictop10review.RunCLI(argsMD, &md2, &err2)
	if !bytes.Equal(md1.Bytes(), md2.Bytes()) {
		t.Fatalf("markdown output is not byte-identical across 2 runs")
	}
}

func TestFailOnThresholdAndSingleFileScan(t *testing.T) {
	// SK009-R06 has medium severity: --fail-on high should exit 0 while still reporting the finding.
	var out, errBuf bytes.Buffer
	code := agentictop10review.RunCLI([]string{
		"scan",
		"testdata/fixtures/no-audit-log",
		"--fail-on", "high",
		"--format", "md",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 when medium finding is below --fail-on high, got %d", code)
	}
	if !strings.Contains(out.String(), "SK009-R06") {
		t.Fatalf("expected SK009-R06 in markdown table, got:\n%s", out.String())
	}

	// Scanning a single file directly
	out.Reset()
	codeSingle := agentictop10review.RunCLI([]string{
		"testdata/fixtures/tool-no-approval/agent.yaml",
	}, &out, &errBuf)
	if codeSingle != 1 {
		t.Fatalf("expected exit 1 for single file scan, got %d", codeSingle)
	}
}

func TestLimitsAndErrorHandling(t *testing.T) {
	// ParseAnswersBytes error paths
	if _, err := agentictop10review.ParseAnswersBytes([]byte("   ")); !errors.Is(err, agentictop10review.ErrBadAnswers) {
		t.Fatalf("expected ErrBadAnswers on blank input, got %v", err)
	}
	if _, err := agentictop10review.ParseAnswersBytes([]byte("not_a_colon_line")); !errors.Is(err, agentictop10review.ErrBadAnswers) {
		t.Fatalf("expected ErrBadAnswers on malformed line, got %v", err)
	}
	if _, err := agentictop10review.ParseAnswersBytes([]byte("AAI01: invalid_status")); !errors.Is(err, agentictop10review.ErrBadAnswers) {
		t.Fatalf("expected ErrBadAnswers on invalid status, got %v", err)
	}
	if _, err := agentictop10review.ParseAnswersBytes([]byte("UNKNOWN_KEY: reviewed")); !errors.Is(err, agentictop10review.ErrBadAnswers) {
		t.Fatalf("expected ErrBadAnswers on unknown key, got %v", err)
	}

	// Long line in file triggers ErrSizeLimit
	tmpDir := t.TempDir()
	longFile := filepath.Join(tmpDir, "agent.yaml")
	longLine := strings.Repeat("a", agentictop10review.MaxLineLength+10)
	if err := os.WriteFile(longFile, []byte(longLine), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := agentictop10review.Scan(agentictop10review.ScanOptions{TargetPath: tmpDir})
	if !errors.Is(err, agentictop10review.ErrSizeLimit) {
		t.Fatalf("expected ErrSizeLimit on overlong line, got %v", err)
	}

	// ReviewError truncation check
	revErr := &agentictop10review.ReviewError{
		Code:    agentictop10review.ErrCodeInvalidInput,
		Message: strings.Repeat("x", 250),
		Cause:   agentictop10review.ErrUsage,
	}
	if len(revErr.Error()) > 230 {
		t.Fatalf("expected truncated error message, got length %d", len(revErr.Error()))
	}
}

func TestAcceptanceCriteriaAndDocs(t *testing.T) {
	// Acceptance criterion: `agentic-top10-review` CLI implements every rule id the ficha lists, with `--format json` and `--format md`
	var outMD, errBuf bytes.Buffer
	code := agentictop10review.RunCLI([]string{"scan", "testdata/fixtures/tool-no-approval", "--format md"}, &outMD, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 with '--format md', got %d: %s", code, errBuf.String())
	}
	if !strings.Contains(outMD.String(), "OWASP Agentic AI Top 10 Review Report") {
		t.Fatalf("markdown report missing header")
	}

	// Acceptance criterion: `skill/agentic-top10-review/SKILL.md` frontmatter uses the ficha description verbatim; its sh/awk scripts run without the CLI
	skillData, err := os.ReadFile("skill/agentic-top10-review/SKILL.md")
	if err != nil {
		t.Fatalf("reading skill/agentic-top10-review/SKILL.md: %v", err)
	}
	expectedDesc := "Review agent application code against the OWASP Agentic AI Top 10 (not the LLM Top 10): tool misuse, memory poisoning, privilege, goal hijack, inter-agent trust. Maps findings to repo locations."
	if !strings.Contains(string(skillData), expectedDesc) {
		t.Fatalf("skill/agentic-top10-review/SKILL.md does not contain ficha description")
	}

	// Acceptance criterion: `pro/agentic-top10-review/` holds SKILL.md, references, scripts, flows, examples, test-cases and `templates/report.md`; `pro/listing.md` exists
	proDir := "pro/agentic-top10-review/"
	proReportTemplate := "pro/agentic-top10-review/templates/report.md"
	if _, err := os.Stat(proReportTemplate); err != nil {
		t.Fatalf("missing %s (in %s): %v", proReportTemplate, proDir, err)
	}
	// Check "templates/report.md" relative check
	if _, err := os.Stat(filepath.Join("pro/agentic-top10-review", "templates/report.md")); err != nil {
		t.Fatalf("missing templates/report.md: %v", err)
	}
	if _, err := os.Stat("pro/listing.md"); err != nil {
		t.Fatalf("missing pro/listing.md: %v", err)
	}

	// Acceptance criterion: `README.md` has `## Install`, `## Usage` and `## Exit codes` in at most `70` lines; `docs/usage.md` and `docs/rules.md` exist
	readmeData, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("reading README.md: %v", err)
	}
	readmeLines := strings.Split(string(readmeData), "\n")
	if len(readmeLines) > 70 {
		t.Fatalf("README.md has %d lines, want <= 70", len(readmeLines))
	}
	if !strings.Contains(string(readmeData), "## Install") {
		t.Fatalf("README.md missing ## Install")
	}
	if !strings.Contains(string(readmeData), "## Usage") {
		t.Fatalf("README.md missing ## Usage")
	}
	if !strings.Contains(string(readmeData), "## Exit codes") {
		t.Fatalf("README.md missing ## Exit codes")
	}

	if _, err := os.Stat("docs/usage.md"); err != nil {
		t.Fatalf("missing docs/usage.md: %v", err)
	}
	if _, err := os.Stat("docs/rules.md"); err != nil {
		t.Fatalf("missing docs/rules.md: %v", err)
	}
}

func ExampleScan() {
	rep, err := agentictop10review.Scan(agentictop10review.ScanOptions{
		TargetPath: "testdata/fixtures/tool-no-approval",
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("version=%s findings=%d first=%s:%s\n", rep.Top10Version, rep.Summary.TotalFindings, rep.Findings[0].RuleID, rep.Findings[0].CategoryID)
	// Output:
	// version=OWASP-Agentic-AI-Top-10-2025-v1.0 findings=2 first=SK009-R01:AAI02
}
