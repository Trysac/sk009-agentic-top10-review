# agentic-top10-review

Review agent application code against the OWASP Agentic AI Top 10 (not the LLM Top 10): tool misuse, memory poisoning, privilege, goal hijack, inter-agent trust. Maps findings to repository locations.

## Install

```bash
go install github.com/Trysac/sk009-agentic-top10-review/cmd/agentic-top10-review@latest
```

## Use it in an agent

The skill is the folder `skill/agentic-top10-review/`. Copy it to where your agent looks for skills; for Claude Code:

```sh
git clone --depth 1 https://github.com/Trysac/sk009-agentic-top10-review.git
mkdir -p ~/.claude/skills
cp -r sk009-agentic-top10-review/skill/agentic-top10-review ~/.claude/skills/
```

Start a new session and ask for the task ("Review my agent against the OWASP Agentic Top 10.") or call it by name: `/agentic-top10-review`.

## Usage

```go
import "github.com/Trysac/sk009-agentic-top10-review/pkg/agentictop10review"

rep, err := agentictop10review.Scan(agentictop10review.ScanOptions{
	TargetPath:  "./my-agent",
	AnswersPath: "./answers.yaml",
})
if err != nil {
	log.Fatal(err)
}
out, _ := agentictop10review.FormatReport(rep, "md")
fmt.Println(out)
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed with no findings meeting the threshold. |
| `1` | Scan completed and detected findings meeting the threshold. |
| `2` | Usage error, invalid flag, unreadable file, or empty target repository. |

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model.