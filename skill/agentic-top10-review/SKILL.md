---
name: agentic-top10-review
description: "Review agent application code against the OWASP Agentic AI Top 10 (not the LLM Top 10): tool misuse, memory poisoning, privilege, goal hijack, inter-agent trust. Maps findings to repo locations."
metadata:
  version: "1.0.0"
---

# OWASP Agentic AI Top 10 Review (Lite)

Use this skill to review autonomous agent source code and configuration files against the OWASP Agentic AI Top 10 (`OWASP-Agentic-AI-Top-10-2025-v1.0`).

## When to Use

- "Review my agent against the OWASP Agentic Top 10"
- "What agentic risks does this code have?"
- "Map my agent app to risks"
- "Security checklist for autonomous agents"

## When NOT to use

- Classic LLM application risks (prompt injection in a chatbot, output handling) with no tools or autonomy: review against the OWASP LLM Top 10 instead.
- Designing the security model of an agent that does not exist yet: start with agent-threat-model; this review maps findings to existing code.
- Agent instruction files such as AGENTS.md or CLAUDE.md: use agent-instructions-injection-review.
- MCP server configs and tool surfaces: use mcp-security-review.
- Proving the agent is safe: the lite script is pattern based and covers a subset of the ten categories; a clean run is a starting point for a manual review.

## Agent Flow

1. Identify the agent framework, entry points, and configuration files (`agent.yaml`, Python/Go/TypeScript files).
2. Run the Lite pattern scanner script (`scripts/scan-lite.sh`) on the target directory.
3. Complete the risk questionnaire in `references/questionnaire.md` covering tools, memory, identity, and approvals.
4. Map each finding and questionnaire answer to the OWASP Agentic AI Top 10 categories (`AAI01`..`AAI10`).
5. Prioritize high-severity findings (`SK009-R01` tool approval and `SK009-R05` unbounded loops) and propose mitigations.
6. Emit a summary report with category coverage.

## Running the Lite Script

```sh
sh skill/agentic-top10-review/scripts/scan-lite.sh <target-directory>
```

- Prints findings as `file:line: RULE message`.
- Exit codes: `0` no findings, `1` findings detected, `2` usage error or empty directory.
