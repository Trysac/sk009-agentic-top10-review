---
name: agentic-top10-review
description: "Review agent application code against the OWASP Agentic AI Top 10 (not the LLM Top 10): tool misuse, memory poisoning, privilege, goal hijack, inter-agent trust. Maps findings to repo locations."
---

# Agentic AI Top 10 Review (Pro Pack)

## Overview

Comprehensive security review skill for autonomous agent codebases against the OWASP Agentic AI Top 10. Evaluates tool misuse, unvalidated memory persistence, inter-agent trust boundaries, privilege separation, unbounded loop bounds, decision auditability, and goal immutability.

## Agent Flow

1. **Framework & Architecture Identification**: Identify agent framework (LangGraph, CrewAI, AutoGen, custom loop), entry points, tool declarations, and orchestrator boundaries.
2. **Comprehensive Pattern Scan**: Run static checks (`scripts/scan-pro.sh`) across source code, tool manifests, prompts, and configurations for rules SK009-R01 through SK009-R07.
3. **Risk Questionnaire & Gap Assessment**: Assess manual controls (sandboxing, tool supply chain, human escalation) using `references/` checklists and records findings in `answers.yaml`.
4. **Taxonomy Mapping**: Map all findings and questionnaire items to OWASP Agentic AI Top 10 categories (AAI01 through AAI10).
5. **Prioritization & Remediation**: Prioritize high-severity findings with before/after fixes from `examples/`.
6. **Audit Report Generation**: Produce a full security report using `templates/report.md`.

## When to Use

- "Review my agent application against the OWASP Agentic AI Top 10"
- "Audit inter-agent trust and tool execution permissions"
- "Map agentic risks across our autonomous workflow repository"
- "Generate a compliance and security audit report for autonomous agents"

## How to Run Scripts

Run the POSIX shell scanner directly on the target repository:

```sh
sh pro/agentic-top10-review/scripts/scan-pro.sh <target-path>
```

Exit codes:
- `0`: Scan completed with no findings
- `1`: One or more security findings detected
- `2`: Target path error or missing arguments
