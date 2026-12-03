# Usage Guide

`agentic-top10-review` is a deterministic offline CLI and Go library that maps autonomous agent codebases and configuration files to the OWASP Agentic AI Top 10 (`OWASP-Agentic-AI-Top-10-2025-v1.0`).

## Command Syntax

```bash
agentic-top10-review scan <path> [--answers answers.yaml] [--format json|md] [--fail-on low|medium|high]
```

## Flags

| Flag | Default | Description |
|---|---|---|
| `--answers <file>` | `""` | Optional YAML file providing manual questionnaire assessments for `AAI01`..`AAI10`. |
| `--format <json\|md>` | `json` | Output format: structured JSON (`json`) or Markdown report (`md`). |
| `--fail-on <severity>` | `low` | Minimum finding severity (`low`, `medium`, `high`) that triggers exit code `1`. |

## Supported Input Files

- Source files: `.go`, `.py`, `.ts`, `.tsx`, `.js`
- Agent configuration and prompts: `.yaml`, `.yml`, `.json`, `.md`, `.prompt`
- Questionnaire answers: `answers.yaml` mapping `AAI01` through `AAI10` to `reviewed`, `accepted`, or `not_applicable`

## Exit Codes

- `0`: No findings meeting the threshold.
- `1`: One or more findings met or exceeded the threshold.
- `2`: Invalid CLI usage, malformed answers file, size limit exceeded, or no scannable files in target path.
