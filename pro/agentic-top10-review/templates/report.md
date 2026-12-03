# OWASP Agentic AI Top 10 Audit Report

## Assessment Metadata

- **Date**: {{DATE}}
- **Target Repository**: `{{TARGET_REPO}}`
- **Taxonomy Version**: `OWASP-Agentic-AI-Top-10-2025-v1.0`
- **Auditor**: {{AUDITOR}}
- **Overall Posture**: {{OVERALL_STATUS}}

## Executive Summary

{{EXECUTIVE_SUMMARY}}

## Coverage Matrix (Risk x Finding x Status)

| Category ID | Title | Findings | Status | Notes |
|---|---|---:|---|---|
| `AAI01` | Agent Goal and Instruction Hijacking | 0 | `pass` | System prompt immutable |
| `AAI02` | Tool Misuse and Side Effects | 0 | `pass` | Approval gates configured |
| `AAI03` | Memory Poisoning and Persistence | 0 | `pass` | Input validation enforced |
| `AAI04` | Inter-Agent Trust Exploitation | 0 | `pass` | Schema validation active |
| `AAI05` | Over-Privileged Agent Credentials | 0 | `pass` | Scoped per-tool credentials |
| `AAI06` | Unbounded Autonomy and Cost | 0 | `pass` | Step and cost limits set |
| `AAI07` | Insufficient Action Logging | 0 | `pass` | Audit logging enabled |
| `AAI08` | Insecure Code Sandboxing | 0 | `reviewed` | Ephemeral microVM used |
| `AAI09` | Untrusted Tool Supply Chain | 0 | `reviewed` | Pinned digests verified |
| `AAI10` | Human Oversight Bypass | 0 | `reviewed` | Escalation gates configured |

## Findings Detail

### {{RULE_ID}}: {{FINDING_TITLE}}

- **Severity**: `{{SEVERITY}}`
- **Location**: `{{FILE}}:{{LINE}}`
- **Category**: `{{CATEGORY_ID}}`
- **Description**: {{DESCRIPTION}}
- **Remediation**: {{REMEDIATION}}

## Action Plan & Roadmap

1. Address all high-severity tool approval and credential findings immediately.
2. Verify sandboxing and supply chain controls via questionnaire.
3. Establish regular continuous scanning in CI.
