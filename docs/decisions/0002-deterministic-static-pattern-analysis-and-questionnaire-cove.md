# Deterministic Static Pattern Analysis and Questionnaire Coverage Matrix for OWASP Agentic AI Top 10

Status: accepted (generated, pending human review)

## Context

Autonomous agent applications face risks distinct from the OWASP LLM Top 10, including unauthorized tool side effects, persistent memory poisoning, inter-agent trust exploitation, broad credentials, unbounded loops, disabled decision logs, and goal hijacking. Teams need a deterministic offline scanner and agent skill that work without network access or executing untrusted code.

## Decision

Implement a zero-dependency Go library and CLI (`agentictop10review`) with a versioned OWASP Agentic AI Top 10 table (`OWASP-Agentic-AI-Top-10-2025-v1.0`), seven static rules (`SK009-R01`..`SK009-R07`), optional `answers.yaml` ingestion for full 10-category coverage, deterministic JSON and Markdown formatters, and standalone POSIX sh/awk scripts for the Lite and Pro skill packs.

## Consequences

The CLI and skill scripts produce byte-identical outputs across runs, enforce strict size and recursion limits, require no external dependencies, and cover both automated static patterns and manual architectural review items.
