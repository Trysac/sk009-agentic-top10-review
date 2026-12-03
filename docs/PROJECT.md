# Project record

## Objective

Review agent application code against the OWASP Agentic AI Top 10 (not the LLM Top 10): tool misuse, memory poisoning, privilege, goal hijack, inter-agent trust. Maps findings to repository locations.

## Scope

- In scope: The public API documented in the README, implementation of all 7 rules, JSON/Markdown output formatting, and deterministic scan results.
- Out of scope: Analysis of LLM-specific top 10 risks (already covered by other tools), execution of analysed code, or automated compliance certification.

## Timeline

| Date | Event |
|---|---|
| 2026 | Repository created from the factory utility template. |

## Effort metrics

| Metric | Value |
|---|---|
| Tokens (input / output) | 694700 / 30818 |
| Hours (human) | pending measurement |
| Cost (USD) | 0.7430 |

## Factory run sk009 (measured from API usage)

| Date (UTC) | Phase | Model | Batch | Input | Output | Cache write | Cache read | Cost (USD) |
|---|---|---|---|---|---|---|---|---|
| 2026-12-03 | generation | google/gemini-4-argon | yes | 6327 | 27111 | 0 | 0 | 0.5675 |
| 2026-12-03 | fix-1 | google/gemini-3.8-flash | no | 36650 | 1314 | 0 | 96869 | 0.0397 |
| 2026-12-03 | audit | google/gemini-3.8-flash | no | 130226 | 765 | 0 | 419249 | 0.1320 |
| 2026-12-03 | docs | google/gemini-3.1-flash-lite | no | 5379 | 1628 | 0 | 0 | 0.0038 |

Total: $0.7430. Prices: vertex line, as measured by its adapter. Providers serve the current version of each model id, so the date tells which version answered; versions, launch stages and price sources per line are in the factory's model register (docs/MODELS.md).
