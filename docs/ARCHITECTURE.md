# Architecture

## Overview

`agentic-top10-review` is organized as a pure, deterministic Go package (`agentictop10review`) with a thin CLI entrypoint under `cmd/agentic-top10-review`.

## Components

1. **Taxonomy & Rule Catalog**: Versioned OWASP Agentic AI Top 10 (`OWASP-Agentic-AI-Top-10-2025-v1.0`) table and rule definitions (`SK009-R01` through `SK009-R07`).
2. **Bounded Scanner**: Walks target paths up to `MaxDirectoryDepth` (16), `MaxFilesScanned` (2000), and `MaxFileSizeBytes` (1 MiB), sorting paths lexicographically for byte-identical output.
3. **Questionnaire Parser**: Parses `answers.yaml` to combine static findings with manual reviews across all 10 categories (`AAI01`..`AAI10`).
4. **Report Renderer**: Produces deterministic JSON or Markdown reports with a Risk x Finding x Status coverage matrix.