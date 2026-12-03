# OWASP Agentic AI Top 10 Questionnaire (Lite)

Taxonomy version: `OWASP-Agentic-AI-Top-10-2025-v1.0`

| ID | Category | Review Question | Static Rule |
|---|---|---|---|s
| `AAI01` | Agent Goal and Instruction Hijacking | Can external untrusted data modify the agent goal or system prompt? | `SK009-R07` |
| `AAI02` | Tool Misuse and Unauthorized Side Effects | Do state-changing or destructive tools require explicit human approval? | `SK009-R01` |
| `AAI03` | Memory Poisoning and Unvalidated Persistence | Are inputs validated and provenance-tagged before writing to long-term memory? | `SK009-R02` |
| `AAI04` | Inter-Agent Trust Exploitation | Are outputs from peer or sub-agents validated against a schema before use? | `SK009-R03` |
| `AAI05` | Over-Privileged Agent Identity and Credentials | Does each tool use least-privilege scoped credentials instead of wildcards? | `SK009-R04` |
| `AAI06` | Unbounded Autonomy, Cost, and Loop Exhaustion | Are `max_iterations`, token budgets, and timeouts enforced on all loops? | `SK009-R05` |
| `AAI07` | Insufficient Decision and Action Logging | Are all autonomous decisions and tool invocations recorded in an audit log? | `SK009-R06` |
| `AAI08` | Insecure Sandboxing and Code Execution | Does generated code or shell execution run inside an isolated sandbox? | Questionnaire |
| `AAI09` | Untrusted Tool and Skill Supply Chain | Are third-party tool definitions pinned and integrity-verified? | Questionnaire |
| `AAI10` | Human Oversight and Escalation Bypass | Is there a human-in-the-loop escalation path and kill-switch control? | Questionnaire |
