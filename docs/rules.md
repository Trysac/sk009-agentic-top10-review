# Rule Catalog

Each rule maps to a category in `OWASP-Agentic-AI-Top-10-2025-v1.0`.

## SK009-R01

- **Category**: `AAI02` — Tool Misuse and Unauthorized Side Effects (`high`)
- **What it detects**: Tools or execution calls with external side effects (`requires_approval: false`, `subprocess.run`, `exec.Command`, destructive operations) without an explicit approval gate.
- **Why it matters**: Autonomous agents can trigger irreversible state changes or destructive commands when tool calls are not gated by human confirmation.
- **How to fix**: Configure `requires_approval: true` on state-changing tools and enforce an approval verification function before execution.
- **Heuristic caveat**: Static pattern matching inspects single files; approval gates enforced in an external API gateway should be documented in `answers.yaml`.

## SK009-R02

- **Category**: `AAI03` — Memory Poisoning and Unvalidated Persistence (`high`)
- **What it detects**: Direct persistence of raw or untrusted input into agent memory (`memory.save(raw_input)`, `memory_validation: false`).
- **Why it matters**: Poisoned memory entries persist across sessions and can manipulate future agent reasoning and tool invocations.
- **How to fix**: Sanitize, schema-validate, and attach provenance metadata before storing entries in persistent or vector memory.
- **Heuristic caveat**: Custom validation wrappers not named with standard validation verbs may require a review note.

## SK009-R03

- **Category**: `AAI04` — Inter-Agent Trust Exploitation (`high`)
- **What it detects**: Agents trusting peer or sub-agent outputs without verification (`trust_peer_agent: true`, `verify_peer_output: false`, or direct execution of `peer_output`).
- **Why it matters**: A compromised low-privilege sub-agent can escalate privileges by injecting instructions into a trusted orchestrator agent.
- **How to fix**: Set `verify_peer_output: true` and validate every inter-agent message against a strict schema and policy.
- **Heuristic caveat**: Cryptographic message signing implemented in transport middleware is not visible to source regex checks.

## SK009-R04

- **Category**: `AAI05` — Over-Privileged Agent Identity and Credentials (`high`)
- **What it detects**: Wildcard permissions (`permissions: "*"`), root roles, or `shared_master_key: true` in agent configurations.
- **Why it matters**: If an agent with wildcard credentials is hijacked, every connected system is exposed to lateral movement.
- **How to fix**: Issue least-privilege, per-tool credentials with short TTLs.
- **Heuristic caveat**: Cloud IAM policies managed outside the repository must also be verified via the questionnaire.

## SK009-R05

- **Category**: `AAI06` — Unbounded Autonomy, Cost, and Loop Exhaustion (`high`)
- **What it detects**: Disabled step or timeout bounds (`max_iterations: -1`, `timeout_seconds: unlimited`) or infinite loops (`while True:`, `for {`) without step guards.
- **Why it matters**: Unbounded agent loops can cause denial of wallet, runaway API calls, and cascading failures.
- **How to fix**: Configure positive `max_iterations`, `max_budget`, and `timeout_seconds` limits on every agent runner.
- **Heuristic caveat**: Loop termination enforced by an external container scheduler is not visible in source files.

## SK009-R06

- **Category**: `AAI07` — Insufficient Decision and Action Logging (`medium`)
- **What it detects**: Explicitly disabled audit or decision logging (`audit_log: false`, `decision_logging: disabled`).
- **Why it matters**: Without immutable logs of prompts, reasoning steps, and tool invocations, post-incident forensic analysis is impossible.
- **How to fix**: Enable structured decision and tool-action logging (`audit_log: true`).
- **Heuristic caveat**: Verifies configuration flags; does not verify downstream log sink retention policies.

## SK009-R07

- **Category**: `AAI01` — Agent Goal and Instruction Hijacking (`high`)
- **What it detects**: Direct assignment or concatenation of untrusted external data into `agent.goal` or `system_prompt`, or `allow_external_goal_override: true`.
- **Why it matters**: Indirect prompt injection in retrieved documents or webhooks can hijack the agent's primary objective.
- **How to fix**: Keep system goals immutable and pass external content strictly as delimited untrusted data.
- **Heuristic caveat**: Indirect dataflows spanning multiple packages should be supplemented with manual architecture review.
