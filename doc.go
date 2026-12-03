// Package agentictop10review is a small, dependency-free Go library: Review agent application code against the OWASP Agentic AI Top 10 (not the LLM Top 10): tool misuse, memory poisoning, privilege, goal hijack, inter-agent trust. Maps findings to repo locations
//
// The public API is every exported identifier of this root package. Functions are pure: they do
// no I/O, keep no global mutable state and report invalid input through returned errors.
package agentictop10review
