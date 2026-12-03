// Command agentic-top10-review scans agent application repositories against the OWASP Agentic AI Top 10.
package main

import (
	"os"

	"github.com/Trysac/sk009-agentic-top10-review"
)

func main() {
	os.Exit(agentictop10review.RunCLI(os.Args[1:], os.Stdout, os.Stderr))
}
