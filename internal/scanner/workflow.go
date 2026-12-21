package scanner

import (
	"regexp"
	"strings"
)

var (
	privilegedWorkflow = regexp.MustCompile(`(?i)pull_request_target|permissions\s*:\s*write-all`)
	shellKey           = regexp.MustCompile(`^(\s*)(?:-\s+)?(run|script)\s*:\s*(.*)$`)
	interpolation      = regexp.MustCompile(`\$\{\{([^}]*)\}\}`)
	numericContext     = regexp.MustCompile(`^\s*github\.event\.[a-z_.]*\.(number|id)\s*$`)
)

// workflowShellLines marks lines whose text is evaluated by a shell or by
// actions/github-script: inline run/script values and their block scalars.
// This is indentation-based and does not parse YAML anchors or flow syntax.
func workflowShellLines(body string) map[int]bool {
	lines := strings.Split(body, "\n")
	out := map[int]bool{}
	blockIndent := -1
	for i, line := range lines {
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if blockIndent >= 0 {
			if strings.TrimSpace(line) == "" || indent > blockIndent {
				out[i+1] = true
				continue
			}
			blockIndent = -1
		}
		if m := shellKey.FindStringSubmatch(line); m != nil {
			out[i+1] = true
			value := strings.TrimSpace(m[3])
			if strings.HasPrefix(value, "|") || strings.HasPrefix(value, ">") {
				blockIndent = len(m[1])
			}
		}
	}
	return out
}

// workflowRisk keeps RS009 for privileged triggers anywhere, and for untrusted
// event interpolation only where it reaches a shell or script with a
// non-numeric value. Environment variables are the recommended mitigation.
func workflowRisk(line string, shell bool) bool {
	if privilegedWorkflow.MatchString(line) {
		return true
	}
	if !shell {
		return false
	}
	for _, m := range interpolation.FindAllStringSubmatch(line, -1) {
		expr := m[1]
		if strings.Contains(expr, "github.event.") && !numericContext.MatchString(expr) {
			return true
		}
	}
	return false
}
