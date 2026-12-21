package findings

import (
	"regexp"
	"slices"
)

var sensitiveText = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?(?:-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|$)`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16}`),
	regexp.MustCompile(`(?i)(?:https?|ssh)://[^\s/@]+:[^\s/@]+@`),
	regexp.MustCompile(`(?i)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)=[^\s&"'<>]+`),
}

// RedactText removes supported credential patterns from output metadata. It is
// deliberately not used to transform scanner inputs or policy identities.
// This is pattern-based protection, not a guarantee of detecting every secret.
func RedactText(s string) string {
	for _, pattern := range sensitiveText {
		s = pattern.ReplaceAllString(s, "[REDACTED]")
	}
	return s
}
func redactFields(fields ...*string) {
	for _, field := range fields {
		*field = RedactText(*field)
	}
}
func redactList(values []string) []string {
	values = slices.Clone(values)
	for i := range values {
		values[i] = RedactText(values[i])
	}
	return values
}
func (e Evidence) redacted() Evidence {
	redactFields(&e.File, &e.Kind, &e.Provenance, &e.Description)
	return e
}

// Redacted returns an independent output copy; analysis and fingerprints retain
// their original inputs. Opaque engine graph IDs are not derived from redacted paths.
func (v Finding) Redacted() Finding {
	redactFields(&v.ID, &v.Fingerprint, &v.RuleID, &v.Severity, &v.Confidence, &v.Category, &v.Description, &v.Impact, &v.Remediation, &v.Source)
	v.Limitations = redactList(v.Limitations)
	v.Evidence = slices.Clone(v.Evidence)
	for i := range v.Evidence {
		v.Evidence[i] = v.Evidence[i].redacted()
	}
	return v
}
func (r Report) Redacted() Report {
	redactFields(&r.SchemaVersion, &r.ToolVersion, &r.FingerprintVersion)
	r.Findings = slices.Clone(r.Findings)
	for i := range r.Findings {
		r.Findings[i] = r.Findings[i].Redacted()
	}
	r.Graph.Nodes = slices.Clone(r.Graph.Nodes)
	for i := range r.Graph.Nodes {
		n := &r.Graph.Nodes[i]
		redactFields(&n.ID, &n.Kind, &n.Label)
	}
	r.Graph.Edges = slices.Clone(r.Graph.Edges)
	for i := range r.Graph.Edges {
		e := &r.Graph.Edges[i]
		redactFields(&e.From, &e.To, &e.Kind, &e.Relationship)
		e.Evidence = e.Evidence.redacted()
	}
	r.Components = slices.Clone(r.Components)
	for i := range r.Components {
		c := &r.Components[i]
		redactFields(&c.Name, &c.Version, &c.Ecosystem)
	}
	r.Modules = slices.Clone(r.Modules)
	for i := range r.Modules {
		m := &r.Modules[i]
		redactFields(&m.Module, &m.Status, &m.ToolVersion)
		m.Issues = slices.Clone(m.Issues)
		for j := range m.Issues {
			issue := &m.Issues[j]
			redactFields(&issue.Code, &issue.File, &issue.Description)
		}
	}
	r.Suppressions = slices.Clone(r.Suppressions)
	for i := range r.Suppressions {
		s := &r.Suppressions[i]
		redactFields(&s.RuleID, &s.Reason)
	}
	r.SurfacesConsidered = redactList(r.SurfacesConsidered)
	r.SurfacesUnsupported = slices.Clone(r.SurfacesUnsupported)
	for i := range r.SurfacesUnsupported {
		u := &r.SurfacesUnsupported[i]
		redactFields(&u.File, &u.Surface, &u.Description)
	}
	r.Coverage = redactList(r.Coverage)
	r.Limitations = redactList(r.Limitations)
	return r
}
