package jsanalysis

import "strings"

// goja parses scripts, not ES modules. normalize records static import/export
// syntax and overwrites it in place, so every remaining byte keeps its original
// offset and evidence positions stay exact.

const (
	importAlias  = "__rs_i" // same width as "import"
	defaultAlias = "__rs_d"
)

type esmImport struct {
	spec, local, member string // member "*" is the namespace, "" a bare import
	start, end          int
}
type esmExport struct{ name, local, spec, member string }
type esmInfo struct {
	imports     []esmImport
	exports     []esmExport
	exportDecls map[int]bool // offsets of declarations following "export"
	defaultDecl map[int]bool // offsets of declarations following "export default"
}

type cursor struct {
	s string
	i int
}

func identByte(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
func (c *cursor) space() {
	for c.i < len(c.s) {
		switch {
		case strings.IndexByte(" \t\r\n\v\f", c.s[c.i]) >= 0:
			c.i++
		case strings.HasPrefix(c.s[c.i:], "//"):
			for c.i < len(c.s) && c.s[c.i] != '\n' {
				c.i++
			}
		case strings.HasPrefix(c.s[c.i:], "/*"):
			end := strings.Index(c.s[c.i+2:], "*/")
			if end < 0 {
				c.i = len(c.s)
			} else {
				c.i += end + 4
			}
		default:
			return
		}
	}
}
func (c *cursor) word() string {
	c.space()
	start := c.i
	for c.i < len(c.s) && identByte(c.s[c.i]) {
		c.i++
	}
	return c.s[start:c.i]
}
func (c *cursor) peekWord() string { copy := *c; return copy.word() }
func (c *cursor) punct(p byte) bool {
	c.space()
	if c.i < len(c.s) && c.s[c.i] == p {
		c.i++
		return true
	}
	return false
}

// str reads a literal module specifier. Escapes are rejected, not decoded.
func (c *cursor) str() (string, bool) {
	c.space()
	if c.i >= len(c.s) || c.s[c.i] != '\'' && c.s[c.i] != '"' {
		return "", false
	}
	quote, start := c.s[c.i], c.i+1
	for j := start; j < len(c.s); j++ {
		switch c.s[j] {
		case quote:
			c.i = j + 1
			return c.s[start:j], true
		case '\\', '\n':
			return "", false
		}
	}
	return "", false
}

type namePair struct{ from, to string }

func (c *cursor) names() ([]namePair, bool) {
	pairs := []namePair{}
	for !c.punct('}') {
		name := c.word()
		if name == "" {
			return nil, false
		}
		pair := namePair{name, name}
		if c.peekWord() == "as" {
			c.word()
			if pair.to = c.word(); pair.to == "" {
				return nil, false
			}
		}
		pairs = append(pairs, pair)
		if !c.punct(',') {
			if !c.punct('}') {
				return nil, false
			}
			break
		}
	}
	return pairs, true
}
func (c *cursor) attributes() {
	save := *c
	if w := c.word(); w == "with" || w == "assert" {
		if c.punct('{') {
			if end := strings.IndexByte(c.s[c.i:], '}'); end >= 0 {
				c.i += end + 1
				return
			}
		}
	}
	*c = save
}

func parseImport(c *cursor) ([]esmImport, bool) {
	bindings := []esmImport{}
	if spec, ok := c.str(); ok {
		c.attributes()
		return []esmImport{{spec: spec}}, true
	}
	c.space()
	if c.i < len(c.s) && c.s[c.i] != '{' && c.s[c.i] != '*' {
		name := c.word()
		if name == "" {
			return nil, false
		}
		bindings = append(bindings, esmImport{local: name, member: "default"})
		if !c.punct(',') {
			return finishImport(c, bindings)
		}
	}
	if c.punct('*') {
		if c.word() != "as" {
			return nil, false
		}
		name := c.word()
		if name == "" {
			return nil, false
		}
		bindings = append(bindings, esmImport{local: name, member: "*"})
	} else if c.punct('{') {
		pairs, ok := c.names()
		if !ok {
			return nil, false
		}
		for _, p := range pairs {
			bindings = append(bindings, esmImport{local: p.to, member: p.from})
		}
	} else {
		return nil, false
	}
	return finishImport(c, bindings)
}
func finishImport(c *cursor, bindings []esmImport) ([]esmImport, bool) {
	if c.word() != "from" {
		return nil, false
	}
	spec, ok := c.str()
	if !ok {
		return nil, false
	}
	c.attributes()
	if len(bindings) == 0 {
		bindings = append(bindings, esmImport{})
	}
	for i := range bindings {
		bindings[i].spec = spec
	}
	return bindings, true
}

// blank preserves length and line structure. The leading semicolon stops the
// surrounding statements from joining across the removed text.
func blank(out []byte, start, end int, text string) {
	for i := start; i < end; i++ {
		if out[i] != '\n' && out[i] != '\r' {
			out[i] = ' '
		}
	}
	copy(out[start:end], text)
}

func normalize(src string) (string, esmInfo) {
	info := esmInfo{exportDecls: map[int]bool{}, defaultDecl: map[int]bool{}}
	out := []byte(src)
	if strings.HasPrefix(src, "#!") {
		end := strings.IndexByte(src, '\n')
		if end < 0 {
			end = len(src)
		}
		blank(out, 0, end, "")
	}
	if !strings.Contains(src, "import") && !strings.Contains(src, "export") {
		return string(out), info
	}
	c := &cursor{s: string(out)}
	depth := []byte{}    // open brackets; 't' marks a template substitution
	operand := false     // the previous token ends an expression
	previous := byte(0)  // last punctuation, used to reject property names
	template := func() { // consumes template text up to "${" or the closing quote
		for c.i < len(c.s) {
			switch {
			case c.s[c.i] == '\\':
				c.i += 2
			case c.s[c.i] == '`':
				c.i++
				operand = true
				return
			case strings.HasPrefix(c.s[c.i:], "${"):
				c.i += 2
				depth = append(depth, 't')
				operand = false
				return
			default:
				c.i++
			}
		}
	}
	for {
		c.space()
		if c.i >= len(c.s) {
			break
		}
		start, ch := c.i, c.s[c.i]
		switch {
		case ch == '\'' || ch == '"':
			c.i++
			for c.i < len(c.s) && c.s[c.i] != ch && c.s[c.i] != '\n' {
				if c.s[c.i] == '\\' {
					c.i++
				}
				c.i++
			}
			c.i++
			operand, previous = true, 0
		case ch == '`':
			c.i++
			previous = 0
			template()
		case ch == '/' && !operand:
			c.i++
			class := false
			for c.i < len(c.s) && c.s[c.i] != '\n' && (class || c.s[c.i] != '/') {
				switch c.s[c.i] {
				case '\\':
					c.i++
				case '[':
					class = true
				case ']':
					class = false
				}
				c.i++
			}
			c.i++
			operand, previous = true, 0
		case identByte(ch):
			word := c.word()
			property := previous == '.'
			previous = 0
			operand = true
			if property {
				continue
			}
			switch word {
			case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "instanceof", "await", "yield":
				operand = false
			case "import":
				next := *c
				next.space()
				if next.i < len(c.s) && (c.s[next.i] == '(' || c.s[next.i] == '.') {
					copy(out[start:], importAlias)
					continue
				}
				if len(depth) > 0 {
					continue
				}
				if found, ok := parseImport(&next); ok {
					for i := range found {
						found[i].start, found[i].end = start, next.i
					}
					info.imports = append(info.imports, found...)
					blank(out, start, next.i, ";")
					c.i = next.i
					operand = false
				}
			case "export":
				if len(depth) == 0 && normalizeExport(c, out, start, &info) {
					operand = false
				}
			}
		default:
			c.i++
			previous = ch
			switch ch {
			case '(', '[', '{':
				depth = append(depth, ch)
				operand = false
			case ')', ']':
				if len(depth) > 0 {
					depth = depth[:len(depth)-1]
				}
				operand = true
			case '}':
				operand = false
				if len(depth) > 0 {
					top := depth[len(depth)-1]
					depth = depth[:len(depth)-1]
					if top == 't' {
						template()
					}
				}
			default:
				operand = false
			}
		}
	}
	return string(out), info
}

func normalizeExport(c *cursor, out []byte, start int, info *esmInfo) bool {
	next := *c
	next.space()
	if next.punct('*') {
		name := "*"
		if next.peekWord() == "as" {
			next.word()
			name = next.word()
		}
		if next.word() != "from" {
			return false
		}
		spec, ok := next.str()
		if !ok {
			return false
		}
		next.attributes()
		info.exports = append(info.exports, esmExport{name: name, spec: spec, member: "*"})
		info.imports = append(info.imports, esmImport{spec: spec, start: start, end: next.i})
		blank(out, start, next.i, ";")
		c.i = next.i
		return true
	}
	if next.punct('{') {
		pairs, ok := next.names()
		if !ok {
			return false
		}
		spec := ""
		if next.peekWord() == "from" {
			next.word()
			if spec, ok = next.str(); !ok {
				return false
			}
			next.attributes()
			info.imports = append(info.imports, esmImport{spec: spec, start: start, end: next.i})
		}
		for _, p := range pairs {
			e := esmExport{name: p.to, spec: spec}
			if spec == "" {
				e.local = p.from
			} else {
				e.member = p.from
			}
			info.exports = append(info.exports, e)
		}
		blank(out, start, next.i, ";")
		c.i = next.i
		return true
	}
	word := next.word()
	if word == "default" {
		end := next.i
		next.space()
		declaration, probe := next.i, next
		kind := probe.word()
		if kind == "async" {
			kind = probe.word()
		}
		if kind == "function" || kind == "class" {
			probe.punct('*')
			if name := probe.word(); name != "" && name != "extends" {
				info.defaultDecl[declaration] = true
				blank(out, start, end, ";")
				c.i = declaration
				return true
			}
		}
		blank(out, start, end, ";"+defaultAlias+"=")
		c.i = end
		return true
	}
	switch word {
	case "const", "let", "var", "function", "class", "async":
		declaration := next.i - len(word)
		info.exportDecls[declaration] = true
		blank(out, start, declaration, ";")
		c.i = declaration
		return true
	}
	return false
}
