package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// maxJSONLeaves bounds work on one configuration file.
const maxJSONLeaves = 20000

var errJSONBudget = errors.New("configuration value limit reached")

type jsonLeaf struct {
	Path  []string
	Value string
	Line  int
}

// stripJSONC blanks comments and trailing commas outside strings. Every other
// byte, including newlines, is kept in place so offsets and lines still refer
// to the original text. Valid JSON is returned unchanged.
func stripJSONC(s string) string {
	b := []byte(s)
	blank := func(i int) {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	inString, escaped := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			inString = true
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for ; i < len(b) && b[i] != '\n'; i++ {
				blank(i)
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			blank(i)
			blank(i + 1)
			for i += 2; i < len(b) && !(b[i] == '*' && i+1 < len(b) && b[i+1] == '/'); i++ {
				blank(i)
			}
			if i < len(b) {
				blank(i)
				blank(i + 1)
				i++
			}
		}
	}
	inString, escaped = false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c != ',' {
			continue
		}
		j := i + 1
		for j < len(b) && strings.IndexByte(" \t\r\n", b[j]) >= 0 {
			j++
		}
		if j < len(b) && (b[j] == '}' || b[j] == ']') {
			b[i] = ' '
		}
	}
	return string(b)
}

// jsonLeaves lists scalar values with their key paths (array positions as
// decimal strings) and 1-based lines. s must be JSON; use stripJSONC first.
func jsonLeaves(s string) ([]jsonLeaf, error) {
	type frame struct {
		object, wantKey bool
		key             string
		index           int
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	stack := []frame{}
	leaves := []jsonLeaf{}
	line, counted := 1, 0
	advance := func() {
		if len(stack) == 0 {
			return
		}
		top := &stack[len(stack)-1]
		if top.object {
			top.wantKey = true
		} else {
			top.index++
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if len(stack) > 0 {
				return leaves, io.ErrUnexpectedEOF
			}
			return leaves, nil
		}
		if err != nil {
			return leaves, err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				stack = append(stack, frame{object: d == '{', wantKey: d == '{'})
			default:
				stack = stack[:len(stack)-1]
				advance()
			}
			continue
		}
		if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantKey {
			stack[n-1].key, _ = tok.(string)
			stack[n-1].wantKey = false
			continue
		}
		if len(leaves) >= maxJSONLeaves {
			return leaves, errJSONBudget
		}
		off := int(dec.InputOffset())
		line += strings.Count(s[counted:off], "\n")
		counted = off
		p := make([]string, len(stack))
		for i, fr := range stack {
			if fr.object {
				p[i] = fr.key
			} else {
				p[i] = strconv.Itoa(fr.index)
			}
		}
		value := ""
		switch v := tok.(type) {
		case string:
			value = v
		case nil:
			value = "null"
		default:
			value = fmt.Sprint(v)
		}
		leaves = append(leaves, jsonLeaf{Path: p, Value: value, Line: line})
		advance()
	}
}
