// Package jsanalysis extracts module loads, function calls and launched
// commands from JavaScript syntax. It never evaluates the inspected code, reads
// other files or follows source maps; anything outside its grammar is reported
// as unresolved instead of guessed.
package jsanalysis

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/file"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
)

// RootMark prefixes a constant path anchored at the scan root (from __dirname
// and similar), as opposed to one relative to the process working directory.
const RootMark = "\x00"

const (
	maxDepth      = 2000 // syntax nesting visited
	maxEvalDepth  = 200  // constant expression nesting
	maxTextLength = 8 << 10
	maxEvents     = 10000
	maxTextTotal  = 16 << 20 // constant text built per pass
)

type Position struct{ Line, Column, EndLine, EndColumn int }

type EventKind int

const (
	Import     EventKind = iota // Module
	LocalCall                   // Target unit
	ModuleCall                  // Module, Member
	Command                     // Shell or Argv
	Unresolved                  // Code, Detail
)

// Event is one static observation inside a unit. Certain is false when the
// operation sits in a callback whose invocation is not established.
type Event struct {
	Kind           EventKind
	Unit           int
	Certain        bool
	Position       Position
	Module, Member string
	Target         int
	API            string
	Shell          string
	Argv           []string
	Cwd            string
	Code, Detail   string
}

// Unit is the module body (index 0) or a named function.
type Unit struct {
	Name     string
	Offset   int
	Position Position
}

// Export describes what an exported name refers to: a unit of this file, or a
// member of another module when Module is set.
type Export struct {
	Unit           int
	Module, Member string
}
type Result struct {
	Units     []Unit
	Events    []Event
	Exports   map[string]Export
	Stars     []string // modules re-exported with "export *"
	Truncated bool
}

type kind int

const (
	unknown kind = iota
	text
	module         // module namespace
	member         // module.name
	function       // local unit
	requireFn      // require / import()
	resolveFn      // require.resolve
	createRequire  // module.createRequire
	evalFn         // eval / Function
	processObject  // process
	cwdFn          // process.cwd
	workingDir     // process.cwd()
	importMeta     // import.meta
	moduleObject   // module
	exportsObject  // module.exports / exports
	urlConstructor // URL
	promisify      // util.promisify
)

type value struct {
	kind   kind
	text   string // constant, or module specifier
	member string // "?" is a computed, unknown member
	unit   int
}

type scope struct {
	parent *scope
	names  map[string]value
}

func (s *scope) find(name string) (*scope, value, bool) {
	for at := s; at != nil; at = at.parent {
		if v, ok := at.names[name]; ok {
			return at, v, true
		}
	}
	return nil, value{}, false
}

type pending struct {
	params *ast.ParameterList
	vars   []*ast.VariableDeclaration
	body   ast.Node
	self   string

	selfValue value
	scope     *scope
	unit      int
	certain   bool
}

type analyzer struct {
	name, source string
	prefix       int
	lines        []int
	info         esmInfo
	writes       map[string]int // assignments per identifier name
	count        bool           // first pass: count writes only
	result       Result
	units        map[ast.Node]int
	queue        []pending
	scope        *scope
	root         *scope
	unit         int
	certain      bool
	depth        int
	built        int
}

// Analyze parses one file. name is its slash-separated path from the scan root.
func Analyze(name, source string) (result Result, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result, err = Result{}, fmt.Errorf("JavaScript parser failure")
		}
	}()
	body, info := normalize(source)
	var program *ast.Program
	prefix := ""
	// Wrapping mirrors the CommonJS function wrapper and also admits top-level
	// return. The async form is needed only for top-level await.
	for _, prefix = range []string{"(function(){", "(async function(){"} {
		program, err = parser.ParseFile(nil, "", prefix+body+"\n})", 0, parser.WithDisableSourceMaps)
		if err == nil {
			break
		}
	}
	if err != nil {
		return Result{}, fmt.Errorf("unsupported or invalid JavaScript syntax")
	}
	wrapper, ok := unwrap(program)
	if !ok {
		return Result{}, fmt.Errorf("unsupported or invalid JavaScript syntax")
	}
	lines := []int{0}
	for i := 0; i < len(source); i++ {
		if source[i] == '\n' {
			lines = append(lines, i+1)
		}
	}
	writes := map[string]int{}
	for _, counting := range []bool{true, false} {
		a := &analyzer{name: name, source: source, prefix: len(prefix), lines: lines, info: info, writes: writes, count: counting, units: map[ast.Node]int{}}
		a.result = Result{Units: []Unit{{}}, Exports: map[string]Export{}}
		a.run(wrapper)
		result = a.result
	}
	return result, nil
}

func unwrap(program *ast.Program) (*ast.FunctionLiteral, bool) {
	if len(program.Body) != 1 {
		return nil, false // the source closed the wrapper itself
	}
	statement, ok := program.Body[0].(*ast.ExpressionStatement)
	if !ok {
		return nil, false
	}
	f, ok := statement.Expression.(*ast.FunctionLiteral)
	return f, ok
}

func (a *analyzer) run(f *ast.FunctionLiteral) {
	a.root = &scope{names: map[string]value{}}
	a.scope, a.certain = a.root, true
	for _, i := range a.info.imports {
		if i.local != "" {
			v := value{kind: module, text: i.spec}
			if i.member != "*" {
				v = a.memberOf(v, i.member)
			}
			a.root.names[i.local] = v
		}
	}
	seen := map[int]bool{}
	for _, i := range a.info.imports {
		if !seen[i.start] {
			seen[i.start] = true
			a.event(Event{Kind: Import, Module: i.spec, Position: a.span(i.start, i.end)})
		}
	}
	a.declareVars(f.DeclarationList)
	a.statements(f.Body.List)
	for len(a.queue) > 0 {
		p := a.queue[0]
		a.queue = a.queue[1:]
		a.unit, a.certain, a.depth = p.unit, p.certain, 0
		a.scope = &scope{parent: p.scope, names: map[string]value{}}
		if p.self != "" {
			a.scope.names[p.self] = p.selfValue
		}
		a.body(p.params, p.vars, p.body, nil)
	}
	for _, e := range a.info.exports {
		switch {
		case e.name == "*":
			a.result.Stars = append(a.result.Stars, e.spec)
		case e.spec != "" && e.member == "*":
			// "export * as ns": calls through ns are not modeled.
		case e.spec != "":
			a.result.Exports[e.name] = Export{Module: e.spec, Member: e.member}
		default:
			if _, v, ok := a.root.find(e.local); ok {
				a.export(e.name, v)
			}
		}
	}
}

func (a *analyzer) offset(i file.Idx) int { return int(i) - 1 - a.prefix }
func (a *analyzer) span(start, end int) Position {
	at := func(offset int) (int, int) {
		offset = max(0, min(offset, len(a.source)))
		line := sort.SearchInts(a.lines, offset+1)
		return line, offset - a.lines[line-1] + 1
	}
	var p Position
	p.Line, p.Column = at(start)
	p.EndLine, p.EndColumn = at(end)
	return p
}
func (a *analyzer) at(n ast.Node) Position {
	return a.span(a.offset(n.Idx0()), a.offset(n.Idx1()))
}
func (a *analyzer) event(e Event) {
	if a.count {
		return
	}
	if len(a.result.Events) >= maxEvents {
		a.result.Truncated = true
		return
	}
	e.Unit, e.Certain = a.unit, a.certain
	a.result.Events = append(a.result.Events, e)
}
func (a *analyzer) unresolved(n ast.Node, code, detail string) {
	a.event(Event{Kind: Unresolved, Code: code, Detail: detail, Position: a.at(n)})
}

// newUnit registers a named function and queues its body, so bindings declared
// later in the file are visible when it is visited.
func (a *analyzer) newUnit(n ast.Node, name string) value {
	if id, ok := a.units[n]; ok {
		return value{kind: function, unit: id}
	}
	id := len(a.result.Units)
	a.units[n] = id
	a.result.Units = append(a.result.Units, Unit{Name: name, Offset: a.offset(n.Idx0()), Position: a.at(n)})
	a.enqueue(n, id, true)
	return value{kind: function, unit: id}
}
func (a *analyzer) enqueue(n ast.Node, unit int, certain bool) {
	p := pending{scope: a.scope, unit: unit, certain: certain}
	switch f := n.(type) {
	case *ast.FunctionLiteral:
		p.params, p.vars, p.body = f.ParameterList, f.DeclarationList, f.Body
		if f.Name != nil {
			p.self = f.Name.Name.String()
			if unit != a.unit {
				p.selfValue = value{kind: function, unit: unit}
			}
		}
	case *ast.ArrowFunctionLiteral:
		p.params, p.vars, p.body = f.ParameterList, f.DeclarationList, f.Body
	}
	a.queue = append(a.queue, p)
}
func isFunction(n ast.Node) bool {
	switch n.(type) {
	case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
		return true
	}
	return false
}

// body visits a function body in the current scope. args are the constant
// arguments of an immediately invoked function, and nil otherwise.
func (a *analyzer) body(params *ast.ParameterList, vars []*ast.VariableDeclaration, body ast.Node, args []value) {
	a.declareVars(vars)
	if params != nil {
		for i, p := range params.List {
			v := value{}
			if id, ok := p.Target.(*ast.Identifier); ok && i < len(args) && p.Initializer == nil && a.writes[id.Name.String()] == 0 {
				v = args[i]
			}
			a.bind(p.Target, v)
			a.defaults(p.Target)
			a.expr(p.Initializer)
		}
		if params.Rest != nil {
			a.bind(params.Rest, value{})
			a.defaults(params.Rest)
		}
	}
	switch b := body.(type) {
	case *ast.BlockStatement:
		a.statements(b.List)
	case *ast.ExpressionBody:
		a.expr(b.Expression)
	}
}

func (a *analyzer) declareVars(list []*ast.VariableDeclaration) {
	for _, d := range list {
		for _, b := range d.List {
			a.bind(b.Target, value{})
		}
	}
}

// bind declares every name in a binding pattern in the current scope.
func (a *analyzer) bind(target ast.Expression, v value) {
	a.pattern(target, v, func(name string, v value) { a.scope.names[name] = v })
}
func (a *analyzer) pattern(target ast.Expression, v value, set func(string, value)) {
	if a.depth++; a.depth > maxDepth {
		a.result.Truncated = true
		a.depth--
		return
	}
	defer func() { a.depth-- }()
	switch t := target.(type) {
	case *ast.Identifier:
		set(t.Name.String(), v)
	case *ast.AssignExpression: // default value
		a.pattern(t.Left, value{}, set)
	case *ast.ArrayPattern:
		for _, e := range t.Elements {
			a.pattern(e, value{}, set)
		}
		a.pattern(t.Rest, value{}, set)
	case *ast.ObjectPattern:
		for _, p := range t.Properties {
			switch p := p.(type) {
			case *ast.PropertyShort:
				name := p.Name.Name.String()
				bound := a.memberOf(v, name)
				if p.Initializer != nil {
					bound = value{}
				}
				set(name, bound)
			case *ast.PropertyKeyed:
				bound := value{}
				if key := a.eval(p.Key, 0); key.kind == text {
					bound = a.memberOf(v, key.text)
				}
				a.pattern(p.Value, bound, set)
			}
		}
		a.pattern(t.Rest, value{}, set)
	}
}

// defaults visits default-value expressions nested in a binding pattern.
func (a *analyzer) defaults(target ast.Expression) {
	if a.depth++; a.depth > maxDepth {
		a.result.Truncated = true
		a.depth--
		return
	}
	defer func() { a.depth-- }()
	switch t := target.(type) {
	case *ast.AssignExpression:
		a.defaults(t.Left)
		a.expr(t.Right)
	case *ast.ArrayPattern:
		for _, e := range t.Elements {
			a.defaults(e)
		}
		a.defaults(t.Rest)
	case *ast.ObjectPattern:
		for _, p := range t.Properties {
			switch p := p.(type) {
			case *ast.PropertyShort:
				a.expr(p.Initializer)
			case *ast.PropertyKeyed:
				if p.Computed {
					a.expr(p.Key)
				}
				a.defaults(p.Value)
			}
		}
		a.defaults(t.Rest)
	}
}

func (a *analyzer) statements(list []ast.Statement) {
	for _, s := range list {
		switch s := s.(type) {
		case *ast.FunctionDeclaration:
			name := s.Function.Name.Name.String()
			v := a.newUnit(s.Function, name)
			if a.writes[name] > 0 {
				v = value{}
			}
			a.scope.names[name] = v
		case *ast.ClassDeclaration:
			if s.Class.Name != nil {
				a.scope.names[s.Class.Name.Name.String()] = value{}
			}
		case *ast.LexicalDeclaration:
			for _, b := range s.List {
				a.bind(b.Target, value{})
			}
		}
	}
	for _, s := range list {
		a.statement(s)
	}
}
func (a *analyzer) block(visit func()) {
	outer := a.scope
	a.scope = &scope{parent: outer, names: map[string]value{}}
	visit()
	a.scope = outer
}

func (a *analyzer) statement(s ast.Statement) {
	if a.depth++; a.depth > maxDepth {
		a.result.Truncated = true
		a.depth--
		return
	}
	defer func() { a.depth-- }()
	switch s := s.(type) {
	case nil, *ast.EmptyStatement, *ast.BranchStatement, *ast.DebuggerStatement:
	case *ast.BlockStatement:
		a.block(func() { a.statements(s.List) })
	case *ast.ExpressionStatement:
		a.expr(s.Expression)
	case *ast.VariableStatement:
		a.bindings(s.List, token.VAR, a.offset(s.Var))
	case *ast.LexicalDeclaration:
		a.bindings(s.List, s.Token, a.offset(s.Idx))
	case *ast.FunctionDeclaration:
		a.exportDeclaration(a.offset(s.Idx0()), s.Function.Name)
	case *ast.ClassDeclaration:
		a.expr(s.Class)
	case *ast.IfStatement:
		a.expr(s.Test)
		a.statement(s.Consequent)
		a.statement(s.Alternate)
	case *ast.ForStatement:
		a.block(func() {
			switch i := s.Initializer.(type) {
			case *ast.ForLoopInitializerExpression:
				a.expr(i.Expression)
			case *ast.ForLoopInitializerVarDeclList:
				a.bindings(i.List, token.VAR, -1)
			case *ast.ForLoopInitializerLexicalDecl:
				a.bindings(i.LexicalDeclaration.List, i.LexicalDeclaration.Token, -1)
			}
			a.expr(s.Test)
			a.expr(s.Update)
			a.statement(s.Body)
		})
	case *ast.ForInStatement:
		a.forInto(s.Into, s.Source, s.Body)
	case *ast.ForOfStatement:
		a.forInto(s.Into, s.Source, s.Body)
	case *ast.WhileStatement:
		a.expr(s.Test)
		a.statement(s.Body)
	case *ast.DoWhileStatement:
		a.statement(s.Body)
		a.expr(s.Test)
	case *ast.LabelledStatement:
		a.statement(s.Statement)
	case *ast.ReturnStatement:
		a.expr(s.Argument)
	case *ast.ThrowStatement:
		a.expr(s.Argument)
	case *ast.SwitchStatement:
		a.expr(s.Discriminant)
		a.block(func() {
			for _, c := range s.Body {
				a.expr(c.Test)
				a.statements(c.Consequent)
			}
		})
	case *ast.TryStatement:
		a.statement(s.Body)
		if s.Catch != nil {
			a.block(func() {
				if s.Catch.Parameter != nil {
					a.bind(s.Catch.Parameter, value{})
					a.defaults(s.Catch.Parameter)
				}
				a.statement(s.Catch.Body)
			})
		}
		if s.Finally != nil {
			a.statement(s.Finally)
		}
	case *ast.WithStatement:
		// Names inside "with" may come from the object, so none can be trusted.
		a.expr(s.Object)
		a.result.Truncated = true
	default:
		a.result.Truncated = true
	}
}

func (a *analyzer) forInto(into ast.ForInto, source ast.Expression, body ast.Statement) {
	a.expr(source)
	a.block(func() {
		switch i := into.(type) {
		case *ast.ForIntoVar:
			a.write(i.Binding.Target)
		case *ast.ForDeclaration:
			a.bind(i.Target, value{})
			a.defaults(i.Target)
		case *ast.ForIntoExpression:
			a.write(i.Expression)
		}
		a.statement(body)
	})
}

// write counts an assignment. Names written more than once never keep a
// constant value, regardless of scope; that is conservative by design.
func (a *analyzer) write(target ast.Expression) {
	if a.count {
		a.pattern(target, value{}, func(name string, _ value) { a.writes[name] += 2 })
	}
}

func (a *analyzer) bindings(list []*ast.Binding, declared token.Token, offset int) {
	for _, b := range list {
		a.defaults(b.Target)
		if b.Initializer == nil {
			continue
		}
		v := a.initializer(b.Initializer, b.Target)
		if declared != token.CONST && a.count {
			a.pattern(b.Target, value{}, func(name string, _ value) { a.writes[name]++ })
		}
		a.pattern(b.Target, v, func(name string, v value) {
			if declared != token.CONST && a.writes[name] > 1 {
				v = value{}
			}
			if owner, _, ok := a.scope.find(name); declared == token.VAR && ok {
				owner.names[name] = v
			} else {
				a.scope.names[name] = v
			}
		})
	}
	if a.info.exportDecls[offset] {
		for _, b := range list {
			a.pattern(b.Target, value{}, func(name string, _ value) {
				_, v, _ := a.scope.find(name)
				a.export(name, v)
			})
		}
	}
}

// initializer evaluates and visits the right side of a binding. Functions and
// plain aliases are named, not treated as being invoked.
func (a *analyzer) initializer(e, target ast.Expression) value {
	if isFunction(e) {
		name := "anonymous"
		switch t := target.(type) {
		case *ast.Identifier:
			name = t.Name.String()
		case *ast.DotExpression:
			name = t.Identifier.Name.String()
		}
		return a.newUnit(e, name)
	}
	if _, ok := e.(*ast.Identifier); !ok {
		a.expr(e)
	}
	return a.eval(e, 0)
}

func (a *analyzer) exportDeclaration(offset int, id *ast.Identifier) {
	if id == nil {
		return
	}
	_, v, _ := a.scope.find(id.Name.String())
	if a.info.exportDecls[offset] {
		a.export(id.Name.String(), v)
	}
	if a.info.defaultDecl[offset] {
		a.export("default", v)
	}
}
func (a *analyzer) export(name string, v value) {
	e := Export{}
	switch v.kind {
	case function:
		e.Unit = v.unit
	case module:
		e.Module, e.Member = v.text, ""
	case member:
		e.Module, e.Member = v.text, v.member
	default:
		delete(a.result.Exports, name)
		return
	}
	a.result.Exports[name] = e
}

// assign handles "target = value", including CommonJS exports.
func (a *analyzer) assign(s *ast.AssignExpression) {
	switch left := s.Left.(type) {
	case *ast.Identifier:
		name := left.Name.String()
		if a.count {
			a.writes[name]++
			if s.Operator != token.ASSIGN {
				a.writes[name]++
			}
		}
		if name == defaultAlias {
			a.exportValue(s.Right, "default")
			return
		}
		v := a.initializer(s.Right, left)
		owner, _, ok := a.scope.find(name)
		if !ok {
			owner = a.root
		}
		if a.writes[name] > 1 {
			v = value{}
		}
		owner.names[name] = v
		return
	case *ast.DotExpression, *ast.BracketExpression:
		object, name := a.property(left)
		if object.kind == moduleObject && name == "exports" {
			a.result.Exports = map[string]Export{}
			a.exportValue(s.Right, "")
			return
		}
		if object.kind == exportsObject && name != "" {
			a.export(name, a.initializer(s.Right, left))
			return
		}
		a.expr(left)
		if isFunction(s.Right) {
			// A method stored on some object: its caller is unknown.
			a.expr(s.Right)
			return
		}
	default:
		a.write(s.Left)
		a.defaults(s.Left)
	}
	a.expr(s.Right)
}

// exportValue visits and records a whole-module export and, for an object
// literal, its statically named members. Exporting a function is not a call.
func (a *analyzer) exportValue(e ast.Expression, name string) {
	switch e := e.(type) {
	case *ast.AssignExpression: // module.exports = exports = x
		object, member := a.property(e.Left)
		id, plain := e.Left.(*ast.Identifier)
		if plain && id.Name.String() == "exports" || object.kind == moduleObject && member == "exports" {
			a.exportValue(e.Right, name)
			return
		}
	case *ast.ObjectLiteral:
		a.export(name, value{})
		for _, p := range e.Value {
			switch p := p.(type) {
			case *ast.PropertyShort:
				a.export(p.Name.Name.String(), a.eval(&p.Name, 0))
			case *ast.PropertyKeyed:
				if p.Computed {
					a.expr(p.Key)
				}
				key := a.eval(p.Key, 0)
				if key.kind != text {
					a.expr(p.Value)
					continue
				}
				if isFunction(p.Value) {
					a.export(key.text, a.newUnit(p.Value, key.text))
				} else {
					a.export(key.text, a.initializer(p.Value, nil))
				}
			default:
				a.expr(p)
			}
		}
		return
	}
	a.export(name, a.initializer(e, nil))
}

func (a *analyzer) property(e ast.Expression) (value, string) {
	switch e := e.(type) {
	case *ast.DotExpression:
		return a.eval(e.Left, 0), e.Identifier.Name.String()
	case *ast.BracketExpression:
		if key := a.eval(e.Member, 0); key.kind == text {
			return a.eval(e.Left, 0), key.text
		}
	}
	return value{}, ""
}

func (a *analyzer) expr(e ast.Expression) {
	if e == nil {
		return
	}
	if a.depth++; a.depth > maxDepth {
		a.result.Truncated = true
		a.depth--
		return
	}
	defer func() { a.depth-- }()
	switch e := e.(type) {
	case *ast.Identifier:
		// A function used as a value may be called by whoever receives it.
		if _, v, ok := a.scope.find(e.Name.String()); ok && v.kind == function {
			certain := a.certain
			a.certain = false
			a.event(Event{Kind: LocalCall, Target: v.unit, Position: a.at(e)})
			a.certain = certain
		}
	case *ast.StringLiteral, *ast.NumberLiteral, *ast.BooleanLiteral, *ast.NullLiteral, *ast.RegExpLiteral, *ast.ThisExpression, *ast.SuperExpression, *ast.MetaProperty:
	case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
		if _, named := a.units[e]; !named {
			a.enqueue(e, a.unit, false)
		}
	case *ast.CallExpression:
		a.call(e)
	case *ast.NewExpression:
		if a.eval(e.Callee, 0).kind == evalFn {
			a.unresolved(e, "dynamic_code", "Code built at run time was not analyzed")
		}
		if isFunction(e.Callee) {
			a.invoke(e.Callee, e.ArgumentList)
		} else if v := a.eval(e.Callee, 0); v.kind == function {
			a.event(Event{Kind: LocalCall, Target: v.unit, Position: a.at(e)})
		} else {
			a.expr(e.Callee)
		}
		a.exprs(e.ArgumentList)
	case *ast.AssignExpression:
		a.assign(e)
	case *ast.BinaryExpression:
		a.expr(e.Left)
		a.expr(e.Right)
	case *ast.UnaryExpression:
		if e.Operator == token.INCREMENT || e.Operator == token.DECREMENT {
			a.write(e.Operand)
		}
		a.expr(e.Operand)
	case *ast.ConditionalExpression:
		a.expr(e.Test)
		a.expr(e.Consequent)
		a.expr(e.Alternate)
	case *ast.SequenceExpression:
		a.exprs(e.Sequence)
	case *ast.ArrayLiteral:
		a.exprs(e.Value)
	case *ast.ObjectLiteral:
		for _, p := range e.Value {
			a.expr(p)
		}
	case *ast.PropertyShort:
		a.expr(&e.Name)
		a.expr(e.Initializer)
	case *ast.PropertyKeyed:
		if e.Computed {
			a.expr(e.Key)
		}
		a.expr(e.Value)
	case *ast.SpreadElement:
		a.expr(e.Expression)
	case *ast.DotExpression:
		a.expr(e.Left)
	case *ast.PrivateDotExpression:
		a.expr(e.Left)
	case *ast.BracketExpression:
		a.expr(e.Left)
		a.expr(e.Member)
	case *ast.OptionalChain:
		a.expr(e.Expression)
	case *ast.Optional:
		a.expr(e.Expression)
	case *ast.TemplateLiteral:
		a.expr(e.Tag)
		a.exprs(e.Expressions)
	case *ast.AwaitExpression:
		a.expr(e.Argument)
	case *ast.YieldExpression:
		a.expr(e.Argument)
	case *ast.ClassLiteral:
		a.class(e)
	default:
		a.result.Truncated = true
	}
}
func (a *analyzer) exprs(list []ast.Expression) {
	for _, e := range list {
		a.expr(e)
	}
}

// class attributes method bodies to the enclosing unit as possible, not
// established, operations. Static initializers run with the definition.
func (a *analyzer) class(c *ast.ClassLiteral) {
	a.expr(c.SuperClass)
	for _, element := range c.Body {
		switch m := element.(type) {
		case *ast.MethodDefinition:
			if m.Computed {
				a.expr(m.Key)
			}
			a.expr(m.Body)
		case *ast.FieldDefinition:
			if m.Computed {
				a.expr(m.Key)
			}
			certain := a.certain
			a.certain = certain && m.Static
			a.expr(m.Initializer)
			a.certain = certain
		case *ast.ClassStaticBlock:
			a.block(func() {
				a.declareVars(m.DeclarationList)
				a.statements(m.Block.List)
			})
		default:
			a.result.Truncated = true
		}
	}
}

func (a *analyzer) invoke(f ast.Expression, args []ast.Expression) {
	values := make([]value, len(args))
	for i, arg := range args {
		if _, spread := arg.(*ast.SpreadElement); spread {
			break
		}
		values[i] = a.eval(arg, 0)
	}
	a.block(func() {
		switch f := f.(type) {
		case *ast.FunctionLiteral:
			a.body(f.ParameterList, f.DeclarationList, f.Body, values)
		case *ast.ArrowFunctionLiteral:
			a.body(f.ParameterList, f.DeclarationList, f.Body, values)
		}
	})
}

func strip(e ast.Expression) ast.Expression {
	for {
		switch o := e.(type) {
		case *ast.OptionalChain:
			e = o.Expression
		case *ast.Optional:
			e = o.Expression
		default:
			return e
		}
	}
}

func (a *analyzer) call(c *ast.CallExpression) {
	callee := strip(c.Callee)
	if isFunction(callee) {
		a.exprs(c.ArgumentList)
		a.invoke(callee, c.ArgumentList)
		return
	}
	if dot, ok := callee.(*ast.DotExpression); ok && isFunction(dot.Left) {
		if name := dot.Identifier.Name.String(); name == "call" || name == "apply" {
			a.exprs(c.ArgumentList)
			a.invoke(dot.Left, nil)
			return
		}
	}
	v := a.eval(callee, 0)
	switch v.kind {
	case requireFn:
		if target := a.arg(c, 0); target.kind == text {
			a.event(Event{Kind: Import, Module: target.text, Position: a.at(c)})
		} else {
			a.unresolved(c, "dynamic_import", "Computed module name was not resolved")
		}
	case evalFn:
		a.unresolved(c, "dynamic_code", "Code built at run time was not analyzed")
	case function:
		a.event(Event{Kind: LocalCall, Target: v.unit, Position: a.at(c)})
	case module:
		if IsLocal(v.text) {
			a.event(Event{Kind: ModuleCall, Module: v.text, Position: a.at(c)})
		}
	case member:
		switch v.text {
		case "child_process":
			a.command(c, v.member)
		case "vm":
			a.unresolved(c, "dynamic_code", "Code built at run time was not analyzed")
		default:
			if IsLocal(v.text) {
				a.event(Event{Kind: ModuleCall, Module: v.text, Member: v.member, Position: a.at(c)})
			}
		}
	}
	if _, plain := callee.(*ast.Identifier); !plain {
		a.expr(callee)
	}
	a.exprs(c.ArgumentList)
}

func (a *analyzer) arg(c *ast.CallExpression, i int) value {
	if i >= len(c.ArgumentList) {
		return value{}
	}
	return a.eval(c.ArgumentList[i], 0)
}

func (a *analyzer) command(c *ast.CallExpression, api string) {
	event := Event{Kind: Command, API: "child_process." + api, Position: a.at(c)}
	fail := func() {
		a.unresolved(c, "dynamic_command", "Computed command, arguments or working directory was not resolved")
	}
	first := a.arg(c, 0)
	if first.kind != text {
		fail()
		return
	}
	rest := c.ArgumentList[1:]
	shell := false
	switch api {
	case "exec", "execSync":
		shell = true
	case "spawn", "spawnSync", "execFile", "execFileSync", "fork":
		event.Argv = []string{first.text}
		if api == "fork" {
			event.Argv = []string{"node", first.text}
		}
		if len(rest) > 0 {
			_, options := rest[0].(*ast.ObjectLiteral)
			if !options && !a.callback(rest[0]) {
				list, ok := a.list(rest[0])
				if !ok {
					fail()
					return
				}
				event.Argv = append(event.Argv, list...)
				rest = rest[1:]
			}
		}
	default:
		fail()
		return
	}
	if len(rest) > 0 && !a.callback(rest[0]) {
		object, ok := rest[0].(*ast.ObjectLiteral)
		if !ok {
			fail()
			return
		}
		for _, p := range object.Value {
			switch p := p.(type) {
			case *ast.PropertyShort:
				if name := p.Name.Name.String(); name == "cwd" || name == "shell" || name == "execArgv" {
					fail()
					return
				}
			case *ast.PropertyKeyed:
				key := a.eval(p.Key, 0)
				if key.kind != text {
					fail()
					return
				}
				switch key.text {
				case "cwd":
					switch dir := a.eval(p.Value, 0); dir.kind {
					case text:
						event.Cwd = dir.text
					case workingDir:
					default:
						fail()
						return
					}
				case "execArgv":
					fail()
					return
				case "shell":
					if b, ok := p.Value.(*ast.BooleanLiteral); ok && b.Value || a.eval(p.Value, 0).kind == text {
						shell = true
					}
				}
			default:
				fail()
				return
			}
		}
	}
	if shell {
		event.Shell = first.text
		if len(event.Argv) > 0 {
			event.Shell = strings.Join(event.Argv, " ")
			event.Argv = nil
		}
	}
	a.event(event)
}
func (a *analyzer) callback(e ast.Expression) bool {
	return isFunction(e) || a.eval(e, 0).kind == function
}
func (a *analyzer) list(e ast.Expression) ([]string, bool) {
	array, ok := e.(*ast.ArrayLiteral)
	if !ok {
		return nil, false
	}
	out := []string{}
	for _, item := range array.Value {
		v := a.eval(item, 0)
		if v.kind != text {
			return nil, false
		}
		out = append(out, v.text)
	}
	return out, true
}

func constant(s string) value {
	if len(s) > maxTextLength {
		return value{}
	}
	return value{kind: text, text: s}
}

// moduleName drops the optional node: scheme of built-in modules.
func moduleName(s string) string { return strings.TrimPrefix(s, "node:") }

func (a *analyzer) memberOf(v value, name string) value {
	switch v.kind {
	case module:
		spec := moduleName(v.text)
		switch {
		case spec == "util" && name == "promisify":
			return value{kind: promisify}
		case spec == "module" && name == "createRequire":
			return value{kind: createRequire}
		case spec == "url" && name == "URL":
			return value{kind: urlConstructor}
		case spec == "process":
			return a.memberOf(value{kind: processObject}, name)
		}
		return value{kind: member, text: spec, member: name}
	case member:
		if v.member == "default" { // default import of a CommonJS module
			return a.memberOf(value{kind: module, text: v.text}, name)
		}
	case processObject:
		switch name {
		case "execPath":
			return constant("node")
		case "cwd":
			return value{kind: cwdFn}
		case "default":
			return v
		}
	case moduleObject:
		switch name {
		case "exports":
			return value{kind: exportsObject}
		case "require":
			return value{kind: requireFn}
		}
	case requireFn:
		if name == "resolve" {
			return value{kind: resolveFn}
		}
	case importMeta:
		switch name {
		case "url", "filename":
			return constant(RootMark + a.name)
		case "dirname":
			return constant(RootMark + path.Dir(a.name))
		}
	case text:
		if strings.HasPrefix(v.text, RootMark) && (name == "pathname" || name == "href") {
			return v
		}
	}
	return value{}
}

// eval returns the constant meaning of an expression, or unknown. It has no
// side effects and performs only string and path arithmetic.
func (a *analyzer) eval(e ast.Expression, depth int) value {
	if depth > maxEvalDepth || e == nil {
		return value{}
	}
	if a.built > maxTextTotal {
		a.result.Truncated = true
		return value{}
	}
	switch e := e.(type) {
	case *ast.Identifier:
		name := e.Name.String()
		if _, v, ok := a.scope.find(name); ok {
			return v
		}
		if a.writes[name] > 0 {
			return value{}
		}
		switch name {
		case "require", importAlias:
			return value{kind: requireFn}
		case "eval", "Function":
			return value{kind: evalFn}
		case "process":
			return value{kind: processObject}
		case "module":
			return value{kind: moduleObject}
		case "exports":
			return value{kind: exportsObject}
		case "URL":
			return value{kind: urlConstructor}
		case "__dirname":
			return constant(RootMark + path.Dir(a.name))
		case "__filename":
			return constant(RootMark + a.name)
		}
	case *ast.StringLiteral:
		if s := e.Value.String(); !strings.Contains(s, RootMark) {
			return constant(s)
		}
	case *ast.TemplateLiteral:
		if e.Tag != nil {
			return value{}
		}
		var b strings.Builder
		for i, element := range e.Elements {
			s := element.Parsed.String()
			if strings.Contains(s, RootMark) {
				return value{}
			}
			b.WriteString(s)
			if i < len(e.Expressions) {
				v := a.eval(e.Expressions[i], depth+1)
				if v.kind != text {
					return value{}
				}
				b.WriteString(v.text)
			}
			if b.Len() > maxTextLength {
				return value{}
			}
		}
		a.built += b.Len()
		return constant(b.String())
	case *ast.BinaryExpression:
		if e.Operator == token.PLUS {
			left := a.eval(e.Left, depth+1)
			if left.kind != text {
				return value{}
			}
			if right := a.eval(e.Right, depth+1); right.kind == text {
				a.built += len(left.text) + len(right.text)
				return constant(left.text + right.text)
			}
		}
	case *ast.SequenceExpression:
		return a.eval(e.Sequence[len(e.Sequence)-1], depth+1)
	case *ast.AssignExpression:
		if e.Operator == token.ASSIGN {
			return a.eval(e.Right, depth+1)
		}
	case *ast.AwaitExpression:
		return a.eval(e.Argument, depth+1)
	case *ast.OptionalChain:
		return a.eval(e.Expression, depth+1)
	case *ast.Optional:
		return a.eval(e.Expression, depth+1)
	case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
		if id, ok := a.units[e]; ok {
			return value{kind: function, unit: id}
		}
	case *ast.DotExpression:
		name := e.Identifier.Name.String()
		if id, ok := e.Left.(*ast.Identifier); ok && id.Name.String() == importAlias && name == "meta" {
			return value{kind: importMeta}
		}
		return a.memberOf(a.eval(e.Left, depth+1), name)
	case *ast.BracketExpression:
		left := a.eval(e.Left, depth+1)
		if key := a.eval(e.Member, depth+1); key.kind == text {
			return a.memberOf(left, key.text)
		}
		if left.kind == module {
			return value{kind: member, text: moduleName(left.text), member: "?"}
		}
	case *ast.NewExpression:
		if a.eval(e.Callee, depth+1).kind == urlConstructor && len(e.ArgumentList) == 2 {
			target, base := a.eval(e.ArgumentList[0], depth+1), a.eval(e.ArgumentList[1], depth+1)
			if target.kind == text && base.kind == text && strings.HasPrefix(target.text, ".") && strings.HasPrefix(base.text, RootMark) {
				return joinPath([]string{RootMark + path.Dir(base.text[1:]), target.text})
			}
		}
	case *ast.CallExpression:
		return a.evalCall(e, depth)
	}
	return value{}
}

func (a *analyzer) evalCall(c *ast.CallExpression, depth int) value {
	callee := strip(c.Callee)
	if dot, ok := callee.(*ast.DotExpression); ok && dot.Identifier.Name.String() == "join" {
		if _, literal := dot.Left.(*ast.ArrayLiteral); literal && len(c.ArgumentList) == 1 {
			items, ok := a.list(dot.Left)
			separator := a.eval(c.ArgumentList[0], depth+1)
			if ok && separator.kind == text && len(items)*len(separator.text) <= maxTextLength {
				joined := strings.Join(items, separator.text)
				a.built += len(joined)
				return constant(joined)
			}
			return value{}
		}
	}
	v := a.eval(callee, depth+1)
	args := make([]value, 0, len(c.ArgumentList))
	texts := []string{}
	for _, e := range c.ArgumentList {
		if len(args) == 32 {
			return value{}
		}
		arg := a.eval(e, depth+1)
		args = append(args, arg)
		if arg.kind == text {
			texts = append(texts, arg.text)
		}
	}
	constants := len(args) > 0 && len(texts) == len(args)
	switch v.kind {
	case requireFn:
		if constants {
			return value{kind: module, text: texts[0]}
		}
	case createRequire:
		// Only a require anchored at this file resolves names the same way.
		if constants && texts[0] == RootMark+a.name {
			return value{kind: requireFn}
		}
	case resolveFn:
		if constants && strings.HasPrefix(texts[0], ".") {
			return joinPath([]string{RootMark + path.Dir(a.name), texts[0]})
		}
	case promisify:
		if len(args) == 1 {
			return args[0]
		}
	case cwdFn:
		return value{kind: workingDir}
	case member:
		switch v.text {
		case "path", "path/posix":
			if !constants {
				return value{}
			}
			switch v.member {
			case "resolve":
				if !strings.HasPrefix(texts[0], RootMark) {
					return value{} // depends on the working directory
				}
				return joinPath(texts)
			case "join":
				return joinPath(texts)
			case "normalize":
				return joinPath(texts[:1])
			case "dirname":
				if strings.HasPrefix(texts[0], RootMark) {
					if path.Clean(texts[0][1:]) == "." {
						return value{} // above the scan root
					}
					return constant(RootMark + path.Dir(texts[0][1:]))
				}
				return constant(path.Dir(texts[0]))
			}
		case "url":
			if v.member == "fileURLToPath" && constants && strings.HasPrefix(texts[0], RootMark) {
				return args[0]
			}
		}
	}
	return value{}
}

// joinPath joins constant segments. A path leaving the scan root is unknown.
func joinPath(parts []string) value {
	rooted := strings.HasPrefix(parts[0], RootMark)
	clean := make([]string, len(parts))
	for i, p := range parts {
		if i > 0 && (strings.HasPrefix(p, "/") || strings.HasPrefix(p, RootMark)) {
			return value{}
		}
		clean[i] = strings.TrimPrefix(p, RootMark)
	}
	joined := path.Join(clean...)
	if !rooted {
		return constant(joined)
	}
	if joined == ".." || strings.HasPrefix(joined, "../") {
		return value{}
	}
	return constant(RootMark + joined)
}

// IsLocal reports whether a specifier names a file rather than a package.
func IsLocal(spec string) bool {
	return spec == "." || spec == ".." || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, RootMark)
}
