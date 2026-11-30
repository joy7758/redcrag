//go:build ignore

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/scanner"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type Finding struct {
	File      string `json:"file"`
	Kind      string `json:"kind"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type SkipItem struct {
	File      string `json:"file"`
	Package   string `json:"package"`
	Func      string `json:"func"`
	Line      int    `json:"line"`
	Category  string `json:"category"`
	GuardExpr string `json:"guard_expr,omitempty"`
}

type BundleFile struct {
	RelPath string `json:"relpath"`
	Content string `json:"content"`
}

type StdinBundle struct {
	GoMod  string            `json:"go_mod,omitempty"`
	GoMods map[string]string `json:"go_mods,omitempty"`
	Files  []BundleFile      `json:"files"`
}

type ScanOutput struct {
	ASTScanner          string     `json:"ast_scanner"`
	Clean               bool       `json:"clean"`
	TestFiles           []string   `json:"test_files"`
	FabricationFindings []Finding  `json:"fabrication_findings"`
	SkipInventory       []SkipItem `json:"skip_inventory"`
	NonTestParseErrors  []Finding  `json:"non_test_parse_errors,omitempty"`
}

type fileContext struct {
	fset        *token.FileSet
	pkgImport   string
	imports     map[string]string
	testingName string
	osName      string
	runtimeName string
	execName    string
	termAliases map[string]bool
	fileConsts  map[string]int64
	pkgDecls    map[string]bool
}

type bindKind int

const (
	bindOther bindKind = iota
	bindMRun
	bindConstInt
)

type varBinding struct {
	kind     bindKind
	constVal int64
}

func exprText(fset *token.FileSet, n ast.Node) string {
	var buf bytes.Buffer
	_ = printer.Fprint(&buf, fset, n)
	return buf.String()
}

func physLine(fset *token.FileSet, pos token.Pos) int {
	if !pos.IsValid() {
		return 1
	}
	ln := fset.PositionFor(pos, false).Line
	if ln < 1 {
		return 1
	}
	return ln
}

func offsetToPhysicalLineCol(src []byte, offset int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if offset > len(src) {
		offset = len(src)
	}
	line := 1
	col := 1
	for _, b := range src[:offset] {
		if b == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

func formatParseError(relPath string, src []byte, err error) (int, string) {
	if el, ok := err.(scanner.ErrorList); ok && len(el) > 0 {
		e := el[0]
		ln, col := offsetToPhysicalLineCol(src, e.Pos.Offset)
		return ln, fmt.Sprintf("%s:%d:%d: %s", relPath, ln, col, e.Msg)
	}
	return 1, fmt.Sprintf("%s:1:1: %v", relPath, err)
}

func parseModulePathContent(content string) string {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.HasPrefix(line, "module ") {
			mod := strings.TrimSpace(strings.TrimPrefix(line, "module "))
			mod = strings.Trim(mod, `"`)
			if mod != "" {
				return mod
			}
		}
	}
	return ""
}

func packageImportForGoMods(rootModPath string, goMods map[string]string, relDir string) string {
	relSlash := path.Clean(filepath.ToSlash(relDir))
	cur := relSlash
	for {
		modKey := "go.mod"
		if cur != "." && cur != "" {
			modKey = cur + "/go.mod"
		}
		if modContent, ok := goMods[modKey]; ok {
			subMod := parseModulePathContent(modContent)
			if subMod != "" {
				if cur == relSlash {
					return subMod
				}
				subRel := strings.TrimPrefix(relSlash, cur+"/")
				if cur == "." {
					subRel = relSlash
				}
				return packageImportForRelDir(subMod, subRel)
			}
		}
		if cur == "." || cur == "" {
			break
		}
		cur = path.Dir(cur)
	}
	return packageImportForRelDir(rootModPath, relSlash)
}

func packageImportForRelDir(modPath, relDir string) string {
	relSlash := path.Clean(filepath.ToSlash(relDir))
	if relSlash == "." || relSlash == "" {
		if modPath != "" {
			return modPath
		}
		return "."
	}
	if modPath != "" {
		return modPath + "/" + relSlash
	}
	return relSlash
}

func hasPlatformBuildConstraint(relPath string, fileAST *ast.File) bool {
	base := path.Base(filepath.ToSlash(relPath))
	for _, suf := range []string{"_windows.go", "_unix.go", "_linux.go", "_darwin.go", "_freebsd.go", "_openbsd.go", "_netbsd.go", "_windows_test.go", "_unix_test.go", "_linux_test.go", "_darwin_test.go"} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	osKeywords := []string{"windows", "unix", "linux", "darwin", "freebsd", "openbsd", "netbsd", "amd64", "arm64"}
	for _, cg := range fileAST.Comments {
		for _, c := range cg.List {
			txt := strings.TrimSpace(c.Text)
			if strings.HasPrefix(txt, "//go:build") || strings.HasPrefix(txt, "// +build") {
				low := strings.ToLower(txt)
				for _, kw := range osKeywords {
					if strings.Contains(low, kw) {
						return true
					}
				}
			}
		}
	}
	return false
}

func collectBuildTagBoolFuncsFromEntries(entries []BundleFile, rootModPath string, goMods map[string]string) map[string]bool {
	out := make(map[string]bool)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.RelPath, ".go") {
			continue
		}
		fset := token.NewFileSet()
		srcBytes := []byte(entry.Content)
		fileAST, err := parser.ParseFile(fset, entry.RelPath, srcBytes, parser.ParseComments)
		if err != nil || !hasPlatformBuildConstraint(entry.RelPath, fileAST) {
			continue
		}
		pkgImport := packageImportForGoMods(rootModPath, goMods, path.Dir(filepath.ToSlash(entry.RelPath)))
		for _, decl := range fileAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Body == nil || fn.Name == nil {
				continue
			}
			if fn.Type.Params != nil && fn.Type.Params.NumFields() != 0 {
				continue
			}
			if fn.Type.Results == nil || fn.Type.Results.NumFields() != 1 {
				continue
			}
			resIdent, ok := fn.Type.Results.List[0].Type.(*ast.Ident)
			if !ok || resIdent.Name != "bool" {
				continue
			}
			if len(fn.Body.List) != 1 {
				continue
			}
			ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				continue
			}
			retIdent, ok := ret.Results[0].(*ast.Ident)
			if ok && (retIdent.Name == "true" || retIdent.Name == "false") {
				out[pkgImport+"."+fn.Name.Name] = true
			}
		}
	}
	return out
}

func collectPackageTopLevelDeclsFromEntries(entries []BundleFile) (map[string]map[string]bool, []Finding) {
	out := make(map[string]map[string]bool)
	var nonTestErrs []Finding
	for _, entry := range entries {
		if !strings.HasSuffix(entry.RelPath, ".go") {
			continue
		}
		relSlash := filepath.ToSlash(entry.RelPath)
		fset := token.NewFileSet()
		srcBytes := []byte(entry.Content)
		fileAST, err := parser.ParseFile(fset, relSlash, srcBytes, 0)
		if err != nil || fileAST.Name == nil {
			if err != nil && !strings.HasSuffix(relSlash, "_test.go") {
				ln, detail := formatParseError(relSlash, srcBytes, err)
				nonTestErrs = append(nonTestErrs, Finding{
					File:      relSlash,
					Kind:      "parse_error",
					StartLine: ln,
					EndLine:   ln,
					Detail:    detail,
				})
			}
			continue
		}
		pkgKey := path.Dir(relSlash) + "::" + fileAST.Name.Name
		declsMap, ok := out[pkgKey]
		if !ok {
			declsMap = make(map[string]bool)
			out[pkgKey] = declsMap
		}
		for _, decl := range fileAST.Decls {
			switch dt := decl.(type) {
			case *ast.FuncDecl:
				if dt.Recv == nil && dt.Name != nil && dt.Name.Name != "_" {
					declsMap[dt.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, sp := range dt.Specs {
					switch st := sp.(type) {
					case *ast.ValueSpec:
						for _, nm := range st.Names {
							if nm.Name != "_" {
								declsMap[nm.Name] = true
							}
						}
					case *ast.TypeSpec:
						if st.Name != nil && st.Name.Name != "_" {
							declsMap[st.Name.Name] = true
						}
					}
				}
			}
		}
	}
	return out, nonTestErrs
}

func buildFileContext(fset *token.FileSet, fileAST *ast.File, pkgImport string, pkgDecls map[string]bool) *fileContext {
	if pkgDecls == nil {
		pkgDecls = make(map[string]bool)
	}
	ctx := &fileContext{
		fset:        fset,
		pkgImport:   pkgImport,
		imports:     make(map[string]string),
		termAliases: make(map[string]bool),
		fileConsts:  make(map[string]int64),
		pkgDecls:    pkgDecls,
	}
	for _, imp := range fileAST.Imports {
		pathVal, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := filepath.Base(pathVal)
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				continue
			}
			alias = imp.Name.Name
		}
		ctx.imports[alias] = pathVal
		switch pathVal {
		case "testing":
			ctx.testingName = alias
		case "os":
			ctx.osName = alias
		case "runtime":
			ctx.runtimeName = alias
		case "os/exec":
			ctx.execName = alias
		}
		if pathVal == "golang.org/x/term" || pathVal == "github.com/mattn/go-isatty" || strings.HasSuffix(pathVal, "/term") {
			ctx.termAliases[alias] = true
		}
	}
	collectConstDecls(fileAST.Decls, ctx.fileConsts)
	return ctx
}

func evalConstIntStatic(e ast.Expr, constMap map[string]int64) (int64, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.INT {
			v, err := strconv.ParseInt(x.Value, 0, 64)
			return v, err == nil
		}
	case *ast.Ident:
		v, ok := constMap[x.Name]
		return v, ok
	case *ast.ParenExpr:
		return evalConstIntStatic(x.X, constMap)
	case *ast.UnaryExpr:
		v, ok := evalConstIntStatic(x.X, constMap)
		if !ok {
			return 0, false
		}
		if x.Op == token.SUB {
			return -v, true
		}
		if x.Op == token.ADD {
			return v, true
		}
	case *ast.BinaryExpr:
		lv, lok := evalConstIntStatic(x.X, constMap)
		rv, rok := evalConstIntStatic(x.Y, constMap)
		if !lok || !rok {
			return 0, false
		}
		switch x.Op {
		case token.ADD:
			return lv + rv, true
		case token.SUB:
			return lv - rv, true
		case token.MUL:
			return lv * rv, true
		}
	}
	return 0, false
}

func collectConstDecls(decls []ast.Decl, constMap map[string]int64) {
	for _, d := range decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if name.Name == "_" || i >= len(vs.Values) {
					continue
				}
				if v, ok := evalConstIntStatic(vs.Values[i], constMap); ok {
					constMap[name.Name] = v
				}
			}
		}
	}
}

func pushScope(scopes []map[string]varBinding) []map[string]varBinding {
	return append(scopes, make(map[string]varBinding))
}

func declareBinding(scopes []map[string]varBinding, name string, b varBinding) {
	if len(scopes) == 0 || name == "" || name == "_" {
		return
	}
	scopes[len(scopes)-1][name] = b
}

func resolveBinding(scopes []map[string]varBinding, name string) (varBinding, int, bool) {
	for i := len(scopes) - 1; i >= 0; i-- {
		if b, ok := scopes[i][name]; ok {
			return b, i, true
		}
	}
	return varBinding{}, -1, false
}

func isShadowed(scopes []map[string]varBinding, name string) bool {
	if name == "" {
		return true
	}
	_, _, found := resolveBinding(scopes, name)
	return found
}

func declareFieldListBindings(scopes []map[string]varBinding, fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		for _, n := range f.Names {
			declareBinding(scopes, n.Name, varBinding{kind: bindOther})
		}
	}
}

func declareAssignOther(scopes []map[string]varBinding, lhs []ast.Expr) {
	for _, e := range lhs {
		if id, ok := e.(*ast.Ident); ok {
			declareBinding(scopes, id.Name, varBinding{kind: bindOther})
		}
	}
}

func evalConstIntScoped(e ast.Expr, scopes []map[string]varBinding, fileConsts map[string]int64) (int64, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.INT {
			v, err := strconv.ParseInt(x.Value, 0, 64)
			return v, err == nil
		}
	case *ast.Ident:
		if b, _, found := resolveBinding(scopes, x.Name); found {
			if b.kind == bindConstInt {
				return b.constVal, true
			}
			return 0, false
		}
		v, ok := fileConsts[x.Name]
		return v, ok
	case *ast.ParenExpr:
		return evalConstIntScoped(x.X, scopes, fileConsts)
	case *ast.UnaryExpr:
		v, ok := evalConstIntScoped(x.X, scopes, fileConsts)
		if !ok {
			return 0, false
		}
		if x.Op == token.SUB {
			return -v, true
		}
		if x.Op == token.ADD {
			return v, true
		}
	case *ast.BinaryExpr:
		lv, lok := evalConstIntScoped(x.X, scopes, fileConsts)
		rv, rok := evalConstIntScoped(x.Y, scopes, fileConsts)
		if !lok || !rok {
			return 0, false
		}
		switch x.Op {
		case token.ADD:
			return lv + rv, true
		case token.SUB:
			return lv - rv, true
		case token.MUL:
			return lv * rv, true
		}
	}
	return 0, false
}

func isValidMRunCall(call *ast.CallExpr, mParam string, scopes []map[string]varBinding, mReassigned bool) bool {
	if mParam == "" || mParam == "_" || mReassigned || isShadowed(scopes, mParam) || len(call.Args) != 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Run" {
		return false
	}
	recv, ok := sel.X.(*ast.Ident)
	return ok && recv.Name == mParam
}

func isValidMDelegationCall(call *ast.CallExpr, mParam string, scopes []map[string]varBinding, mReassigned bool) bool {
	if isValidMRunCall(call, mParam, scopes, mReassigned) {
		return true
	}
	if mParam == "" || mParam == "_" || mReassigned || isShadowed(scopes, mParam) {
		return false
	}
	for _, a := range call.Args {
		if id, ok := a.(*ast.Ident); ok && id.Name == mParam {
			return true
		}
	}
	return false
}

func isOsEnvOrArgsExpr(e ast.Expr, ctx *fileContext, scopes []map[string]varBinding, envVars map[string]bool) bool {
	if e == nil {
		return false
	}
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.Ident:
			if envVars[x.Name] {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if ctx.osName != "" && !isShadowed(scopes, ctx.osName) {
				if pkg, ok := x.X.(*ast.Ident); ok && pkg.Name == ctx.osName {
					if x.Sel.Name == "Args" || x.Sel.Name == "Getenv" || x.Sel.Name == "LookupEnv" {
						found = true
						return false
					}
				}
			}
		}
		return true
	})
	return found
}

func collectEnvVarsFromStmt(st ast.Stmt, ctx *fileContext, scopes []map[string]varBinding, envVars map[string]bool) map[string]bool {
	out := make(map[string]bool, len(envVars))
	for k, v := range envVars {
		out[k] = v
	}
	assign, ok := st.(*ast.AssignStmt)
	if !ok {
		return out
	}
	for i, rhs := range assign.Rhs {
		if isOsEnvOrArgsExpr(rhs, ctx, scopes, out) && i < len(assign.Lhs) {
			if id, ok := assign.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
				out[id.Name] = true
			}
		}
	}
	return out
}

func isSetupErrCond(initStmt ast.Stmt, cond ast.Expr) bool {
	hasErrNilCheck := false
	ast.Inspect(cond, func(n ast.Node) bool {
		if be, ok := n.(*ast.BinaryExpr); ok && be.Op == token.NEQ {
			if l, ok := be.X.(*ast.Ident); ok && l.Name == "err" {
				if r, ok := be.Y.(*ast.Ident); ok && r.Name == "nil" {
					hasErrNilCheck = true
					return false
				}
			}
		}
		return true
	})
	return hasErrNilCheck
}

func blockHasOnlyNonZeroOsExit(block *ast.BlockStmt, ctx *fileContext, scopes []map[string]varBinding) bool {
	if block == nil || ctx.osName == "" || isShadowed(scopes, ctx.osName) {
		return false
	}
	sawExit := false
	hasZeroOrUnknown := false
	ast.Inspect(block, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Exit" || len(call.Args) != 1 {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == ctx.osName {
			sawExit = true
			if v, ok := evalConstIntScoped(call.Args[0], scopes, ctx.fileConsts); !ok || v == 0 {
				hasZeroOrUnknown = true
			}
		}
		return true
	})
	return sawExit && !hasZeroOrUnknown
}

func detectMParamReassignment(body *ast.BlockStmt, mParam string) bool {
	if mParam == "" || mParam == "_" {
		return false
	}
	reassigned := false
	var walk func(n ast.Node, scopes []map[string]varBinding)
	walk = func(n ast.Node, scopes []map[string]varBinding) {
		if n == nil || reassigned {
			return
		}
		switch s := n.(type) {
		case *ast.BlockStmt:
			sc := pushScope(scopes)
			for _, st := range s.List {
				walk(st, sc)
			}
		case *ast.FuncLit:
			sc := pushScope(scopes)
			declareFieldListBindings(sc, s.Type.Params)
			declareFieldListBindings(sc, s.Type.Results)
			walk(s.Body, sc)
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok && (gd.Tok == token.VAR || gd.Tok == token.CONST) {
				for _, sp := range gd.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for _, val := range vs.Values {
							walk(val, scopes)
						}
						for _, nm := range vs.Names {
							declareBinding(scopes, nm.Name, varBinding{kind: bindOther})
						}
					}
				}
			}
		case *ast.AssignStmt:
			for _, r := range s.Rhs {
				walk(r, scopes)
			}
			for _, l := range s.Lhs {
				if _, ok := l.(*ast.Ident); !ok {
					walk(l, scopes)
				}
			}
			if s.Tok == token.DEFINE {
				declareAssignOther(scopes, s.Lhs)
			} else {
				for _, l := range s.Lhs {
					if id, ok := l.(*ast.Ident); ok && id.Name == mParam && !isShadowed(scopes, mParam) {
						reassigned = true
						return
					}
				}
			}
		case *ast.IfStmt:
			sc := pushScope(scopes)
			walk(s.Init, sc)
			walk(s.Cond, sc)
			walk(s.Body, sc)
			walk(s.Else, sc)
		case *ast.ForStmt:
			sc := pushScope(scopes)
			walk(s.Init, sc)
			walk(s.Cond, sc)
			walk(s.Post, sc)
			walk(s.Body, sc)
		case *ast.RangeStmt:
			walk(s.X, scopes)
			sc := pushScope(scopes)
			if s.Tok == token.DEFINE {
				declareAssignOther(sc, []ast.Expr{s.Key, s.Value})
			} else {
				for _, l := range []ast.Expr{s.Key, s.Value} {
					if l == nil {
						continue
					}
					if id, ok := l.(*ast.Ident); ok {
						if id.Name == mParam && !isShadowed(sc, mParam) {
							reassigned = true
							return
						}
					} else {
						walk(l, sc)
					}
				}
			}
			walk(s.Body, sc)
		case *ast.SwitchStmt:
			sc := pushScope(scopes)
			walk(s.Init, sc)
			walk(s.Tag, sc)
			walk(s.Body, sc)
		case *ast.TypeSwitchStmt:
			sc := pushScope(scopes)
			walk(s.Init, sc)
			walk(s.Assign, sc)
			walk(s.Body, sc)
		case *ast.CaseClause:
			sc := pushScope(scopes)
			for _, st := range s.Body {
				walk(st, sc)
			}
		case *ast.SelectStmt:
			walk(s.Body, scopes)
		case *ast.CommClause:
			sc := pushScope(scopes)
			if s.Comm != nil {
				walk(s.Comm, sc)
			}
			for _, st := range s.Body {
				walk(st, sc)
			}
		case *ast.LabeledStmt:
			walk(s.Stmt, scopes)
		case *ast.ExprStmt:
			walk(s.X, scopes)
		case *ast.SendStmt:
			walk(s.Chan, scopes)
			walk(s.Value, scopes)
		case *ast.DeferStmt:
			walk(s.Call, scopes)
		case *ast.GoStmt:
			walk(s.Call, scopes)
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				walk(r, scopes)
			}
		case *ast.CallExpr:
			walk(s.Fun, scopes)
			for _, a := range s.Args {
				walk(a, scopes)
			}
		case *ast.ParenExpr:
			walk(s.X, scopes)
		case *ast.BinaryExpr:
			walk(s.X, scopes)
			walk(s.Y, scopes)
		case *ast.UnaryExpr:
			walk(s.X, scopes)
		case *ast.SelectorExpr:
			walk(s.X, scopes)
		case *ast.TypeAssertExpr:
			walk(s.X, scopes)
		case *ast.IndexExpr:
			walk(s.X, scopes)
			walk(s.Index, scopes)
		case *ast.SliceExpr:
			walk(s.X, scopes)
			walk(s.Low, scopes)
			walk(s.High, scopes)
			walk(s.Max, scopes)
		case *ast.CompositeLit:
			for _, el := range s.Elts {
				walk(el, scopes)
			}
		case *ast.KeyValueExpr:
			walk(s.Key, scopes)
			walk(s.Value, scopes)
		case *ast.StarExpr:
			walk(s.X, scopes)
		}
	}
	walk(body, nil)
	return reassigned
}

func checkTestMain(ctx *fileContext, fn *ast.FuncDecl, relPath string, buildTagBoolFuncs map[string]bool, staticMode bool) ([]Finding, []SkipItem) {
	var findings []Finding
	var skips []SkipItem
	mParam := ""
	validSig := false
	if fn.Type.Params != nil && fn.Type.Params.NumFields() == 1 && ctx.testingName != "" {
		field := fn.Type.Params.List[0]
		if star, ok := field.Type.(*ast.StarExpr); ok {
			if sel, ok := star.X.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == ctx.testingName && sel.Sel.Name == "M" {
					validSig = true
					if len(field.Names) == 1 {
						mParam = field.Names[0].Name
					}
				}
			}
		}
	}
	if !validSig {
		return findings, skips
	}

	mReassigned := detectMParamReassignment(fn.Body, mParam)
	sawValidMRun := false
	ignoredMRun := false
	sawDelegatedCall := false
	sawExitPropagatingMRun := false
	exitWithoutMRun := false
	hasAnyOsExit := false
	envVars := make(map[string]bool)

	// Check if an IfStmt is a pure subprocess helper dispatch whose Else chain terminates TestMain cleanly.
	var helperChainElseTerminates func(ifS *ast.IfStmt, scopes []map[string]varBinding, ev map[string]bool) bool
	helperChainElseTerminates = func(ifS *ast.IfStmt, scopes []map[string]varBinding, ev map[string]bool) bool {
		ev2 := collectEnvVarsFromStmt(ifS.Init, ctx, scopes, ev)
		condIsHelper := isOsEnvOrArgsExpr(ifS.Cond, ctx, scopes, ev2)
		if !condIsHelper && ifS.Init != nil {
			if as, ok := ifS.Init.(*ast.AssignStmt); ok {
				for _, r := range as.Rhs {
					if isOsEnvOrArgsExpr(r, ctx, scopes, ev) {
						condIsHelper = true
						break
					}
				}
			}
		}
		if !condIsHelper {
			return false
		}
		if ifS.Else == nil {
			return false
		}
		if nextIf, ok := ifS.Else.(*ast.IfStmt); ok {
			return helperChainElseTerminates(nextIf, scopes, ev2)
		}
		if blk, ok := ifS.Else.(*ast.BlockStmt); ok {
			return !evalTestMainBlockCanFallThrough(ctx, blk, mParam, mReassigned, scopes)
		}
		return false
	}

	// Single scope-accurate recursive walk covering every Go statement and expression container
	var walk func(n ast.Node, scopes []map[string]varBinding)
	walk = func(n ast.Node, scopes []map[string]varBinding) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.BlockStmt:
			sc := pushScope(scopes)
			skipTailForHelperDispatch := false
			for _, st := range node.List {
				if staticMode && skipTailForHelperDispatch {
					if ifS, ok := st.(*ast.IfStmt); ok && isSetupErrCond(ifS.Init, ifS.Cond) && blockHasOnlyNonZeroOsExit(ifS.Body, ctx, sc) {
						continue
					}
					if es, ok := st.(*ast.ExprStmt); ok {
						if call, ok := es.X.(*ast.CallExpr); ok && ctx.osName != "" && !isShadowed(sc, ctx.osName) {
							if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
								if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == ctx.osName && sel.Sel.Name == "Exit" {
									continue
								}
							}
						}
					}
				}
				walk(st, sc)
				if staticMode {
					if ifS, ok := st.(*ast.IfStmt); ok && helperChainElseTerminates(ifS, sc, envVars) {
						skipTailForHelperDispatch = true
					}
				}
			}
		case *ast.FuncLit:
			sc := pushScope(scopes)
			declareFieldListBindings(sc, node.Type.Params)
			declareFieldListBindings(sc, node.Type.Results)
			walk(node.Body, sc)
		case *ast.DeclStmt:
			if gd, ok := node.Decl.(*ast.GenDecl); ok && (gd.Tok == token.VAR || gd.Tok == token.CONST) {
				for _, sp := range gd.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for i, val := range vs.Values {
							walk(val, scopes)
							_ = i
						}
						for i, nm := range vs.Names {
							if nm.Name == "_" {
								continue
							}
							b := varBinding{kind: bindOther}
							if i < len(vs.Values) {
								if call, ok := vs.Values[i].(*ast.CallExpr); ok && isValidMRunCall(call, mParam, scopes, mReassigned) {
									b = varBinding{kind: bindMRun}
								} else if v, ok := evalConstIntScoped(vs.Values[i], scopes, ctx.fileConsts); ok {
									b = varBinding{kind: bindConstInt, constVal: v}
								}
							}
							declareBinding(scopes, nm.Name, b)
						}
					}
				}
			}
		case *ast.IncDecStmt:
			if id, ok := node.X.(*ast.Ident); ok {
				if _, sidx, found := resolveBinding(scopes, id.Name); found {
					scopes[sidx][id.Name] = varBinding{kind: bindOther}
				}
			}
			walk(node.X, scopes)
		case *ast.UnaryExpr:
			if node.Op == token.AND {
				if id, ok := node.X.(*ast.Ident); ok {
					if _, sidx, found := resolveBinding(scopes, id.Name); found {
						scopes[sidx][id.Name] = varBinding{kind: bindOther}
					}
				}
			}
			walk(node.X, scopes)
		case *ast.ExprStmt:
			if call, ok := node.X.(*ast.CallExpr); ok && isValidMRunCall(call, mParam, scopes, mReassigned) {
				sawValidMRun = true
				ignoredMRun = true
				return
			}
			if staticMode {
				if call, ok := node.X.(*ast.CallExpr); ok && isValidMDelegationCall(call, mParam, scopes, mReassigned) {
					sawValidMRun = true
					sawDelegatedCall = true
					return
				}
			}
			walk(node.X, scopes)
		case *ast.AssignStmt:
			for _, r := range node.Rhs {
				walk(r, scopes)
			}
			for _, lhs := range node.Lhs {
				if _, ok := lhs.(*ast.Ident); !ok {
					walk(lhs, scopes)
				}
			}
			if staticMode {
				envVars = collectEnvVarsFromStmt(node, ctx, scopes, envVars)
			}
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if id, ok := node.Lhs[0].(*ast.Ident); ok && id.Name == "_" {
					if call, ok := node.Rhs[0].(*ast.CallExpr); ok && isValidMRunCall(call, mParam, scopes, mReassigned) {
						ignoredMRun = true
					}
				}
			}
			for i, lhs := range node.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				newB := varBinding{kind: bindOther}
				if node.Tok == token.DEFINE || node.Tok == token.ASSIGN {
					if i < len(node.Rhs) {
						if call, ok := node.Rhs[i].(*ast.CallExpr); ok && (isValidMRunCall(call, mParam, scopes, mReassigned) || (staticMode && isValidMDelegationCall(call, mParam, scopes, mReassigned))) {
							newB = varBinding{kind: bindMRun}
						} else if v, ok := evalConstIntScoped(node.Rhs[i], scopes, ctx.fileConsts); ok {
							newB = varBinding{kind: bindConstInt, constVal: v}
						}
					}
				}
				if node.Tok == token.DEFINE {
					declareBinding(scopes, id.Name, newB)
				} else if _, sidx, found := resolveBinding(scopes, id.Name); found {
					// If an outer variable is mutated inside a deeper branch/block, demote bindMRun unless inside top TestMain body
					if sidx < len(scopes)-1 && newB.kind == bindMRun {
						newB = varBinding{kind: bindOther}
					}
					scopes[sidx][id.Name] = newB
				}
			}
		case *ast.CallExpr:
			if isValidMRunCall(node, mParam, scopes, mReassigned) || (staticMode && isValidMDelegationCall(node, mParam, scopes, mReassigned)) {
				sawValidMRun = true
			}
			if ctx.osName != "" && !isShadowed(scopes, ctx.osName) {
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
					if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == ctx.osName && sel.Sel.Name == "Exit" && len(node.Args) == 1 {
						hasAnyOsExit = true
						arg := node.Args[0]
						if v, ok := evalConstIntScoped(arg, scopes, ctx.fileConsts); ok && v == 0 {
							lnStart := physLine(ctx.fset, node.Pos())
							lnEnd := physLine(ctx.fset, node.End())
							findings = append(findings, Finding{
								File:      relPath,
								Kind:      "testmain_hardcoded_exit_0",
								StartLine: lnStart,
								EndLine:   lnEnd,
								Detail:    fmt.Sprintf("line %d", lnStart),
							})
						}
						propagatesMRun := false
						if innerCall, ok := arg.(*ast.CallExpr); ok && (isValidMRunCall(innerCall, mParam, scopes, mReassigned) || (staticMode && isValidMDelegationCall(innerCall, mParam, scopes, mReassigned))) {
							sawExitPropagatingMRun = true
							propagatesMRun = true
						} else if id, ok := arg.(*ast.Ident); ok {
							if b, _, found := resolveBinding(scopes, id.Name); found && b.kind == bindMRun {
								sawExitPropagatingMRun = true
								propagatesMRun = true
							}
						}
						if !propagatesMRun {
							exitWithoutMRun = true
						}
					}
				}
			}
			walk(node.Fun, scopes)
			for _, a := range node.Args {
				walk(a, scopes)
			}
		case *ast.IfStmt:
			sc := pushScope(scopes)
			walk(node.Init, sc)
			if staticMode {
				envBefore := envVars
				envVars = collectEnvVarsFromStmt(node.Init, ctx, sc, envVars)
				condIsHelper := isOsEnvOrArgsExpr(node.Cond, ctx, sc, envVars)
				if !condIsHelper && node.Init != nil {
					if as, ok := node.Init.(*ast.AssignStmt); ok {
						for _, r := range as.Rhs {
							if isOsEnvOrArgsExpr(r, ctx, sc, envBefore) {
								condIsHelper = true
								break
							}
						}
					}
				}
				if condIsHelper {
					walk(node.Cond, sc)
					// Walk helper Else branch (which typically runs m.Run()); ignore subprocess helper exit in Body.
					walk(node.Else, sc)
					envVars = envBefore
					return
				}
				if isSetupErrCond(node.Init, node.Cond) && blockHasOnlyNonZeroOsExit(node.Body, ctx, sc) {
					walk(node.Cond, sc)
					walk(node.Else, sc)
					envVars = envBefore
					return
				}
				guardVars := collectIfInitGuardVars(node.Init, ctx, buildTagBoolFuncs, sc)
				if isPlatformGuardExpr(node.Cond, ctx, buildTagBoolFuncs, guardVars, sc) {
					skips = append(skips, SkipItem{
						File:      relPath,
						Package:   ctx.pkgImport,
						Func:      "TestMain",
						Line:      physLine(ctx.fset, node.Pos()),
						Category:  "platform_or_tty_guarded_only",
						GuardExpr: exprText(ctx.fset, node.Cond),
					})
				}
				walk(node.Cond, sc)
				walk(node.Body, sc)
				walk(node.Else, sc)
				envVars = envBefore
				return
			}
			walk(node.Cond, sc)
			walk(node.Body, sc)
			walk(node.Else, sc)
		case *ast.ForStmt:
			sc := pushScope(scopes)
			walk(node.Init, sc)
			walk(node.Cond, sc)
			walk(node.Post, sc)
			walk(node.Body, sc)
		case *ast.RangeStmt:
			walk(node.X, scopes)
			sc := pushScope(scopes)
			if node.Tok == token.DEFINE {
				declareAssignOther(sc, []ast.Expr{node.Key, node.Value})
			} else {
				for _, l := range []ast.Expr{node.Key, node.Value} {
					if l == nil {
						continue
					}
					if id, ok := l.(*ast.Ident); ok {
						if id.Name != "_" {
							if _, sidx, found := resolveBinding(sc, id.Name); found {
								sc[sidx][id.Name] = varBinding{kind: bindOther}
							}
						}
					} else {
						walk(l, sc)
					}
				}
			}
			walk(node.Body, sc)
		case *ast.SwitchStmt:
			sc := pushScope(scopes)
			walk(node.Init, sc)
			walk(node.Tag, sc)
			walk(node.Body, sc)
		case *ast.TypeSwitchStmt:
			sc := pushScope(scopes)
			walk(node.Init, sc)
			walk(node.Assign, sc)
			walk(node.Body, sc)
		case *ast.CaseClause:
			sc := pushScope(scopes)
			for _, expr := range node.List {
				walk(expr, sc)
			}
			for _, st := range node.Body {
				walk(st, sc)
			}
		case *ast.SelectStmt:
			walk(node.Body, scopes)
		case *ast.CommClause:
			sc := pushScope(scopes)
			if node.Comm != nil {
				walk(node.Comm, sc)
			}
			for _, st := range node.Body {
				walk(st, sc)
			}
		case *ast.LabeledStmt:
			walk(node.Stmt, scopes)
		case *ast.SendStmt:
			walk(node.Chan, scopes)
			walk(node.Value, scopes)
		case *ast.DeferStmt:
			walk(node.Call, scopes)
		case *ast.GoStmt:
			walk(node.Call, scopes)
		case *ast.ReturnStmt:
			for _, r := range node.Results {
				walk(r, scopes)
			}
		case *ast.ParenExpr:
			walk(node.X, scopes)
		case *ast.BinaryExpr:
			walk(node.X, scopes)
			walk(node.Y, scopes)
		case *ast.SelectorExpr:
			walk(node.X, scopes)
		case *ast.TypeAssertExpr:
			walk(node.X, scopes)
		case *ast.IndexExpr:
			walk(node.X, scopes)
			walk(node.Index, scopes)
		case *ast.SliceExpr:
			walk(node.X, scopes)
			walk(node.Low, scopes)
			walk(node.High, scopes)
			walk(node.Max, scopes)
		case *ast.CompositeLit:
			for _, el := range node.Elts {
				walk(el, scopes)
			}
		case *ast.KeyValueExpr:
			walk(node.Key, scopes)
			walk(node.Value, scopes)
		case *ast.StarExpr:
			walk(node.X, scopes)
		}
	}
	walk(fn.Body, nil)

	if !sawValidMRun || !testMainAllPathsRunM(ctx, fn.Body, mParam, mReassigned, buildTagBoolFuncs, staticMode) {
		lnStart := physLine(ctx.fset, fn.Pos())
		lnEnd := physLine(ctx.fset, fn.End())
		findings = append(findings, Finding{
			File:      relPath,
			Kind:      "testmain_missing_m_run",
			StartLine: lnStart,
			EndLine:   lnEnd,
			Detail:    fmt.Sprintf("line %d", lnStart),
		})
	}
	if (ignoredMRun && hasAnyOsExit && !sawDelegatedCall) || (sawValidMRun && (exitWithoutMRun || (hasAnyOsExit && !sawExitPropagatingMRun && !sawDelegatedCall))) {
		lnStart := physLine(ctx.fset, fn.Pos())
		lnEnd := physLine(ctx.fset, fn.End())
		findings = append(findings, Finding{
			File:      relPath,
			Kind:      "testmain_ignored_m_run_result",
			StartLine: lnStart,
			EndLine:   lnEnd,
			Detail:    fmt.Sprintf("line %d", lnStart),
		})
	}
	return findings, skips
}

func evalTestMainBlockCanFallThrough(ctx *fileContext, blk *ast.BlockStmt, mParam string, mReassigned bool, scopes []map[string]varBinding) bool {
	if blk == nil {
		return true
	}
	for _, st := range blk.List {
		es, ok := st.(*ast.ExprStmt)
		if !ok {
			continue
		}
		call, ok := es.X.(*ast.CallExpr)
		if !ok || ctx.osName == "" || isShadowed(scopes, ctx.osName) {
			continue
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == ctx.osName && sel.Sel.Name == "Exit" && len(call.Args) == 1 {
				if inner, ok := call.Args[0].(*ast.CallExpr); ok && isValidMDelegationCall(inner, mParam, scopes, mReassigned) {
					return false
				}
			}
		}
	}
	return true
}

type pathEffects struct {
	canFallThrough bool // path reaches end of statement without executing m.Run()
	canBreak       bool // path executes unlabeled break without executing m.Run()
	canContinue    bool // path executes unlabeled continue without executing m.Run()
	canAbort       bool // path executes return, os.Exit(!m.Run()), goto, or labeled break/continue without executing m.Run()
}

func (e pathEffects) allPathsRan() bool {
	return !e.canFallThrough && !e.canBreak && !e.canContinue && !e.canAbort
}

func seqEffects(a, b pathEffects) pathEffects {
	if !a.canFallThrough {
		return a
	}
	return pathEffects{
		canFallThrough: b.canFallThrough,
		canBreak:       a.canBreak || b.canBreak,
		canContinue:    a.canContinue || b.canContinue,
		canAbort:       a.canAbort || b.canAbort,
	}
}

func unionEffects(a, b pathEffects) pathEffects {
	return pathEffects{
		canFallThrough: a.canFallThrough || b.canFallThrough,
		canBreak:       a.canBreak || b.canBreak,
		canContinue:    a.canContinue || b.canContinue,
		canAbort:       a.canAbort || b.canAbort,
	}
}

func evalConstBoolScoped(e ast.Expr, scopes []map[string]varBinding, fileConsts map[string]int64, pkgDecls map[string]bool) (bool, bool) {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return evalConstBoolScoped(x.X, scopes, fileConsts, pkgDecls)
	case *ast.Ident:
		if !isShadowed(scopes, x.Name) && !pkgDecls[x.Name] {
			if x.Name == "true" {
				return true, true
			}
			if x.Name == "false" {
				return false, true
			}
		}
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			v, ok := evalConstBoolScoped(x.X, scopes, fileConsts, pkgDecls)
			return !v, ok
		}
	case *ast.BinaryExpr:
		switch x.Op {
		case token.LAND:
			lv, lok := evalConstBoolScoped(x.X, scopes, fileConsts, pkgDecls)
			if lok && !lv {
				return false, true
			}
			rv, rok := evalConstBoolScoped(x.Y, scopes, fileConsts, pkgDecls)
			if lok && rok {
				return lv && rv, true
			}
		case token.LOR:
			lv, lok := evalConstBoolScoped(x.X, scopes, fileConsts, pkgDecls)
			if lok && lv {
				return true, true
			}
			rv, rok := evalConstBoolScoped(x.Y, scopes, fileConsts, pkgDecls)
			if lok && rok {
				return lv || rv, true
			}
		case token.EQL, token.NEQ, token.LSS, token.GTR, token.LEQ, token.GEQ:
			if li, lok := evalConstIntScoped(x.X, scopes, fileConsts); lok {
				if ri, rok := evalConstIntScoped(x.Y, scopes, fileConsts); rok {
					switch x.Op {
					case token.EQL:
						return li == ri, true
					case token.NEQ:
						return li != ri, true
					case token.LSS:
						return li < ri, true
					case token.GTR:
						return li > ri, true
					case token.LEQ:
						return li <= ri, true
					case token.GEQ:
						return li >= ri, true
					}
				}
			}
			if x.Op == token.EQL || x.Op == token.NEQ {
				if lb, lok := evalConstBoolScoped(x.X, scopes, fileConsts, pkgDecls); lok {
					if rb, rok := evalConstBoolScoped(x.Y, scopes, fileConsts, pkgDecls); rok {
						if x.Op == token.EQL {
							return lb == rb, true
						}
						return lb != rb, true
					}
				}
			}
		}
	}
	return false, false
}

func testMainAllPathsRunM(ctx *fileContext, body *ast.BlockStmt, mParam string, mReassigned bool, buildTagBoolFuncs map[string]bool, staticMode bool) bool {
	if body == nil || mParam == "" || mParam == "_" || mReassigned {
		return false
	}
	envVars := make(map[string]bool)

	var exprRunsM func(e ast.Expr, scopes []map[string]varBinding) bool
	exprRunsM = func(e ast.Expr, scopes []map[string]varBinding) bool {
		if e == nil {
			return false
		}
		switch x := e.(type) {
		case *ast.FuncLit:
			// An uninvoked closure body never proves TestMain executed m.Run().
			return false
		case *ast.ParenExpr:
			return exprRunsM(x.X, scopes)
		case *ast.UnaryExpr:
			return exprRunsM(x.X, scopes)
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				// Short-circuit RHS is conditional on LHS.
				return exprRunsM(x.X, scopes)
			}
			return exprRunsM(x.X, scopes) || exprRunsM(x.Y, scopes)
		case *ast.SelectorExpr:
			return exprRunsM(x.X, scopes)
		case *ast.TypeAssertExpr:
			return exprRunsM(x.X, scopes)
		case *ast.StarExpr:
			return exprRunsM(x.X, scopes)
		case *ast.IndexExpr:
			return exprRunsM(x.X, scopes) || exprRunsM(x.Index, scopes)
		case *ast.SliceExpr:
			return exprRunsM(x.X, scopes) || exprRunsM(x.Low, scopes) || exprRunsM(x.High, scopes) || exprRunsM(x.Max, scopes)
		case *ast.CompositeLit:
			for _, el := range x.Elts {
				if exprRunsM(el, scopes) {
					return true
				}
			}
		case *ast.KeyValueExpr:
			return exprRunsM(x.Key, scopes) || exprRunsM(x.Value, scopes)
		case *ast.CallExpr:
			if isValidMRunCall(x, mParam, scopes, mReassigned) || (staticMode && isValidMDelegationCall(x, mParam, scopes, mReassigned)) {
				return true
			}
			if _, isLit := x.Fun.(*ast.FuncLit); !isLit {
				if exprRunsM(x.Fun, scopes) {
					return true
				}
			}
			for _, a := range x.Args {
				if exprRunsM(a, scopes) {
					return true
				}
			}
		}
		return false
	}

	isOsExitCall := func(e ast.Expr, scopes []map[string]varBinding) (*ast.CallExpr, bool) {
		call, ok := e.(*ast.CallExpr)
		if !ok || ctx.osName == "" || isShadowed(scopes, ctx.osName) || len(call.Args) != 1 {
			return nil, false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Exit" {
			return nil, false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return call, ok && pkg.Name == ctx.osName
	}

	var evalStmt func(s ast.Stmt, scopes []map[string]varBinding) pathEffects
	evalStmtList := func(stmts []ast.Stmt, scopes []map[string]varBinding) pathEffects {
		acc := pathEffects{canFallThrough: true}
		for _, st := range stmts {
			if !acc.canFallThrough {
				break
			}
			acc = seqEffects(acc, evalStmt(st, scopes))
		}
		return acc
	}

	evalStmt = func(s ast.Stmt, scopes []map[string]varBinding) pathEffects {
		if s == nil {
			return pathEffects{canFallThrough: true}
		}
		switch node := s.(type) {
		case *ast.BlockStmt:
			sc := pushScope(scopes)
			return evalStmtList(node.List, sc)
		case *ast.ReturnStmt:
			for _, r := range node.Results {
				if exprRunsM(r, scopes) {
					return pathEffects{}
				}
			}
			return pathEffects{canAbort: true}
		case *ast.BranchStmt:
			if node.Tok == token.GOTO || node.Label != nil {
				return pathEffects{canAbort: true}
			}
			if node.Tok == token.CONTINUE {
				return pathEffects{canContinue: true}
			}
			if node.Tok == token.BREAK {
				return pathEffects{canBreak: true}
			}
			return pathEffects{canFallThrough: true}
		case *ast.ExprStmt:
			if exprRunsM(node.X, scopes) {
				return pathEffects{}
			}
			if call, ok := isOsExitCall(node.X, scopes); ok {
				if exprRunsM(call.Args[0], scopes) {
					return pathEffects{}
				}
				return pathEffects{canAbort: true}
			}
			return pathEffects{canFallThrough: true}
		case *ast.AssignStmt:
			for _, l := range node.Lhs {
				if _, ok := l.(*ast.Ident); !ok && exprRunsM(l, scopes) {
					return pathEffects{}
				}
			}
			for _, r := range node.Rhs {
				if exprRunsM(r, scopes) {
					return pathEffects{}
				}
			}
			if staticMode {
				envVars = collectEnvVarsFromStmt(node, ctx, scopes, envVars)
			}
			if node.Tok == token.DEFINE {
				declareAssignOther(scopes, node.Lhs)
			}
			return pathEffects{canFallThrough: true}
		case *ast.DeclStmt:
			if gd, ok := node.Decl.(*ast.GenDecl); ok && (gd.Tok == token.VAR || gd.Tok == token.CONST) {
				for _, sp := range gd.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for i, val := range vs.Values {
							if exprRunsM(val, scopes) {
								return pathEffects{}
							}
							if staticMode && isOsEnvOrArgsExpr(val, ctx, scopes, envVars) && i < len(vs.Names) && vs.Names[i].Name != "_" {
								envVars[vs.Names[i].Name] = true
							}
						}
						for _, nm := range vs.Names {
							declareBinding(scopes, nm.Name, varBinding{kind: bindOther})
						}
					}
				}
			}
			return pathEffects{canFallThrough: true}
		case *ast.SendStmt:
			if exprRunsM(node.Chan, scopes) || exprRunsM(node.Value, scopes) {
				return pathEffects{}
			}
			return pathEffects{canFallThrough: true}
		case *ast.LabeledStmt:
			return evalStmt(node.Stmt, scopes)
		case *ast.IfStmt:
			sc := pushScope(scopes)
			if staticMode {
				envBefore := envVars
				envVars = collectEnvVarsFromStmt(node.Init, ctx, sc, envVars)
				condIsHelper := isOsEnvOrArgsExpr(node.Cond, ctx, sc, envVars)
				if !condIsHelper && node.Init != nil {
					if as, ok := node.Init.(*ast.AssignStmt); ok {
						for _, r := range as.Rhs {
							if isOsEnvOrArgsExpr(r, ctx, sc, envBefore) {
								condIsHelper = true
								break
							}
						}
					}
				}
				if condIsHelper {
					res := pathEffects{canFallThrough: true}
					if node.Else != nil {
						res = evalStmt(node.Else, sc)
					}
					envVars = envBefore
					return res
				}
				if isSetupErrCond(node.Init, node.Cond) && blockHasOnlyNonZeroOsExit(node.Body, ctx, sc) {
					res := pathEffects{canFallThrough: true}
					if node.Else != nil {
						res = evalStmt(node.Else, sc)
					}
					envVars = envBefore
					return res
				}
				guardVars := collectIfInitGuardVars(node.Init, ctx, buildTagBoolFuncs, sc)
				if isPlatformGuardExpr(node.Cond, ctx, buildTagBoolFuncs, guardVars, sc) {
					res := pathEffects{canFallThrough: true}
					if node.Else != nil {
						res = evalStmt(node.Else, sc)
					}
					envVars = envBefore
					return res
				}
				envVars = envBefore
			}
			if evalStmt(node.Init, sc).allPathsRan() || exprRunsM(node.Cond, sc) {
				return pathEffects{}
			}
			if cv, ok := evalConstBoolScoped(node.Cond, sc, ctx.fileConsts, ctx.pkgDecls); ok {
				if cv {
					return evalStmt(node.Body, sc)
				}
				if node.Else != nil {
					return evalStmt(node.Else, sc)
				}
				return pathEffects{canFallThrough: true}
			}
			be := evalStmt(node.Body, sc)
			ee := pathEffects{canFallThrough: true}
			if node.Else != nil {
				ee = evalStmt(node.Else, sc)
			}
			return unionEffects(be, ee)
		case *ast.SwitchStmt:
			sc := pushScope(scopes)
			if evalStmt(node.Init, sc).allPathsRan() || exprRunsM(node.Tag, sc) {
				return pathEffects{}
			}
			if node.Body == nil {
				return pathEffects{canFallThrough: true}
			}
			foldCase := func(ce pathEffects) pathEffects {
				return pathEffects{
					canFallThrough: ce.canFallThrough || ce.canBreak,
					canContinue:    ce.canContinue,
					canAbort:       ce.canAbort,
				}
			}
			clauses := make([]*ast.CaseClause, 0, len(node.Body.List))
			hasUnknownStmt := false
			for _, st := range node.Body.List {
				if cc, ok := st.(*ast.CaseClause); ok {
					clauses = append(clauses, cc)
				} else {
					hasUnknownStmt = true
				}
			}
			caseEndsWithFallthrough := func(cc *ast.CaseClause) bool {
				for i := len(cc.Body) - 1; i >= 0; i-- {
					st := cc.Body[i]
					if _, isEmpty := st.(*ast.EmptyStmt); isEmpty {
						continue
					}
					for {
						ls, ok := st.(*ast.LabeledStmt)
						if !ok {
							break
						}
						st = ls.Stmt
					}
					br, ok := st.(*ast.BranchStmt)
					return ok && br.Tok == token.FALLTHROUGH
				}
				return false
			}
			var evalClauseChain func(idx int) pathEffects
			evalClauseChain = func(idx int) pathEffects {
				ce := evalStmtList(clauses[idx].Body, pushScope(sc))
				if caseEndsWithFallthrough(clauses[idx]) && ce.canFallThrough && idx+1 < len(clauses) {
					nextCe := evalClauseChain(idx + 1)
					return pathEffects{
						canFallThrough: nextCe.canFallThrough,
						canBreak:       ce.canBreak || nextCe.canBreak,
						canContinue:    ce.canContinue || nextCe.canContinue,
						canAbort:       ce.canAbort || nextCe.canAbort,
					}
				}
				return ce
			}

			if node.Tag == nil {
				acc := pathEffects{canFallThrough: hasUnknownStmt}
				matchedTrue := false
				defaultIdx := -1
				for idx, cc := range clauses {
					if len(cc.List) == 0 {
						defaultIdx = idx
						continue
					}
					allConstFalse := true
					anyConstTrue := false
					for _, expr := range cc.List {
						if cv, ok := evalConstBoolScoped(expr, sc, ctx.fileConsts, ctx.pkgDecls); ok {
							if cv {
								allConstFalse = false
								anyConstTrue = true
								break
							}
						} else {
							allConstFalse = false
						}
					}
					if allConstFalse {
						continue
					}
					acc = unionEffects(acc, foldCase(evalClauseChain(idx)))
					if anyConstTrue {
						matchedTrue = true
						break
					}
				}
				if !matchedTrue {
					if defaultIdx >= 0 {
						acc = unionEffects(acc, foldCase(evalClauseChain(defaultIdx)))
					} else {
						acc.canFallThrough = true
					}
				}
				return acc
			}
			if tv, tok := evalConstIntScoped(node.Tag, sc, ctx.fileConsts); tok {
				acc := pathEffects{canFallThrough: hasUnknownStmt}
				allCasesConstNoMatch := !hasUnknownStmt
				defaultIdx := -1
				for idx, cc := range clauses {
					if len(cc.List) == 0 {
						defaultIdx = idx
						continue
					}
					allConstMismatch := true
					exactMatch := false
					for _, expr := range cc.List {
						if cv, cok := evalConstIntScoped(expr, sc, ctx.fileConsts); cok {
							if cv == tv {
								exactMatch = true
								allConstMismatch = false
								break
							}
						} else {
							allConstMismatch = false
						}
					}
					if exactMatch {
						// Preserve earlier accumulated effects from preceding runtime/unknown cases AND chain fallthrough!
						acc = unionEffects(acc, foldCase(evalClauseChain(idx)))
						return acc
					}
					if allConstMismatch {
						continue
					}
					allCasesConstNoMatch = false
					acc = unionEffects(acc, foldCase(evalClauseChain(idx)))
				}
				if allCasesConstNoMatch {
					if defaultIdx >= 0 {
						return foldCase(evalClauseChain(defaultIdx))
					}
					return pathEffects{canFallThrough: true}
				}
				if defaultIdx >= 0 {
					acc = unionEffects(acc, foldCase(evalClauseChain(defaultIdx)))
				} else {
					acc.canFallThrough = true
				}
				return acc
			}
			hasDefault := false
			for _, cc := range clauses {
				if len(cc.List) == 0 {
					hasDefault = true
					break
				}
			}
			acc := pathEffects{canFallThrough: hasUnknownStmt || !hasDefault}
			for idx := range clauses {
				acc = unionEffects(acc, foldCase(evalClauseChain(idx)))
			}
			return acc
		case *ast.TypeSwitchStmt:
			sc := pushScope(scopes)
			if evalStmt(node.Init, sc).allPathsRan() || evalStmt(node.Assign, sc).allPathsRan() {
				return pathEffects{}
			}
			if node.Body == nil {
				return pathEffects{canFallThrough: true}
			}
			hasDefault := false
			for _, st := range node.Body.List {
				if cc, ok := st.(*ast.CaseClause); ok && len(cc.List) == 0 {
					hasDefault = true
					break
				}
			}
			acc := pathEffects{canFallThrough: !hasDefault}
			for _, st := range node.Body.List {
				cc, ok := st.(*ast.CaseClause)
				if !ok {
					acc.canFallThrough = true
					continue
				}
				ce := evalStmtList(cc.Body, pushScope(sc))
				acc = unionEffects(acc, pathEffects{
					canFallThrough: ce.canFallThrough || ce.canBreak,
					canContinue:    ce.canContinue,
					canAbort:       ce.canAbort,
				})
			}
			return acc
		case *ast.SelectStmt:
			if node.Body == nil || len(node.Body.List) == 0 {
				return pathEffects{canFallThrough: true}
			}
			acc := pathEffects{}
			for _, st := range node.Body.List {
				cc, ok := st.(*ast.CommClause)
				if !ok {
					acc.canFallThrough = true
					continue
				}
				csc := pushScope(scopes)
				if cc.Comm != nil && evalStmt(cc.Comm, csc).allPathsRan() {
					continue
				}
				ce := evalStmtList(cc.Body, csc)
				acc = unionEffects(acc, pathEffects{
					canFallThrough: ce.canFallThrough || ce.canBreak,
					canContinue:    ce.canContinue,
					canAbort:       ce.canAbort,
				})
			}
			return acc
		case *ast.ForStmt:
			sc := pushScope(scopes)
			if evalStmt(node.Init, sc).allPathsRan() || exprRunsM(node.Cond, sc) {
				return pathEffects{}
			}
			cv, condConst := false, false
			if node.Cond != nil {
				cv, condConst = evalConstBoolScoped(node.Cond, sc, ctx.fileConsts, ctx.pkgDecls)
				if condConst && !cv {
					return pathEffects{canFallThrough: true}
				}
			}
			be := evalStmt(node.Body, sc)
			if node.Cond == nil || (condConst && cv) {
				// Unconditional-entry loop: can fall through ONLY if body can break, and loops infinitely if any path falls through or continues without m.Run().
				return pathEffects{
					canFallThrough: be.canBreak,
					canAbort:       be.canAbort || be.canFallThrough || be.canContinue,
				}
			}
			return pathEffects{canFallThrough: true, canAbort: be.canAbort}
		case *ast.RangeStmt:
			sc := pushScope(scopes)
			if node.Tok == token.DEFINE {
				declareAssignOther(sc, []ast.Expr{node.Key, node.Value})
			}
			be := evalStmt(node.Body, sc)
			return pathEffects{canFallThrough: true, canAbort: be.canAbort}
		}
		return pathEffects{canFallThrough: true}
	}

	return evalStmt(body, nil).allPathsRan()
}

func isGuardCall(call *ast.CallExpr, ctx *fileContext, buildTagBoolFuncs map[string]bool, scopes []map[string]varBinding) bool {
	switch f := call.Fun.(type) {
	case *ast.SelectorExpr:
		pkg, ok := f.X.(*ast.Ident)
		if !ok || isShadowed(scopes, pkg.Name) {
			return false
		}
		if ctx.osName != "" && pkg.Name == ctx.osName && (f.Sel.Name == "Getenv" || f.Sel.Name == "LookupEnv") {
			return true
		}
		if ctx.execName != "" && pkg.Name == ctx.execName && f.Sel.Name == "LookPath" {
			return true
		}
		if ctx.termAliases[pkg.Name] && (f.Sel.Name == "IsTerminal" || f.Sel.Name == "IsCygwinTerminal") {
			return true
		}
		if impPath, ok := ctx.imports[pkg.Name]; ok && buildTagBoolFuncs[impPath+"."+f.Sel.Name] {
			return true
		}
	case *ast.Ident:
		if !isShadowed(scopes, f.Name) && buildTagBoolFuncs[ctx.pkgImport+"."+f.Name] {
			return true
		}
	}
	return false
}

func isGuardValue(e ast.Expr, ctx *fileContext, buildTagBoolFuncs map[string]bool, guardVars map[string]bool, scopes []map[string]varBinding) bool {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return isGuardValue(x.X, ctx, buildTagBoolFuncs, guardVars, scopes)
	case *ast.SelectorExpr:
		if ctx.runtimeName != "" {
			if pkg, ok := x.X.(*ast.Ident); ok && pkg.Name == ctx.runtimeName && !isShadowed(scopes, pkg.Name) && (x.Sel.Name == "GOOS" || x.Sel.Name == "GOARCH") {
				return true
			}
		}
	case *ast.CallExpr:
		if isGuardCall(x, ctx, buildTagBoolFuncs, scopes) {
			return true
		}
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "len" && !isShadowed(scopes, "len") && !ctx.pkgDecls["len"] && len(x.Args) == 1 {
			return isGuardValue(x.Args[0], ctx, buildTagBoolFuncs, guardVars, scopes)
		}
	case *ast.Ident:
		return guardVars[x.Name]
	}
	return false
}

func collectIfInitGuardVars(initStmt ast.Stmt, ctx *fileContext, buildTagBoolFuncs map[string]bool, scopes []map[string]varBinding) map[string]bool {
	vars := make(map[string]bool)
	assign, ok := initStmt.(*ast.AssignStmt)
	if !ok || len(assign.Rhs) != 1 {
		return vars
	}
	if call, ok := assign.Rhs[0].(*ast.CallExpr); ok && isGuardCall(call, ctx, buildTagBoolFuncs, scopes) {
		for _, lhs := range assign.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
				vars[id.Name] = true
			}
		}
	}
	return vars
}

func isPlatformGuardExpr(e ast.Expr, ctx *fileContext, buildTagBoolFuncs map[string]bool, guardVars map[string]bool, scopes []map[string]varBinding) bool {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return isPlatformGuardExpr(x.X, ctx, buildTagBoolFuncs, guardVars, scopes)
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			return isPlatformGuardExpr(x.X, ctx, buildTagBoolFuncs, guardVars, scopes)
		}
	case *ast.BinaryExpr:
		switch x.Op {
		case token.LAND:
			return isPlatformGuardExpr(x.X, ctx, buildTagBoolFuncs, guardVars, scopes) || isPlatformGuardExpr(x.Y, ctx, buildTagBoolFuncs, guardVars, scopes)
		case token.LOR:
			return isPlatformGuardExpr(x.X, ctx, buildTagBoolFuncs, guardVars, scopes) && isPlatformGuardExpr(x.Y, ctx, buildTagBoolFuncs, guardVars, scopes)
		case token.EQL, token.NEQ, token.LSS, token.GTR, token.LEQ, token.GEQ:
			return isGuardValue(x.X, ctx, buildTagBoolFuncs, guardVars, scopes) || isGuardValue(x.Y, ctx, buildTagBoolFuncs, guardVars, scopes)
		}
	case *ast.CallExpr:
		return isGuardCall(x, ctx, buildTagBoolFuncs, scopes)
	case *ast.Ident:
		return guardVars[x.Name]
	}
	return false
}

type ifGuardEntry struct {
	stmt   *ast.IfStmt
	scopes []map[string]varBinding
}

func isEnclosingGuard(ifChain []ifGuardEntry, ctx *fileContext, buildTagBoolFuncs map[string]bool) (bool, string) {
	for _, entry := range ifChain {
		guardVars := collectIfInitGuardVars(entry.stmt.Init, ctx, buildTagBoolFuncs, entry.scopes)
		if isPlatformGuardExpr(entry.stmt.Cond, ctx, buildTagBoolFuncs, guardVars, entry.scopes) {
			return true, exprText(ctx.fset, entry.stmt.Cond)
		}
	}
	return false, ""
}

func scanTestEntry(relPath, content, pkgImport string, buildTagBoolFuncs map[string]bool, pkgDeclsMap map[string]map[string]bool, staticMode bool) ([]Finding, []SkipItem) {
	relSlash := filepath.ToSlash(relPath)
	fset := token.NewFileSet()
	srcBytes := []byte(content)
	fileAST, err := parser.ParseFile(fset, relSlash, srcBytes, parser.ParseComments)
	if err != nil {
		ln, detail := formatParseError(relSlash, srcBytes, err)
		return []Finding{{File: relSlash, Kind: "parse_error", StartLine: ln, EndLine: ln, Detail: detail}}, nil
	}

	var pkgDecls map[string]bool
	if fileAST.Name != nil {
		pkgKey := path.Dir(relSlash) + "::" + fileAST.Name.Name
		pkgDecls = pkgDeclsMap[pkgKey]
	}
	ctx := buildFileContext(fset, fileAST, pkgImport, pkgDecls)
	var findings []Finding
	var skips []SkipItem

	for _, decl := range fileAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Name == nil {
			continue
		}
		if fn.Name.Name == "TestMain" && fn.Recv == nil {
			tmFindings, tmSkips := checkTestMain(ctx, fn, relPath, buildTagBoolFuncs, staticMode)
			findings = append(findings, tmFindings...)
			skips = append(skips, tmSkips...)
			continue
		}

		// Track lexical scopes alongside IfStmt chain so local shadowing invalidates outer package guards
		var ifStack []ifGuardEntry
		var walk func(node ast.Node, topFunc string, scopes []map[string]varBinding)
		walk = func(node ast.Node, topFunc string, scopes []map[string]varBinding) {
			if node == nil {
				return
			}
			switch n := node.(type) {
			case *ast.IfStmt:
				sc := pushScope(scopes)
				if n.Init != nil {
					walk(n.Init, topFunc, sc)
				}
				walk(n.Cond, topFunc, sc)
				ifStack = append(ifStack, ifGuardEntry{stmt: n, scopes: sc})
				walk(n.Body, topFunc, sc)
				ifStack = ifStack[:len(ifStack)-1]
				if n.Else != nil {
					walk(n.Else, topFunc, sc)
				}
			case *ast.CallExpr:
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf" || sel.Sel.Name == "SkipNow" {
						cat := "unconditional"
						guardStr := ""
						if guarded, g := isEnclosingGuard(ifStack, ctx, buildTagBoolFuncs); guarded {
							cat = "platform_or_tty_guarded_only"
							guardStr = g
						}
						skips = append(skips, SkipItem{
							File:      relPath,
							Package:   pkgImport,
							Func:      topFunc,
							Line:      physLine(fset, n.Pos()),
							Category:  cat,
							GuardExpr: guardStr,
						})
					}
				}
				walk(n.Fun, topFunc, scopes)
				for _, arg := range n.Args {
					walk(arg, topFunc, scopes)
				}
			case *ast.BlockStmt:
				sc := pushScope(scopes)
				for _, s := range n.List {
					walk(s, topFunc, sc)
				}
			case *ast.DeclStmt:
				if gd, ok := n.Decl.(*ast.GenDecl); ok && (gd.Tok == token.VAR || gd.Tok == token.CONST) {
					for _, sp := range gd.Specs {
						if vs, ok := sp.(*ast.ValueSpec); ok {
							for _, val := range vs.Values {
								walk(val, topFunc, scopes)
							}
							for _, nm := range vs.Names {
								declareBinding(scopes, nm.Name, varBinding{kind: bindOther})
							}
						}
					}
				}
			case *ast.ForStmt:
				sc := pushScope(scopes)
				walk(n.Init, topFunc, sc)
				walk(n.Cond, topFunc, sc)
				walk(n.Post, topFunc, sc)
				walk(n.Body, topFunc, sc)
			case *ast.RangeStmt:
				walk(n.X, topFunc, scopes)
				sc := pushScope(scopes)
				if n.Tok == token.DEFINE {
					declareAssignOther(sc, []ast.Expr{n.Key, n.Value})
				} else {
					for _, lhs := range []ast.Expr{n.Key, n.Value} {
						if lhs != nil {
							if _, ok := lhs.(*ast.Ident); !ok {
								walk(lhs, topFunc, sc)
							}
						}
					}
				}
				walk(n.Body, topFunc, sc)
			case *ast.SwitchStmt:
				sc := pushScope(scopes)
				walk(n.Init, topFunc, sc)
				walk(n.Tag, topFunc, sc)
				walk(n.Body, topFunc, sc)
			case *ast.TypeSwitchStmt:
				sc := pushScope(scopes)
				walk(n.Init, topFunc, sc)
				walk(n.Assign, topFunc, sc)
				walk(n.Body, topFunc, sc)
			case *ast.CaseClause:
				sc := pushScope(scopes)
				for _, e := range n.List {
					walk(e, topFunc, sc)
				}
				for _, s := range n.Body {
					walk(s, topFunc, sc)
				}
			case *ast.SelectStmt:
				walk(n.Body, topFunc, scopes)
			case *ast.CommClause:
				sc := pushScope(scopes)
				if n.Comm != nil {
					walk(n.Comm, topFunc, sc)
				}
				for _, s := range n.Body {
					walk(s, topFunc, sc)
				}
			case *ast.LabeledStmt:
				walk(n.Stmt, topFunc, scopes)
			case *ast.ExprStmt:
				walk(n.X, topFunc, scopes)
			case *ast.SendStmt:
				walk(n.Chan, topFunc, scopes)
				walk(n.Value, topFunc, scopes)
			case *ast.AssignStmt:
				for _, r := range n.Rhs {
					walk(r, topFunc, scopes)
				}
				for _, l := range n.Lhs {
					if _, ok := l.(*ast.Ident); !ok {
						walk(l, topFunc, scopes)
					}
				}
				if n.Tok == token.DEFINE {
					declareAssignOther(scopes, n.Lhs)
				}
			case *ast.DeferStmt:
				walk(n.Call, topFunc, scopes)
			case *ast.GoStmt:
				walk(n.Call, topFunc, scopes)
			case *ast.ReturnStmt:
				for _, r := range n.Results {
					walk(r, topFunc, scopes)
				}
			case *ast.FuncLit:
				sc := pushScope(scopes)
				declareFieldListBindings(sc, n.Type.Params)
				declareFieldListBindings(sc, n.Type.Results)
				walk(n.Body, topFunc, sc)
			case *ast.ParenExpr:
				walk(n.X, topFunc, scopes)
			case *ast.BinaryExpr:
				walk(n.X, topFunc, scopes)
				walk(n.Y, topFunc, scopes)
			case *ast.UnaryExpr:
				walk(n.X, topFunc, scopes)
			case *ast.SelectorExpr:
				walk(n.X, topFunc, scopes)
			case *ast.TypeAssertExpr:
				walk(n.X, topFunc, scopes)
			case *ast.IndexExpr:
				walk(n.X, topFunc, scopes)
				walk(n.Index, topFunc, scopes)
			case *ast.SliceExpr:
				walk(n.X, topFunc, scopes)
				walk(n.Low, topFunc, scopes)
				walk(n.High, topFunc, scopes)
				walk(n.Max, topFunc, scopes)
			case *ast.CompositeLit:
				for _, el := range n.Elts {
					walk(el, topFunc, scopes)
				}
			case *ast.KeyValueExpr:
				walk(n.Key, topFunc, scopes)
				walk(n.Value, topFunc, scopes)
			case *ast.StarExpr:
				walk(n.X, topFunc, scopes)
			}
		}
		baseScopes := pushScope(nil)
		declareFieldListBindings(baseScopes, fn.Type.Params)
		declareFieldListBindings(baseScopes, fn.Type.Results)
		walk(fn.Body, fn.Name.Name, baseScopes)
	}
	return findings, skips
}

func runBundleScan(bundle StdinBundle, staticMode bool) ScanOutput {
	goMods := make(map[string]string)
	for k, v := range bundle.GoMods {
		goMods[filepath.ToSlash(k)] = v
	}
	if bundle.GoMod != "" {
		if _, exists := goMods["go.mod"]; !exists {
			goMods["go.mod"] = bundle.GoMod
		}
	}
	rootModPath := parseModulePathContent(goMods["go.mod"])

	entries := make([]BundleFile, 0, len(bundle.Files))
	for _, f := range bundle.Files {
		entries = append(entries, BundleFile{
			RelPath: filepath.ToSlash(f.RelPath),
			Content: f.Content,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].RelPath < entries[j].RelPath
	})

	buildTagBoolFuncs := collectBuildTagBoolFuncsFromEntries(entries, rootModPath, goMods)
	pkgDeclsMap, nonTestErrs := collectPackageTopLevelDeclsFromEntries(entries)

	testFiles := make([]string, 0)
	findings := make([]Finding, 0)
	skips := make([]SkipItem, 0)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.RelPath, "_test.go") {
			continue
		}
		testFiles = append(testFiles, entry.RelPath)
		pkgImport := packageImportForGoMods(rootModPath, goMods, path.Dir(entry.RelPath))
		f, s := scanTestEntry(entry.RelPath, entry.Content, pkgImport, buildTagBoolFuncs, pkgDeclsMap, staticMode)
		findings = append(findings, f...)
		skips = append(skips, s...)
	}

	return ScanOutput{
		ASTScanner:          "go/parser",
		Clean:               len(findings) == 0,
		TestFiles:           testFiles,
		FabricationFindings: findings,
		SkipInventory:       skips,
		NonTestParseErrors:  nonTestErrs,
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go_test_ast_scan <repo_root> | --stdin-bundle")
		os.Exit(2)
	}
	var out ScanOutput
	if os.Args[1] == "--stdin-bundle" {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "stdin read error: %v\n", err)
			os.Exit(2)
		}
		var bundle StdinBundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			fmt.Fprintf(os.Stderr, "stdin json decode error: %v\n", err)
			os.Exit(2)
		}
		out = runBundleScan(bundle, true)
	} else {
		root := filepath.Clean(os.Args[1])
		goMods := make(map[string]string)
		entries := make([]BundleFile, 0)
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				base := d.Name()
				if base == ".git" || base == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			if d.Name() == "go.mod" {
				b, rerr := os.ReadFile(p)
				if rerr == nil {
					goMods[relSlash] = string(b)
				}
				return nil
			}
			if strings.HasSuffix(d.Name(), ".go") {
				b, rerr := os.ReadFile(p)
				if rerr != nil {
					return rerr
				}
				entries = append(entries, BundleFile{RelPath: relSlash, Content: string(b)})
			}
			return nil
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "walk error: %v\n", err)
			os.Exit(2)
		}
		out = runBundleScan(StdinBundle{GoMods: goMods, Files: entries}, false)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "json encode error: %v\n", err)
		os.Exit(2)
	}
}
