package inventory

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LuisHSalvadori/lgpd-lint/internal/scanner"
)

const maxInventoryFileSize = 2 * 1024 * 1024 // 2 MB

// Scan traverses root (file or directory) and builds a DPO/ROPA personal-data inventory
// from SQL DDL, Prisma schemas, Go structs, TypeScript/Python models, and frontend external trackers (Art. 33).
func Scan(root string, opts Options) (Report, error) {
	rep := Report{
		SchemaVersion: "1.1",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Root:          filepath.ToSlash(filepath.Clean(root)),
		Entities:      []EntitySummary{},
		Fields:        []FieldMapping{},
		Trackers:      []ExternalTracker{},
	}

	info, err := os.Lstat(root)
	if err != nil {
		return rep, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return rep, fmt.Errorf("recusado: caminho simbólico %q não é seguido por segurança", root)
	}

	minRank := RiskRank(opts.MinRisk)
	processFile := func(absPath, displayPath string, size int64) {
		if size == 0 || size > maxInventoryFileSize {
			return
		}
		lowerName := strings.ToLower(filepath.Base(displayPath))
		if strings.HasSuffix(lowerName, ".min.js") || strings.HasSuffix(lowerName, ".min.css") {
			return
		}
		ext := strings.ToLower(filepath.Ext(displayPath))
		modelSupported := isModelExt(ext, displayPath)
		trackerSupported := isTrackerExt(ext, displayPath)
		if !modelSupported && !trackerSupported {
			return
		}
		if !opts.IncludeTests && isTestFile(displayPath) {
			return
		}
		raw, ok := readTextFile(absPath)
		if !ok {
			return
		}
		rep.Summary.FilesAnalyzed++

		if modelSupported {
			var parsed []rawField
			switch ext {
			case ".go":
				parsed = parseGoStructs(absPath, raw)
			case ".sql":
				parsed = parseSQLDDL(raw)
			case ".prisma":
				parsed = parsePrisma(raw)
			case ".ts", ".tsx":
				parsed = parseTypeScript(raw)
			case ".py":
				parsed = parsePython(raw)
			}

			for _, pf := range parsed {
				cls, matched := ClassifyField(pf.field, pf.fieldType)
				displayName := pf.field
				if !matched && pf.altField != "" {
					cls, matched = ClassifyField(pf.altField, pf.fieldType)
					if matched {
						displayName = pf.altField
					}
				}
				if !matched {
					continue
				}
				if RiskRank(cls.risk) < minRank {
					continue
				}
				rep.Fields = append(rep.Fields, FieldMapping{
					File:         displayPath,
					Line:         pf.line,
					Source:       pf.source,
					Entity:       pf.entity,
					Field:        displayName,
					FieldType:    pf.fieldType,
					Category:     cls.category,
					SubCategory:  cls.subCategory,
					Article:      cls.article,
					Risk:         cls.risk,
					RequiresRIPD: cls.requiresRIPD,
					Action:       cls.action,
				})
			}
		}

		if trackerSupported {
			for _, tr := range parseExternalTrackers(displayPath, raw) {
				if RiskRank(tr.Risk) < minRank {
					continue
				}
				rep.Trackers = append(rep.Trackers, tr)
			}
		}
	}

	if !info.IsDir() {
		if info.Mode().IsRegular() {
			processFile(root, strings.TrimPrefix(filepath.ToSlash(filepath.Clean(root)), "./"), info.Size())
		}
	} else {
		matcher := scanner.LoadIgnoreFile(filepath.Join(root, ".lgpdignore"))
		canSkipIgnoredDirs := !matcher.HasNegation()

		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				rel = p
			}
			rel = filepath.ToSlash(rel)

			if d.IsDir() {
				if p != root {
					if scanner.DefaultIgnoredDirs[d.Name()] {
						return filepath.SkipDir
					}
					if canSkipIgnoredDirs && matcher.Match(rel, true) {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if !d.Type().IsRegular() || matcher.Match(rel, false) {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			processFile(p, rel, fi.Size())
			return nil
		})
		if err != nil {
			return rep, err
		}
	}

	finalizeReport(&rep)
	return rep, nil
}

type rawField struct {
	source    string
	entity    string
	field     string
	altField  string // fallback name (e.g. Go identifier if struct tag is generic like "doc")
	fieldType string
	line      int
}

func isModelExt(ext, path string) bool {
	if strings.HasSuffix(strings.ToLower(path), ".d.ts") {
		return false
	}
	switch ext {
	case ".go", ".sql", ".prisma", ".ts", ".tsx", ".py":
		return true
	default:
		return false
	}
}

func isTrackerExt(ext, path string) bool {
	if strings.HasSuffix(strings.ToLower(path), ".d.ts") {
		return false
	}
	switch ext {
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte", ".astro":
		return true
	default:
		return false
	}
}

func isTestFile(p string) bool {
	lower := strings.ToLower(filepath.Base(p))
	return strings.HasSuffix(lower, "_test.go") ||
		strings.HasSuffix(lower, ".spec.ts") ||
		strings.HasSuffix(lower, ".test.ts") ||
		strings.HasSuffix(lower, ".spec.tsx") ||
		strings.HasSuffix(lower, ".test.tsx") ||
		strings.HasSuffix(lower, ".spec.js") ||
		strings.HasSuffix(lower, ".test.js") ||
		strings.HasSuffix(lower, ".spec.jsx") ||
		strings.HasSuffix(lower, ".test.jsx") ||
		strings.HasSuffix(lower, ".spec.mjs") ||
		strings.HasSuffix(lower, ".test.mjs") ||
		strings.HasSuffix(lower, ".spec.cjs") ||
		strings.HasSuffix(lower, ".test.cjs") ||
		strings.HasPrefix(lower, "test_") && strings.HasSuffix(lower, ".py") ||
		strings.HasSuffix(lower, "_test.py")
}

func readTextFile(absPath string) ([]byte, bool) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Size() > maxInventoryFileSize {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxInventoryFileSize))
	if err != nil || bytes.IndexByte(data[:minInt(len(data), 512)], 0) != -1 {
		return nil, false
	}
	return data, true
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func newLargeScanner(src []byte) *bufio.Scanner {
	sc := bufio.NewScanner(bytes.NewReader(src))
	sc.Buffer(make([]byte, 64*1024), maxInventoryFileSize)
	return sc
}

// --- 1. Go Struct Parser (stdlib go/parser + go/ast, including nested inline structs) ---

func parseGoStructs(filename string, src []byte) []rawField {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil
	}

	lines := strings.Split(string(src), "\n")
	var out []rawField

	var walkStruct func(entityName string, st *ast.StructType)
	walkStruct = func(entityName string, st *ast.StructType) {
		if st == nil || st.Fields == nil {
			return
		}
		for _, field := range st.Fields.List {
			if len(field.Names) == 0 {
				continue
			}
			fLine := fset.Position(field.Pos()).Line
			if lineHasIgnore(lines, fLine) {
				continue
			}
			if nested := unwrapStructType(field.Type); nested != nil {
				walkStruct(entityName, nested)
				continue
			}
			fType := exprString(field.Type)
			tagName := extractGoFieldTag(field.Tag)
			for _, ident := range field.Names {
				name := ident.Name
				alt := ""
				if tagName != "" && tagName != "-" {
					alt = ident.Name
					name = tagName
				}
				out = append(out, rawField{
					source:    "Go",
					entity:    entityName,
					field:     name,
					altField:  alt,
					fieldType: fType,
					line:      fLine,
				})
			}
		}
	}

	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			entityLine := fset.Position(ts.Pos()).Line
			if lineHasIgnore(lines, entityLine) {
				continue
			}
			walkStruct(ts.Name.Name, st)
		}
	}
	return out
}

func exprString(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return "*" + exprString(t.X)
	case *ast.ArrayType:
		return "[]" + exprString(t.Elt)
	case *ast.SelectorExpr:
		return exprString(t.X) + "." + t.Sel.Name
	default:
		return "any"
	}
}

func unwrapStructType(e ast.Expr) *ast.StructType {
	for {
		switch t := e.(type) {
		case *ast.StructType:
			return t
		case *ast.StarExpr:
			e = t.X
		case *ast.ArrayType:
			e = t.Elt
		case *ast.MapType:
			e = t.Value
		case *ast.ParenExpr:
			e = t.X
		default:
			return nil
		}
	}
}

func extractGoFieldTag(tag *ast.BasicLit) string {
	if tag == nil {
		return ""
	}
	unquoted, err := strconv.Unquote(tag.Value)
	if err != nil {
		return ""
	}
	st := reflect.StructTag(unquoted)
	for _, key := range []string{"db", "json"} {
		if v, ok := st.Lookup(key); ok {
			name := strings.SplitN(v, ",", 2)[0]
			if name != "" && name != "-" {
				return name
			}
		}
	}
	return ""
}

// --- 2. SQL DDL Parser (CREATE TABLE, block comments, single-line & multi-line) ---

var (
	sqlCreateTableRegex = regexp.MustCompile(`(?i)^\s*CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["` + "`" + `\[]?[a-zA-Z0-9_]+["` + "`" + `\]]?\.)?["` + "`" + `\[]?([a-zA-Z0-9_]+)["` + "`" + `\]]?`)
	sqlColumnRegex      = regexp.MustCompile(`^\s*["` + "`" + `\[]?([a-zA-Z_][a-zA-Z0-9_]*)["` + "`" + `\]]?\s+([a-zA-Z0-9_]+(?:\([^)]*\))?)`)
	sqlSkipKeywords     = map[string]bool{
		"constraint": true, "primary": true, "foreign": true, "unique": true,
		"index": true, "key": true, "check": true, "like": true, "exclude": true,
	}
)

func parseSQLDDL(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inTable := false
	waitingOpenParen := false
	tableName := ""
	parenDepth := 0
	inBlockComment := false

	for sc.Scan() {
		lineNum++
		raw := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ignored := strings.Contains(raw, "lgpd-lint:ignore")
		clean := stripSQLComments(raw, &inBlockComment)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}

		if waitingOpenParen {
			if idx := strings.IndexByte(clean, '('); idx != -1 {
				inTable = true
				waitingOpenParen = false
				rest := clean[idx:]
				parenDepth = countParens(rest)
				if parenDepth <= 0 {
					// Single-line columns inside (...)
					extractInlineSQLColumns(rest, tableName, lineNum, &out)
					inTable = false
					tableName = ""
					parenDepth = 0
				}
			}
			continue
		}

		if !inTable {
			if m := sqlCreateTableRegex.FindStringSubmatchIndex(clean); len(m) >= 4 {
				tableName = clean[m[2]:m[3]]
				afterName := clean[m[1]:]
				if idx := strings.IndexByte(afterName, '('); idx != -1 {
					inTable = true
					rest := afterName[idx:]
					parenDepth = countParens(rest)
					if parenDepth <= 0 {
						if !ignored {
							extractInlineSQLColumns(rest, tableName, lineNum, &out)
						}
						inTable = false
						tableName = ""
						parenDepth = 0
					}
				} else {
					waitingOpenParen = true
				}
			}
			continue
		}

		// Inside CREATE TABLE: only parse top-level column definitions (parenDepth == 1)
		if parenDepth == 1 && !ignored && !strings.HasPrefix(trimmed, ")") {
			if m := sqlColumnRegex.FindStringSubmatch(clean); len(m) == 3 {
				col := m[1]
				if !sqlSkipKeywords[strings.ToLower(col)] {
					out = append(out, rawField{
						source:    "SQL",
						entity:    tableName,
						field:     col,
						fieldType: m[2],
						line:      lineNum,
					})
				}
			}
		}

		parenDepth += countParens(clean)
		if parenDepth <= 0 {
			inTable = false
			tableName = ""
			parenDepth = 0
		}
	}
	return out
}

func extractInlineSQLColumns(parenBody, tableName string, lineNum int, out *[]rawField) {
	open := strings.IndexByte(parenBody, '(')
	if open < 0 {
		return
	}
	// Find matching closing ')' respecting nested parens and single-quoted literals
	closeIdx := -1
	depth := 0
	inSingle := false
	for i := open; i < len(parenBody); i++ {
		c := parenBody[i]
		if c == '\'' {
			inSingle = !inSingle
			continue
		}
		if inSingle {
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				closeIdx = i
				break
			}
		}
	}
	if closeIdx <= open {
		return
	}
	inner := parenBody[open+1 : closeIdx]
	// Split top-level commas only (so DECIMAL(10, 2) or 'a, b' are kept intact)
	var parts []string
	start := 0
	depth = 0
	inSingle = false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\'' {
			inSingle = !inSingle
			continue
		}
		if inSingle {
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, inner[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, inner[start:])

	for _, part := range parts {
		if m := sqlColumnRegex.FindStringSubmatch(part); len(m) == 3 {
			if !sqlSkipKeywords[strings.ToLower(m[1])] {
				*out = append(*out, rawField{
					source:    "SQL",
					entity:    tableName,
					field:     m[1],
					fieldType: m[2],
					line:      lineNum,
				})
			}
		}
	}
}

func stripSQLComments(line string, inBlock *bool) string {
	var b strings.Builder
	for i := 0; i < len(line); i++ {
		if *inBlock {
			if line[i] == '*' && i+1 < len(line) && line[i+1] == '/' {
				*inBlock = false
				i++
			}
			continue
		}
		if line[i] == '/' && i+1 < len(line) && line[i+1] == '*' {
			*inBlock = true
			i++
			continue
		}
		if line[i] == '-' && i+1 < len(line) && line[i+1] == '-' {
			break
		}
		b.WriteByte(line[i])
	}
	return b.String()
}

func countParens(s string) int {
	delta := 0
	inSingle := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			inSingle = !inSingle
			continue
		}
		if inSingle {
			continue
		}
		if s[i] == '(' {
			delta++
		} else if s[i] == ')' {
			delta--
		}
	}
	return delta
}

// --- 3. Prisma Schema Parser (supports @@map, @map, and enum fields) ---

var (
	prismaModelRegex = regexp.MustCompile(`^\s*model\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{`)
	prismaFieldRegex = regexp.MustCompile(`^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_\[\]?]*)`)
	prismaMapRegex   = regexp.MustCompile(`@map\("([^"]+)"\)`)
	prismaTableMapRe = regexp.MustCompile(`@@map\("([^"]+)"\)`)
)

func parsePrisma(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inModel := false
	modelName := ""
	modelStartIdx := 0

	for sc.Scan() {
		lineNum++
		line := strings.TrimPrefix(sc.Text(), "\uFEFF")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if !inModel {
			if m := prismaModelRegex.FindStringSubmatch(line); len(m) == 2 {
				inModel = true
				modelName = m[1]
				modelStartIdx = len(out)
			}
			continue
		}
		if strings.HasPrefix(trimmed, "}") {
			inModel = false
			modelName = ""
			continue
		}
		if strings.Contains(line, "lgpd-lint:ignore") {
			continue
		}
		if m := prismaTableMapRe.FindStringSubmatch(line); len(m) == 2 {
			mappedTable := m[1]
			for i := modelStartIdx; i < len(out); i++ {
				out[i].entity = mappedTable
			}
			modelName = mappedTable
			continue
		}
		if strings.HasPrefix(trimmed, "@@") || strings.Contains(line, "@relation") {
			continue
		}
		if m := prismaFieldRegex.FindStringSubmatch(line); len(m) == 3 {
			// Skip relation array fields like "orders Order[]" while keeping scalars and enums (e.g. Raca, Religiao)
			if strings.HasSuffix(m[2], "[]") {
				continue
			}
			fieldName := m[1]
			if mm := prismaMapRegex.FindStringSubmatch(line); len(mm) == 2 {
				fieldName = mm[1]
			}
			out = append(out, rawField{
				source:    "Prisma",
				entity:    modelName,
				field:     fieldName,
				fieldType: m[2],
				line:      lineNum,
			})
		}
	}
	return out
}

// --- 4. TypeScript Interface / Type / Class Parser ---

var (
	tsEntityRegex = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?(?:interface|class|type)\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{`)
	tsPropRegex   = regexp.MustCompile(`^\s*(?:public\s+|private\s+|protected\s+|readonly\s+)*([a-zA-Z_][a-zA-Z0-9_]*)[?!]?\s*:\s*([^;=,{/]+)`)
)

func parseTypeScript(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inEntity := false
	entityIgnored := false
	entityName := ""
	depth := 0
	inBlockComment := false

	for sc.Scan() {
		lineNum++
		raw := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ignoredLine := strings.Contains(raw, "lgpd-lint:ignore")
		clean := stripCComments(raw, &inBlockComment)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}

		if !inEntity {
			if m := tsEntityRegex.FindStringSubmatchIndex(clean); len(m) >= 4 {
				entityName = clean[m[2]:m[3]]
				entityIgnored = ignoredLine
				delta := countBraces(clean)
				if delta <= 0 {
					// Single-line type/interface: export type Login = { email: string; password: string };
					if !entityIgnored {
						extractInlineTSProps(clean, entityName, lineNum, &out)
					}
					entityName = ""
				} else {
					inEntity = true
					depth = delta
				}
			}
			continue
		}

		if !entityIgnored && !ignoredLine && depth >= 1 && !strings.HasPrefix(trimmed, "[") {
			// Skip methods (where '(' appears before ':'), but allow trailing comments or union types like (string | Date)
			colonIdx := strings.IndexByte(trimmed, ':')
			parenIdx := strings.IndexByte(trimmed, '(')
			if colonIdx > 0 && (parenIdx == -1 || parenIdx > colonIdx) {
				if m := tsPropRegex.FindStringSubmatch(clean); len(m) == 3 {
					out = append(out, rawField{
						source:    "TypeScript",
						entity:    entityName,
						field:     m[1],
						fieldType: strings.TrimSpace(m[2]),
						line:      lineNum,
					})
				}
			}
		}

		depth += countBraces(clean)
		if depth <= 0 {
			inEntity = false
			entityIgnored = false
			entityName = ""
			depth = 0
		}
	}
	return out
}

func extractInlineTSProps(line, entityName string, lineNum int, out *[]rawField) {
	open := strings.IndexByte(line, '{')
	close := strings.LastIndexByte(line, '}')
	if open < 0 || close <= open {
		return
	}
	inner := line[open+1 : close]
	for _, seg := range strings.FieldsFunc(inner, func(r rune) bool { return r == ';' || r == ',' }) {
		if m := tsPropRegex.FindStringSubmatch(seg); len(m) == 3 {
			*out = append(*out, rawField{
				source:    "TypeScript",
				entity:    entityName,
				field:     m[1],
				fieldType: strings.TrimSpace(m[2]),
				line:      lineNum,
			})
		}
	}
}

func stripCComments(line string, inBlock *bool) string {
	var b strings.Builder
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if *inBlock {
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				*inBlock = false
				i++
			}
			continue
		}
		if c == '\\' && (inSingle || inDouble) {
			b.WriteByte(c)
			if i+1 < len(line) {
				i++
				b.WriteByte(line[i])
			}
			continue
		}
		if c == '\'' && !inDouble && !inBacktick {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle && !inBacktick {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if c == '`' && !inSingle && !inDouble {
			inBacktick = !inBacktick
			b.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble && !inBacktick {
			if c == '/' && i+1 < len(line) && line[i+1] == '*' {
				*inBlock = true
				i++
				continue
			}
			if c == '/' && i+1 < len(line) && line[i+1] == '/' {
				break
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func countBraces(s string) int {
	delta := 0
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if c == '\'' && !inDouble && !inBacktick {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle && !inBacktick {
			inDouble = !inDouble
			continue
		}
		if c == '`' && !inSingle && !inDouble {
			inBacktick = !inBacktick
			continue
		}
		if inSingle || inDouble || inBacktick {
			continue
		}
		if c == '{' {
			delta++
		} else if c == '}' {
			delta--
		}
	}
	return delta
}

// --- 5. Python Model Parser (Django / SQLAlchemy / SQLModel / Pydantic) ---

var (
	pyClassRegex      = regexp.MustCompile(`^(\s*)class\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:`)
	pyTypedFieldRegex = regexp.MustCompile(`^(\s+)([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*([^=#\n]+)`)
	// Matches Django models.CharField(...), SQLAlchemy Column(...)/sa.Column(...)/db.Column(...), mapped_column(...), Field(...)
	pyORMFieldRegex = regexp.MustCompile(`^(\s+)([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:models\.([A-Za-z0-9_]+)|(?:(?:db|sa|sqlalchemy)\.)?Column|mapped_column|(?:sqlmodel\.)?Field)\s*\(([^)\n]*)`)
)

func parsePython(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inClass := false
	className := ""
	classIndent := 0
	fieldIndent := -1
	skipIndent := -1
	inDocstring := false
	docDelim := ""

	for sc.Scan() {
		lineNum++
		line := strings.TrimPrefix(sc.Text(), "\uFEFF")
		trimmed := strings.TrimSpace(line)

		// Track triple-quoted docstrings so unindented lines inside them don't break class state
		if inDocstring {
			if strings.Contains(trimmed, docDelim) {
				inDocstring = false
				docDelim = ""
			}
			continue
		}
		if strings.HasPrefix(trimmed, `"""`) || strings.HasPrefix(trimmed, `'''`) {
			delim := trimmed[:3]
			if strings.Count(trimmed, delim) == 1 {
				inDocstring = true
				docDelim = delim
			}
			continue
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " \t"))

		if skipIndent >= 0 {
			if indent > skipIndent {
				continue
			}
			skipIndent = -1
		}

		if m := pyClassRegex.FindStringSubmatch(line); len(m) == 3 {
			newIndent := len(m[1])
			// Nested helper classes (Meta, Config, TextChoices) do NOT overwrite the outer model
			if inClass && newIndent > classIndent {
				skipIndent = newIndent
				continue
			}
			inClass = true
			className = m[2]
			classIndent = newIndent
			fieldIndent = -1
			continue
		}

		if !inClass {
			continue
		}
		if indent <= classIndent {
			inClass = false
			className = ""
			fieldIndent = -1
			continue
		}
		if strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "async def ") {
			skipIndent = indent
			continue
		}
		if strings.HasPrefix(trimmed, "@") || strings.HasPrefix(trimmed, "__") ||
			strings.Contains(line, "lgpd-lint:ignore") {
			continue
		}
		// Only capture direct class-level fields (ignore deeper nested class/method bodies)
		if fieldIndent == -1 {
			fieldIndent = indent
		} else if indent < fieldIndent {
			fieldIndent = indent
		}
		if indent != fieldIndent {
			continue
		}

		if m := pyORMFieldRegex.FindStringSubmatch(line); len(m) == 5 {
			fType := m[3]
			if fType == "" {
				fType = extractPyColumnType(m[4])
			}
			out = append(out, rawField{
				source:    "Python",
				entity:    className,
				field:     m[2],
				fieldType: fType,
				line:      lineNum,
			})
			continue
		}
		if m := pyTypedFieldRegex.FindStringSubmatch(line); len(m) == 4 {
			out = append(out, rawField{
				source:    "Python",
				entity:    className,
				field:     m[2],
				fieldType: strings.TrimSpace(m[3]),
				line:      lineNum,
			})
		}
	}
	return out
}

func extractPyColumnType(args string) string {
	trimmed := strings.TrimSpace(args)
	if trimmed == "" {
		return "Column"
	}
	parts := strings.SplitN(trimmed, ",", 2)
	first := strings.TrimSpace(parts[0])
	if idx := strings.IndexByte(first, '('); idx > 0 {
		first = first[:idx]
	}
	if first == "" || strings.Contains(first, "=") {
		return "Column"
	}
	return first
}

func lineHasIgnore(lines []string, lineNum int) bool {
	if lineNum < 1 || lineNum > len(lines) {
		return false
	}
	return strings.Contains(lines[lineNum-1], "lgpd-lint:ignore")
}

func finalizeReport(rep *Report) {
	sort.Slice(rep.Fields, func(i, j int) bool {
		if rep.Fields[i].File != rep.Fields[j].File {
			return rep.Fields[i].File < rep.Fields[j].File
		}
		if rep.Fields[i].Line != rep.Fields[j].Line {
			return rep.Fields[i].Line < rep.Fields[j].Line
		}
		return rep.Fields[i].Field < rep.Fields[j].Field
	})

	entityMap := make(map[string]*EntitySummary)
	entityOrder := make([]string, 0)

	for _, f := range rep.Fields {
		rep.Summary.FieldsCount++
		switch f.Category {
		case CategoryCommon:
			rep.Summary.CommonCount++
		case CategorySensitive:
			rep.Summary.SensitiveCount++
		case CategoryMinor:
			rep.Summary.MinorCount++
		case CategoryFinancial:
			rep.Summary.FinancialCount++
		}
		switch f.Risk {
		case RiskCritical:
			rep.Summary.CriticalCount++
		case RiskHigh:
			rep.Summary.HighCount++
		case RiskMedium:
			rep.Summary.MediumCount++
		case RiskLow:
			rep.Summary.LowCount++
		}

		key := f.File + "::" + f.Entity
		ent, ok := entityMap[key]
		if !ok {
			ent = &EntitySummary{
				Entity:      f.Entity,
				File:        f.File,
				Source:      f.Source,
				HighestRisk: f.Risk,
			}
			entityMap[key] = ent
			entityOrder = append(entityOrder, key)
		}
		ent.FieldCount++
		if RiskRank(f.Risk) > RiskRank(ent.HighestRisk) {
			ent.HighestRisk = f.Risk
		}
		if f.RequiresRIPD {
			ent.RequiresRIPD = true
			if ent.RIPDReason == "" {
				ent.RIPDReason = f.SubCategory + " (" + f.Article + ")"
			}
		}
	}

	for _, k := range entityOrder {
		e := *entityMap[k]
		if e.RequiresRIPD {
			rep.Summary.RIPDEntities++
			rep.Summary.RIPDRecommended = true
		}
		rep.Entities = append(rep.Entities, e)
	}
	rep.Summary.EntitiesCount = len(rep.Entities)

	sort.Slice(rep.Trackers, func(i, j int) bool {
		if rep.Trackers[i].File != rep.Trackers[j].File {
			return rep.Trackers[i].File < rep.Trackers[j].File
		}
		if rep.Trackers[i].Line != rep.Trackers[j].Line {
			return rep.Trackers[i].Line < rep.Trackers[j].Line
		}
		return rep.Trackers[i].Provider < rep.Trackers[j].Provider
	})
	rep.Summary.TrackersCount = len(rep.Trackers)
	for _, tr := range rep.Trackers {
		if tr.InternationalTransfer {
			rep.Summary.InternationalTransferCount++
		}
	}
}
