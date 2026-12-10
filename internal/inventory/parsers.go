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
			case ".java":
				parsed = parseJava(raw)
			case ".kt":
				parsed = parseKotlin(raw)
			case ".cs":
				parsed = parseCSharp(raw)
			case ".php":
				parsed = parsePHP(raw)
			case ".cpy", ".cbl", ".cob":
				parsed = parseCOBOL(displayPath, raw)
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
	lowerPath := strings.ToLower(path)
	if strings.HasSuffix(lowerPath, ".d.ts") || strings.HasSuffix(lowerPath, ".blade.php") {
		return false
	}
	switch ext {
	case ".go", ".sql", ".prisma", ".ts", ".tsx", ".py", ".java", ".kt", ".cs", ".php", ".cpy", ".cbl", ".cob":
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
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte", ".astro", ".php", ".cshtml", ".erb":
		return true
	default:
		return false
	}
}

func isTestFile(p string) bool {
	origParts := strings.Split(filepath.ToSlash(p), "/")
	origBase := origParts[len(origParts)-1]
	slash := strings.ToLower(filepath.ToSlash(p))
	parts := strings.Split(slash, "/")
	for i, seg := range parts[:len(parts)-1] {
		if seg == "__tests__" || seg == "__mocks__" || seg == "testdata" ||
			seg == "tests" || seg == "androidtest" || seg == "testfixtures" || seg == "integrationtest" ||
			strings.HasSuffix(seg, ".tests") || strings.HasSuffix(seg, ".test") {
			return true
		}
		if seg == "test" && i > 0 && parts[i-1] == "src" {
			return true
		}
	}
	lower := parts[len(parts)-1]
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
		strings.HasSuffix(lower, "_test.py") ||
		strings.HasSuffix(origBase, "Test.java") ||
		strings.HasSuffix(origBase, "Tests.java") ||
		strings.HasSuffix(origBase, "IT.java") ||
		strings.HasSuffix(origBase, "Test.kt") ||
		strings.HasSuffix(origBase, "Tests.kt") ||
		strings.HasSuffix(origBase, "Test.cs") ||
		strings.HasSuffix(origBase, "Tests.cs") ||
		strings.HasSuffix(origBase, "Test.php")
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

// --- 2. SQL DDL Parser (CREATE TABLE, ALTER TABLE ADD COLUMN, block comments, single-line & multi-line) ---

var (
	sqlCreateTableRegex = regexp.MustCompile(`(?i)^\s*CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["` + "`" + `\[]?[a-zA-Z0-9_]+["` + "`" + `\]]?\.)?["` + "`" + `\[]?([a-zA-Z0-9_]+)["` + "`" + `\]]?`)
	sqlAlterTableRegex  = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:["` + "`" + `\[]?[a-zA-Z0-9_]+["` + "`" + `\]]?\.)?["` + "`" + `\[]?([a-zA-Z0-9_]+)["` + "`" + `\]]?(.*)$`)
	sqlAddColumnRegex   = regexp.MustCompile(`(?i)\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?["` + "`" + `\[]?([a-zA-Z_][a-zA-Z0-9_]*)["` + "`" + `\]]?\s+([a-zA-Z0-9_]+(?:\([^)]*\))?)`)
	sqlCTASRegex        = regexp.MustCompile(`(?i)\bAS\s+(?:SELECT|WITH|\()`)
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
	tableIgnored := false
	tableName := ""
	parenDepth := 0
	inBlockComment := false
	alterTableName := ""
	alterIgnored := false

	extractAlterAddColumns := func(seg, tbl string, lnum int) {
		for _, m := range sqlAddColumnRegex.FindAllStringSubmatch(seg, -1) {
			if len(m) == 3 && !sqlSkipKeywords[strings.ToLower(m[1])] {
				out = append(out, rawField{
					source:    "SQL",
					entity:    tbl,
					field:     m[1],
					fieldType: m[2],
					line:      lnum,
				})
			}
		}
	}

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
			openIdx := strings.IndexByte(clean, '(')
			semiIdx := strings.IndexByte(clean, ';')
			// If a semicolon or CTAS ("AS SELECT ...") appears before '(', abort waiting so next table isn't hijacked
			if sqlCTASRegex.MatchString(clean) || (semiIdx != -1 && (openIdx == -1 || semiIdx < openIdx)) {
				waitingOpenParen = false
				tableIgnored = false
				tableName = ""
				continue
			}
			if openIdx != -1 {
				inTable = true
				waitingOpenParen = false
				if ignored {
					tableIgnored = true
				}
				rest := clean[openIdx:]
				parenDepth = countParens(rest)
				if parenDepth <= 0 {
					if !tableIgnored && !ignored {
						extractInlineSQLColumns(rest, tableName, lineNum, &out)
					}
					inTable = false
					tableIgnored = false
					tableName = ""
					parenDepth = 0
				} else if !tableIgnored && !ignored {
					// Parse any columns declared on the opening '(' line itself
					if afterOpen := strings.TrimSpace(rest[1:]); afterOpen != "" {
						extractSQLColumnsFromFragment(afterOpen, tableName, lineNum, &out)
					}
				}
			}
			continue
		}

		if !inTable {
			// Continue a multi-line ALTER TABLE statement
			if alterTableName != "" {
				if !alterIgnored && !ignored {
					extractAlterAddColumns(clean, alterTableName, lineNum)
				}
				if strings.Contains(clean, ";") {
					alterTableName = ""
					alterIgnored = false
				}
				continue
			}

			if m := sqlCreateTableRegex.FindStringSubmatchIndex(clean); len(m) >= 4 {
				tableName = clean[m[2]:m[3]]
				tableIgnored = ignored
				afterName := clean[m[1]:]
				if sqlCTASRegex.MatchString(afterName) {
					tableName = ""
					tableIgnored = false
					continue
				}
				openIdx := strings.IndexByte(afterName, '(')
				semiIdx := strings.IndexByte(afterName, ';')
				if openIdx != -1 && (semiIdx == -1 || openIdx < semiIdx) {
					inTable = true
					rest := afterName[openIdx:]
					parenDepth = countParens(rest)
					if parenDepth <= 0 {
						if !tableIgnored && !ignored {
							extractInlineSQLColumns(rest, tableName, lineNum, &out)
						}
						inTable = false
						tableIgnored = false
						tableName = ""
						parenDepth = 0
					} else if !tableIgnored && !ignored {
						// Parse columns starting on the opening "CREATE TABLE t (col ..." line
						if afterOpen := strings.TrimSpace(rest[1:]); afterOpen != "" {
							extractSQLColumnsFromFragment(afterOpen, tableName, lineNum, &out)
						}
					}
				} else if semiIdx == -1 {
					waitingOpenParen = true
				} else {
					tableName = ""
					tableIgnored = false
				}
				continue
			}

			if m := sqlAlterTableRegex.FindStringSubmatch(clean); len(m) == 3 {
				tbl := m[1]
				rest := m[2]
				if !ignored {
					extractAlterAddColumns(rest, tbl, lineNum)
				}
				if !strings.Contains(rest, ";") {
					alterTableName = tbl
					alterIgnored = ignored
				}
			}
			continue
		}

		// Inside CREATE TABLE: only parse top-level column definitions (parenDepth == 1)
		if parenDepth == 1 && !tableIgnored && !ignored && !strings.HasPrefix(trimmed, ")") {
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
			tableIgnored = false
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
	extractSQLColumnsFromFragment(parenBody[open+1:closeIdx], tableName, lineNum, out)
}

func extractSQLColumnsFromFragment(inner, tableName string, lineNum int, out *[]rawField) {
	// Split top-level commas only (so DECIMAL(10, 2) or 'a, b' are kept intact)
	var parts []string
	start := 0
	depth := 0
	inSingle := false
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
	inSingle := false
	for i := 0; i < len(line); i++ {
		if *inBlock {
			if line[i] == '*' && i+1 < len(line) && line[i+1] == '/' {
				*inBlock = false
				i++
			}
			continue
		}
		if line[i] == '\'' {
			inSingle = !inSingle
			b.WriteByte(line[i])
			continue
		}
		if !inSingle {
			if line[i] == '/' && i+1 < len(line) && line[i+1] == '*' {
				*inBlock = true
				i++
				continue
			}
			if line[i] == '-' && i+1 < len(line) && line[i+1] == '-' {
				break
			}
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

func stripPrismaLineComment(line string) string {
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && inDouble {
			i++
			continue
		}
		if c == '"' {
			inDouble = !inDouble
			continue
		}
		if !inDouble && c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[:i]
		}
	}
	return line
}

func parsePrisma(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inModel := false
	modelIgnored := false
	modelName := ""
	modelStartIdx := 0

	for sc.Scan() {
		lineNum++
		rawLine := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ignored := strings.Contains(rawLine, "lgpd-lint:ignore")
		line := stripPrismaLineComment(rawLine)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !inModel {
			if m := prismaModelRegex.FindStringSubmatch(line); len(m) == 2 {
				inModel = true
				modelIgnored = ignored
				modelName = m[1]
				modelStartIdx = len(out)
			}
			continue
		}
		if strings.HasPrefix(trimmed, "}") {
			inModel = false
			modelIgnored = false
			modelName = ""
			continue
		}
		if modelIgnored || ignored {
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
	tsEntityRegex = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?(interface|class|type)\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{`)
	tsPropRegex   = regexp.MustCompile(`^\s*(?:public\s+|private\s+|protected\s+|readonly\s+|declare\s+|static\s+|override\s+)*([a-zA-Z_][a-zA-Z0-9_]*)[?!]?\s*:\s*([^;=,{/]+)`)
)

func parseTypeScript(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inEntity := false
	isClass := false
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
			if m := tsEntityRegex.FindStringSubmatchIndex(clean); len(m) >= 6 {
				kind := clean[m[2]:m[3]]
				entityName = clean[m[4]:m[5]]
				isClass = kind == "class"
				entityIgnored = ignoredLine
				delta := countBraces(clean)
				if delta <= 0 {
					// Single-line type/interface/class: export type Login = { email: string; password: string };
					if !entityIgnored {
						extractInlineTSProps(clean, entityName, lineNum, &out)
					}
					entityName = ""
					isClass = false
				} else {
					inEntity = true
					depth = delta
				}
			}
			continue
		}

		// Inside classes, only extract direct class-level properties (depth == 1) to skip method-body object literals.
		// Inside interfaces/types, allow nested inline object types (depth >= 1).
		allowDepth := depth >= 1
		if isClass {
			allowDepth = depth == 1
		}
		if !entityIgnored && !ignoredLine && allowDepth && !strings.HasPrefix(trimmed, "[") {
			// Skip methods (where '(' appears before ':'), but allow trailing comments or union types like (string | Date)
			colonIdx := strings.IndexByte(trimmed, ':')
			parenIdx := strings.IndexByte(trimmed, '(')
			if colonIdx > 0 && (parenIdx == -1 || parenIdx > colonIdx) {
				if m := tsPropRegex.FindStringSubmatch(clean); len(m) == 3 {
					fieldType := strings.TrimSpace(m[2])
					// Inside classes, skip object-literal style string-value entries if any appear
					if isClass && (strings.HasPrefix(fieldType, `"`) || strings.HasPrefix(fieldType, "'") || strings.HasPrefix(fieldType, "`")) {
						// skip non-type string literal value
					} else {
						out = append(out, rawField{
							source:    "TypeScript",
							entity:    entityName,
							field:     m[1],
							fieldType: fieldType,
							line:      lineNum,
						})
					}
				}
			}
		}

		depth += countBraces(clean)
		if depth <= 0 {
			inEntity = false
			isClass = false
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
	// Matches Django models.CharField(...) or direct CharField(...), SQLAlchemy Column(...)/sa.Column(...)/db.Column(...), mapped_column(...), Field(...)
	pyORMFieldRegex = regexp.MustCompile(`^(\s+)([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:models\.([A-Za-z0-9_]+)|([A-Z][A-Za-z0-9_]*Field)|(?:(?:db|sa|sqlalchemy)\.)?Column|mapped_column|(?:sqlmodel\.)?Field)\s*\(([^)\n]*)`)
)

// advancePyTripleQuote updates multi-line Python triple-quote state across arbitrary lines
// (including assigned or raw triple-quoted strings like `help = r"""..."""`), while
// ignoring triple quotes inside # comments or single-line quoted strings.
// Returns true if the line started inside or was wholly consumed by a triple-quoted string.
func advancePyTripleQuote(line string, inTriple *bool, delim *byte) bool {
	startedInside := *inTriple
	i := 0
	inSingle := false
	inDouble := false

	for i < len(line) {
		c := line[i]
		if *inTriple {
			if c == '\\' {
				i += 2
				continue
			}
			if c == *delim && i+2 < len(line) && line[i+1] == *delim && line[i+2] == *delim {
				*inTriple = false
				*delim = 0
				i += 3
				continue
			}
			i++
			continue
		}

		if inSingle || inDouble {
			if c == '\\' {
				i += 2
				continue
			}
			if c == '\'' && inSingle {
				inSingle = false
			} else if c == '"' && inDouble {
				inDouble = false
			}
			i++
			continue
		}

		if c == '#' {
			break
		}
		if (c == '"' || c == '\'') && i+2 < len(line) && line[i+1] == c && line[i+2] == c {
			*inTriple = true
			*delim = c
			i += 3
			continue
		}
		if c == '\'' {
			inSingle = true
		} else if c == '"' {
			inDouble = true
		}
		i++
	}
	return startedInside
}

func parsePython(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inClass := false
	className := ""
	classIndent := 0
	fieldIndent := -1
	skipIndent := -1
	inTriple := false
	var tripleDelim byte
	var pendingField *rawField

	flushPending := func(fType string) {
		if pendingField == nil {
			return
		}
		if fType == "" {
			fType = "Column"
		}
		pendingField.fieldType = fType
		out = append(out, *pendingField)
		pendingField = nil
	}

	for sc.Scan() {
		lineNum++
		line := strings.TrimPrefix(sc.Text(), "\uFEFF")
		trimmed := strings.TrimSpace(line)

		// Track triple-quoted strings (docstrings, assigned help = r"""...""", etc.)
		if advancePyTripleQuote(line, &inTriple, &tripleDelim) {
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, `"""`) || strings.HasPrefix(trimmed, `'''`) {
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " \t"))

		// Resolve multi-line Column(\n Boolean\n ) type on the first argument line
		if pendingField != nil {
			if indent > fieldIndent && !strings.HasPrefix(trimmed, ")") {
				flushPending(extractPyColumnType(trimmed))
				continue
			}
			flushPending("Column")
		}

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
			if strings.Contains(line, "lgpd-lint:ignore") {
				inClass = false
				className = ""
				fieldIndent = -1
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

		if m := pyORMFieldRegex.FindStringSubmatch(line); len(m) == 6 {
			fType := m[3]
			if fType == "" {
				fType = m[4]
			}
			if fType == "" {
				argsOnLine := strings.TrimSpace(m[5])
				if argsOnLine == "" && !strings.Contains(line[strings.IndexByte(line, '('):], ")") {
					// Multi-line Column(\n Type\n ): defer emission to capture type on next line
					pendingField = &rawField{
						source: "Python",
						entity: className,
						field:  m[2],
						line:   lineNum,
					}
					continue
				}
				fType = extractPyColumnType(argsOnLine)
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
	flushPending("Column")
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
	ripdReasons := make(map[string][]string)
	ripdReasonSeen := make(map[string]map[string]bool)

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
			reason := f.SubCategory + " (" + f.Article + ")"
			if ripdReasonSeen[key] == nil {
				ripdReasonSeen[key] = make(map[string]bool)
			}
			if !ripdReasonSeen[key][reason] {
				ripdReasonSeen[key][reason] = true
				ripdReasons[key] = append(ripdReasons[key], reason)
			}
		}
	}

	for _, k := range entityOrder {
		e := *entityMap[k]
		if e.RequiresRIPD {
			e.RIPDReason = strings.Join(ripdReasons[k], "; ")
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
