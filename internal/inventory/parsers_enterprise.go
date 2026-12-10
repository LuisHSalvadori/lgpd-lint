package inventory

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// =========================================================================
// 6. Java & Kotlin (JPA / Hibernate / Spring Data / Records / Data Classes)
// =========================================================================

var (
	javaTableAnnoRegex  = regexp.MustCompile(`@(?:(?:[A-Za-z]+):)?(?:Table|Document)\s*\([^)]*(?:name|collection|value)\s*=\s*"([^"]+)"`)
	javaTableStartRegex = regexp.MustCompile(`@(?:(?:[A-Za-z]+):)?(?:Table|Document)\s*\(`)
	javaNameArgRegex    = regexp.MustCompile(`(?:name|collection|value)\s*=\s*"([^"]+)"`)
	javaEntityAnnoRegex = regexp.MustCompile(`@(?:(?:[A-Za-z]+):)?(?:Entity|Table|Document|Embeddable|MappedSuperclass)\b`)
	javaSkipAnnoRegex   = regexp.MustCompile(`@(?:RestController|Controller|Service|Repository|Configuration|Component|ControllerAdvice|RestControllerAdvice|Aspect|WebMvcTest|SpringBootTest|DataJpaTest)\b`)
	javaClassDeclRegex  = regexp.MustCompile(`\b(?:class|record)\s+([A-Z][A-Za-z0-9_]*)\b`)
	javaTypeDeclRegex   = regexp.MustCompile(`\b(?:interface|enum)\s+([A-Z][A-Za-z0-9_]*)\b`)
	javaRecordDeclRegex = regexp.MustCompile(`\brecord\s+([A-Z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(`)
	javaColAnnoRegex    = regexp.MustCompile(`@(?:(?:field|param|get|set|property|delegate):)?(?:Column|JoinColumn|Field)\s*\([^)]*name\s*=\s*"([^"]+)"`)
	javaColStartRegex   = regexp.MustCompile(`@(?:(?:field|param|get|set|property|delegate):)?(?:Column|JoinColumn|Field)\s*\(`)
	javaTransientRegex  = regexp.MustCompile(`@(?:(?:field|param|get|set|property|delegate):)?Transient\b`)
	javaFieldDeclRegex  = regexp.MustCompile(`^(?:(?:private|protected|public|volatile|final)\s+)*([A-Za-z_][A-Za-z0-9_.<>,\s\[\]?@]*?)\s+([a-zA-Z_][A-Za-z0-9_]*)\s*(?:=|;)`)

	ktDataClassRegex = regexp.MustCompile(`\bdata\s+class\s+([A-Z][A-Za-z0-9_]*)\b`)
	ktClassDeclRegex = regexp.MustCompile(`\bclass\s+([A-Z][A-Za-z0-9_]*)\b`)
	ktPropRegex      = regexp.MustCompile(`^(?:(?:private|protected|public|internal|override|open|lateinit)\s+)*(?:val|var)\s+([a-zA-Z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z0-9_.<>? ]+)`)
)

func isInfraTypeName(name string) bool {
	lower := strings.ToLower(name)
	infraSuffixes := []string{
		"controller", "service", "serviceimpl", "repository", "repo",
		"config", "configuration", "settings", "options", "pagemodel",
		"exception", "error", "validator", "abstractvalidator",
		"mapper", "filter", "interceptor", "middleware", "handler",
		"factory", "builder", "helper", "util", "utils", "test", "tests",
		"mock", "stub", "migration", "dbcontext", "startup", "program",
		"attribute", "provider", "httpclient", "apiclient", "restclient", "grpcclient", "soapclient", "webclient", "gateway", "adapter", "listener",
		"hub", "entitytypeconfiguration",
	}
	for _, s := range infraSuffixes {
		if strings.HasSuffix(lower, s) && len(lower) > len(s) {
			return true
		}
		if lower == s {
			return true
		}
	}
	return false
}

func parseJava(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inBlockComment := false

	// Pending class-level annotations
	pendingEntityAnno := false
	pendingSkipAnno := false
	pendingTableName := ""
	pendingClassIgnore := false
	inTableAnno := false
	tableAnnoDepth := 0

	// Active class state
	inClass := false
	waitingClassBrace := false
	className := ""
	classIgnored := false
	classDepth := 0
	depth := 0
	skipDepth := 0 // >0 when inside a skipped controller/infra class

	// Java record header state
	inRecordHeader := false
	recordParenDepth := 0

	// Pending field-level annotations
	pendingColName := ""
	pendingTransient := false
	inFieldAnno := false
	fieldAnnoDepth := 0
	inFieldColAnno := false

	for sc.Scan() {
		lineNum++
		rawLine := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ignored := strings.Contains(rawLine, "lgpd-lint:ignore")
		clean := stripCStyleComments(rawLine, &inBlockComment)
		trimmed := strings.TrimSpace(clean)

		if trimmed == "" {
			continue
		}

		// Skip everything nested inside a skipped controller/service/infra class
		if skipDepth > 0 {
			depth += countBracesOutsideStrings(trimmed)
			if depth < skipDepth {
				skipDepth = 0
			}
			continue
		}

		// Record header parameters (may span multiple lines)
		if inRecordHeader {
			seg, closed := cutRecordParamSegment(trimmed, &recordParenDepth)
			if !classIgnored && !ignored {
				extractJavaRecordParams(seg, className, lineNum, &out)
			}
			if closed {
				inRecordHeader = false
				recordParenDepth = 0
				delta := countBracesOutsideStrings(trimmed)
				depth += delta
				if delta > 0 {
					inClass = true
					classDepth = depth
				}
			}
			continue
		}

		// Waiting for opening '{' after Allman or multi-line extends/implements
		if waitingClassBrace {
			delta := countBracesOutsideStrings(trimmed)
			depth += delta
			if delta > 0 {
				waitingClassBrace = false
				inClass = true
				classDepth = depth
			} else if strings.Contains(trimmed, "{") || strings.HasSuffix(trimmed, ";") {
				// Empty single-line `{}` or abstract/terminated statement
				waitingClassBrace = false
				className = ""
				classIgnored = false
			}
			continue
		}

		if !inClass {
			if inTableAnno {
				if m := javaNameArgRegex.FindStringSubmatch(trimmed); m != nil && pendingTableName == "" {
					pendingTableName = m[1]
				}
				tableAnnoDepth += countParensOutsideStrings(trimmed)
				if tableAnnoDepth <= 0 {
					inTableAnno = false
					tableAnnoDepth = 0
				}
				continue
			}

			// Accumulate annotations preceding a class/record declaration
			if strings.HasPrefix(trimmed, "@") {
				if javaSkipAnnoRegex.MatchString(trimmed) {
					pendingSkipAnno = true
				}
				if javaEntityAnnoRegex.MatchString(trimmed) {
					pendingEntityAnno = true
				}
				if m := javaTableAnnoRegex.FindStringSubmatch(trimmed); m != nil {
					pendingTableName = m[1]
				} else if javaTableStartRegex.MatchString(trimmed) {
					pd := countParensOutsideStrings(trimmed)
					if pd > 0 {
						inTableAnno = true
						tableAnnoDepth = pd
					}
				}
				if ignored {
					pendingClassIgnore = true
				}
				if !javaClassDeclRegex.MatchString(trimmed) && !javaTypeDeclRegex.MatchString(trimmed) {
					continue
				}
			}

			// Reset pending annotations if attached to an interface or enum
			if javaTypeDeclRegex.MatchString(trimmed) && !javaClassDeclRegex.MatchString(trimmed) {
				pendingEntityAnno = false
				pendingSkipAnno = false
				pendingTableName = ""
				pendingClassIgnore = false
				depth += countBracesOutsideStrings(trimmed)
				continue
			}

			// Check Java record declaration
			if rm := javaRecordDeclRegex.FindStringSubmatch(trimmed); rm != nil {
				recName := rm[1]
				if pendingTableName != "" {
					recName = pendingTableName
				}
				skip := pendingSkipAnno || isInfraTypeName(rm[1])
				clsIgn := pendingClassIgnore || ignored
				pendingEntityAnno = false
				pendingSkipAnno = false
				pendingTableName = ""
				pendingClassIgnore = false

				if !skip {
					if idx := strings.Index(trimmed, "("); idx >= 0 {
						rest := trimmed[idx+1:]
						pd := 1
						seg, closed := cutRecordParamSegment(rest, &pd)
						if !clsIgn {
							extractJavaRecordParams(seg, recName, lineNum, &out)
						}
						if !closed {
							inRecordHeader = true
							recordParenDepth = pd
							className = recName
							classIgnored = clsIgn
							continue
						}
					}
				}
				delta := countBracesOutsideStrings(trimmed)
				depth += delta
				if skip && delta > 0 {
					skipDepth = depth
				}
				continue
			}

			// Check Java class declaration (must have JPA/Document/Embeddable annotation to avoid FPs)
			if cm := javaClassDeclRegex.FindStringSubmatch(trimmed); cm != nil {
				rawName := cm[1]
				entName := rawName
				if pendingTableName != "" {
					entName = pendingTableName
				}
				isSkippedInfra := pendingSkipAnno || isInfraTypeName(rawName)
				isModel := pendingEntityAnno && !isSkippedInfra
				clsIgn := pendingClassIgnore || ignored
				pendingEntityAnno = false
				pendingSkipAnno = false
				pendingTableName = ""
				pendingClassIgnore = false
				pendingColName = ""
				pendingTransient = false

				delta := countBracesOutsideStrings(trimmed)
				depth += delta
				if isSkippedInfra && delta > 0 {
					skipDepth = depth
					continue
				}
				if isModel {
					if delta > 0 {
						inClass = true
						className = entName
						classIgnored = clsIgn
						classDepth = depth
					} else if !strings.Contains(trimmed, "{") && !strings.HasSuffix(trimmed, ";") {
						waitingClassBrace = true
						className = entName
						classIgnored = clsIgn
					}
				}
				continue
			}

			if strings.HasPrefix(trimmed, "package ") || strings.HasPrefix(trimmed, "import ") {
				pendingEntityAnno = false
				pendingSkipAnno = false
				pendingTableName = ""
				pendingClassIgnore = false
			}
			depth += countBracesOutsideStrings(trimmed)
			continue
		}

		// Inside a Java model class
		if depth == classDepth {
			if inFieldAnno {
				if inFieldColAnno && pendingColName == "" {
					if m := javaNameArgRegex.FindStringSubmatch(trimmed); m != nil {
						pendingColName = m[1]
					}
				}
				fieldAnnoDepth += countParensOutsideStrings(trimmed)
				if fieldAnnoDepth <= 0 {
					inFieldAnno = false
					inFieldColAnno = false
					fieldAnnoDepth = 0
				}
				depth += countBracesOutsideStrings(trimmed)
				if depth < classDepth {
					inClass = false
				}
				continue
			}

			if strings.HasPrefix(trimmed, "@") {
				if javaTransientRegex.MatchString(trimmed) {
					pendingTransient = true
				}
				if m := javaColAnnoRegex.FindStringSubmatch(trimmed); m != nil {
					pendingColName = m[1]
				} else if javaColStartRegex.MatchString(trimmed) && countParensOutsideStrings(trimmed) > 0 {
					inFieldAnno = true
					inFieldColAnno = true
					fieldAnnoDepth = countParensOutsideStrings(trimmed)
					continue
				} else if countParensOutsideStrings(trimmed) > 0 {
					// Generic multi-line annotation (e.g. @JsonProperty(\n value = "x"\n)) — do NOT clear pendingTransient/pendingColName
					inFieldAnno = true
					inFieldColAnno = false
					fieldAnnoDepth = countParensOutsideStrings(trimmed)
					continue
				}
				afterAnno := stripLeadingJavaAnnotations(trimmed)
				if afterAnno == "" {
					depth += countBracesOutsideStrings(trimmed)
					if depth < classDepth {
						inClass = false
						className = ""
						classIgnored = false
					}
					continue
				}
				trimmed = afterAnno
			}

			// Extract fields only (skip methods by checking '(' before '=', static/transient/inner types)
			if !classIgnored && !ignored && !pendingTransient &&
				!hasParenBeforeEquals(trimmed) &&
				!strings.HasPrefix(trimmed, "static ") &&
				!strings.Contains(trimmed, " static ") &&
				!strings.Contains(trimmed, " transient ") &&
				!strings.HasPrefix(trimmed, "class ") &&
				!strings.HasPrefix(trimmed, "enum ") &&
				!strings.HasPrefix(trimmed, "interface ") &&
				!strings.HasPrefix(trimmed, "return ") {
				if fm := javaFieldDeclRegex.FindStringSubmatch(trimmed); fm != nil {
					fieldType := strings.TrimSpace(fm[1])
					fieldName := fm[2]
					if !isJavaKeyword(fieldType) && !isJavaKeyword(fieldName) {
						colName := fieldName
						altName := ""
						if pendingColName != "" {
							colName = pendingColName
							altName = fieldName
						}
						out = append(out, rawField{
							source:    "java-jpa",
							entity:    className,
							field:     colName,
							altField:  altName,
							fieldType: fieldType,
							line:      lineNum,
						})
					}
				}
			}
			pendingColName = ""
			pendingTransient = false
		}

		depth += countBracesOutsideStrings(trimmed)
		if depth < classDepth {
			inClass = false
			className = ""
			classIgnored = false
			pendingColName = ""
			pendingTransient = false
			inFieldAnno = false
			inFieldColAnno = false
			fieldAnnoDepth = 0
		}
	}
	return out
}

func hasParenBeforeEquals(s string) bool {
	eqIdx := strings.IndexByte(s, '=')
	parenIdx := strings.IndexByte(s, '(')
	if parenIdx < 0 {
		return false
	}
	if eqIdx < 0 {
		return true
	}
	return parenIdx < eqIdx
}

func extractJavaRecordParams(segment, entity string, lineNum int, out *[]rawField) {
	for _, part := range splitTopLevelCommas(segment) {
		p := stripLeadingJavaAnnotations(strings.TrimSpace(part))
		if p == "" {
			continue
		}
		fields := strings.Fields(p)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimRight(fields[len(fields)-1], ",);")
		typ := strings.Join(fields[:len(fields)-1], " ")
		if name != "" && !isJavaKeyword(name) {
			*out = append(*out, rawField{
				source:    "java-jpa",
				entity:    entity,
				field:     name,
				fieldType: typ,
				line:      lineNum,
			})
		}
	}
}

// stripLeadingJavaAnnotations removes leading @Anno, @field:Anno, @Anno(...) prefixes (Java & Kotlin).
func stripLeadingJavaAnnotations(s string) string {
	for {
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, "@") {
			return s
		}
		i := 1
		for i < len(s) && (isIdentByte(s[i]) || s[i] == '.' || s[i] == ':') {
			i++
		}
		if i < len(s) && s[i] == '(' {
			pd := 0
			inStr := false
			for i < len(s) {
				ch := s[i]
				if ch == '\\' && inStr && i+1 < len(s) {
					i += 2
					continue
				}
				if ch == '"' {
					inStr = !inStr
				} else if !inStr {
					if ch == '(' {
						pd++
					} else if ch == ')' {
						pd--
						if pd == 0 {
							i++
							break
						}
					}
				}
				i++
			}
		}
		s = s[i:]
	}
}

func isJavaKeyword(w string) bool {
	switch strings.ToLower(strings.TrimSpace(w)) {
	case "return", "throw", "new", "package", "import", "class", "interface", "enum", "record", "void", "if", "else", "for", "while", "switch", "case", "try", "catch":
		return true
	}
	return false
}

func parseKotlin(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inBlockComment := false

	pendingEntityAnno := false
	pendingSkipAnno := false
	pendingTableName := ""
	pendingClassIgnore := false

	inClass := false
	waitingClassBrace := false
	inCtor := false
	ctorParenDepth := 0
	className := ""
	classIgnored := false
	classDepth := 0
	depth := 0
	skipDepth := 0

	pendingColName := ""
	pendingTransient := false

	for sc.Scan() {
		lineNum++
		rawLine := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ignored := strings.Contains(rawLine, "lgpd-lint:ignore")
		clean := stripCStyleComments(rawLine, &inBlockComment)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}

		if skipDepth > 0 {
			depth += countBracesOutsideStrings(trimmed)
			if depth < skipDepth {
				skipDepth = 0
			}
			continue
		}

		if inCtor {
			seg, closed := cutRecordParamSegment(trimmed, &ctorParenDepth)
			extractKotlinParams(seg, className, lineNum, classIgnored || ignored, &pendingColName, &pendingTransient, &out)
			if closed {
				inCtor = false
				ctorParenDepth = 0
				pendingColName = ""
				pendingTransient = false
				delta := countBracesOutsideStrings(trimmed)
				depth += delta
				if delta > 0 {
					inClass = true
					classDepth = depth
				}
			}
			continue
		}

		if waitingClassBrace {
			delta := countBracesOutsideStrings(trimmed)
			depth += delta
			if delta > 0 {
				waitingClassBrace = false
				inClass = true
				classDepth = depth
			} else if strings.Contains(trimmed, "{") {
				waitingClassBrace = false
				className = ""
				classIgnored = false
			}
			continue
		}

		if !inClass {
			if strings.HasPrefix(trimmed, "@") {
				if javaSkipAnnoRegex.MatchString(trimmed) {
					pendingSkipAnno = true
				}
				if javaEntityAnnoRegex.MatchString(trimmed) {
					pendingEntityAnno = true
				}
				if m := javaTableAnnoRegex.FindStringSubmatch(trimmed); m != nil {
					pendingTableName = m[1]
				}
				if ignored {
					pendingClassIgnore = true
				}
				if !ktClassDeclRegex.MatchString(trimmed) {
					continue
				}
			}

			isData := ktDataClassRegex.MatchString(trimmed)
			if cm := ktClassDeclRegex.FindStringSubmatch(trimmed); cm != nil {
				rawName := cm[1]
				entName := rawName
				if pendingTableName != "" {
					entName = pendingTableName
				}
				isSkippedInfra := pendingSkipAnno || isInfraTypeName(rawName)
				isModel := (isData || pendingEntityAnno) && !isSkippedInfra
				clsIgn := pendingClassIgnore || ignored
				pendingEntityAnno = false
				pendingSkipAnno = false
				pendingTableName = ""
				pendingClassIgnore = false
				pendingColName = ""
				pendingTransient = false

				if isSkippedInfra {
					delta := countBracesOutsideStrings(trimmed)
					depth += delta
					if delta > 0 {
						skipDepth = depth
					}
					continue
				}

				if isModel {
					className = entName
					classIgnored = clsIgn
					if idx := strings.Index(trimmed, "("); idx >= 0 {
						rest := trimmed[idx+1:]
						pd := 1
						seg, closed := cutRecordParamSegment(rest, &pd)
						extractKotlinParams(seg, className, lineNum, clsIgn || ignored, &pendingColName, &pendingTransient, &out)
						if !closed {
							inCtor = true
							ctorParenDepth = pd
							continue
						}
						pendingColName = ""
						pendingTransient = false
					}
					delta := countBracesOutsideStrings(trimmed)
					depth += delta
					if delta > 0 {
						inClass = true
						classDepth = depth
					} else if !strings.Contains(trimmed, "{") && !isData {
						waitingClassBrace = true
					}
					continue
				}
			}

			if strings.HasPrefix(trimmed, "package ") || strings.HasPrefix(trimmed, "import ") {
				pendingEntityAnno = false
				pendingSkipAnno = false
				pendingTableName = ""
				pendingClassIgnore = false
			}
			depth += countBracesOutsideStrings(trimmed)
			continue
		}

		// Inside Kotlin class body
		if depth == classDepth {
			if strings.HasPrefix(trimmed, "@") {
				if javaTransientRegex.MatchString(trimmed) {
					pendingTransient = true
				}
				if m := javaColAnnoRegex.FindStringSubmatch(trimmed); m != nil {
					pendingColName = m[1]
				}
				afterAnno := stripLeadingJavaAnnotations(trimmed)
				if afterAnno == "" {
					depth += countBracesOutsideStrings(trimmed)
					if depth < classDepth {
						inClass = false
					}
					continue
				}
				trimmed = afterAnno
			}
			if !classIgnored && !ignored && !pendingTransient &&
				!strings.HasPrefix(trimmed, "fun ") &&
				!strings.Contains(trimmed, " fun ") &&
				!strings.HasPrefix(trimmed, "const ") {
				if pm := ktPropRegex.FindStringSubmatch(trimmed); pm != nil {
					colName := pm[1]
					altName := ""
					if pendingColName != "" {
						colName = pendingColName
						altName = pm[1]
					}
					typ := strings.TrimRight(strings.TrimSpace(pm[2]), ",)= ")
					out = append(out, rawField{
						source:    "kotlin-jpa",
						entity:    className,
						field:     colName,
						altField:  altName,
						fieldType: typ,
						line:      lineNum,
					})
				}
			}
			pendingColName = ""
			pendingTransient = false
		}

		depth += countBracesOutsideStrings(trimmed)
		if depth < classDepth {
			inClass = false
			className = ""
			classIgnored = false
		}
	}
	return out
}

func extractKotlinParams(segment, entity string, lineNum int, skip bool, pendingColName *string, pendingTransient *bool, out *[]rawField) {
	for _, rawPart := range splitTopLevelCommas(segment) {
		p := strings.TrimSpace(rawPart)
		if p == "" {
			continue
		}
		if javaTransientRegex.MatchString(p) {
			*pendingTransient = true
		}
		if m := javaColAnnoRegex.FindStringSubmatch(p); m != nil {
			*pendingColName = m[1]
		}
		cleaned := stripLeadingJavaAnnotations(p)
		if cleaned == "" {
			continue
		}
		if pm := ktPropRegex.FindStringSubmatch(cleaned); pm != nil {
			if !skip && !*pendingTransient {
				colName := pm[1]
				altName := ""
				if *pendingColName != "" {
					colName = *pendingColName
					altName = pm[1]
				}
				typ := strings.TrimRight(strings.TrimSpace(pm[2]), ",)= ")
				*out = append(*out, rawField{
					source:    "kotlin-jpa",
					entity:    entity,
					field:     colName,
					altField:  altName,
					fieldType: typ,
					line:      lineNum,
				})
			}
			*pendingColName = ""
			*pendingTransient = false
		}
	}
}

// =========================================================================
// 7. C# / .NET (EF Core Entities, POCO Models & Records)
// =========================================================================

var (
	csTableAttrRegex   = regexp.MustCompile(`\[\s*Table\s*\(\s*"([^"]+)"`)
	csColAttrRegex     = regexp.MustCompile(`\[\s*Column\s*\(\s*"([^"]+)"`)
	csClassDeclRegex   = regexp.MustCompile(`\b(?:class|record|struct)\s+([A-Z][A-Za-z0-9_]*)\b`)
	csRecordDeclRegex  = regexp.MustCompile(`\brecord\s+(?:class\s+|struct\s+)?([A-Z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(`)
	csPrimaryCtorRegex = regexp.MustCompile(`\b(?:class|struct)\s+([A-Z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(`)
	csStaticClassRegex = regexp.MustCompile(`(?:^|\s)static\s+(?:partial\s+)?class\b`)
	csPropDeclRegex    = regexp.MustCompile(`^(?:(?:public|internal|protected|private|virtual|override|new|required|sealed)\s+)+([A-Za-z_][A-Za-z0-9_.<>,\s\[\]?]*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{[^}]*\b(?:get|init|set)\b`)
	csPropHeaderRegex  = regexp.MustCompile(`^(?:(?:public|internal|protected|private|virtual|override|new|required|sealed)\s+)+([A-Za-z_][A-Za-z0-9_.<>,\s\[\]?]*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*$`)
	csSkipBaseRegex    = regexp.MustCompile(`:\s*(?:[^{]*\b)?(?:ControllerBase|Controller|DbContext|IdentityDbContext|Migration|Attribute|Exception|BackgroundService|IHostedService|PageModel|Hub|AbstractValidator|IEntityTypeConfiguration)\b`)
)

func parseCSharp(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inBlockComment := false
	inVerbatim := false

	pendingTableName := ""
	pendingClassIgnore := false

	inClass := false
	className := ""
	classIgnored := false
	classDepth := 0
	depth := 0
	skipDepth := 0

	inRecordHeader := false
	recordParenDepth := 0

	pendingColName := ""
	pendingNotMapped := false
	waitingClassBrace := false
	waitingSkipBrace := false
	pendingModelName := ""

	// Multi-line C# property header state (e.g. `public string Cpf\n{\n get => ...`)
	hasPendingProp := false
	pendingPropType := ""
	pendingPropName := ""
	pendingPropCol := ""
	pendingPropLine := 0

	for sc.Scan() {
		lineNum++
		rawLine := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ignored := strings.Contains(rawLine, "lgpd-lint:ignore")
		clean, delta := stripAndCountCSharp(rawLine, &inBlockComment, &inVerbatim)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}

		if skipDepth > 0 {
			depth += delta
			if depth < skipDepth {
				skipDepth = 0
			}
			continue
		}

		if inRecordHeader {
			seg, closed := cutRecordParamSegment(trimmed, &recordParenDepth)
			if !classIgnored && !ignored {
				extractCSharpRecordParams(seg, className, lineNum, &out)
			}
			if closed {
				inRecordHeader = false
				recordParenDepth = 0
				depth += delta
				if delta > 0 {
					inClass = true
					classDepth = depth
				}
			}
			continue
		}

		if waitingSkipBrace {
			depth += delta
			if delta > 0 {
				waitingSkipBrace = false
				skipDepth = depth
			} else if strings.Contains(trimmed, "{") || strings.HasSuffix(trimmed, ";") {
				waitingSkipBrace = false
			}
			continue
		}

		if waitingClassBrace {
			if csSkipBaseRegex.MatchString(trimmed) {
				waitingClassBrace = false
				pendingModelName = ""
				depth += delta
				if delta > 0 {
					skipDepth = depth
				} else if !strings.Contains(trimmed, "{") && !strings.HasSuffix(trimmed, ";") {
					waitingSkipBrace = true
				}
				continue
			}
			depth += delta
			if delta > 0 {
				waitingClassBrace = false
				inClass = true
				className = pendingModelName
				classDepth = depth
			} else if strings.Contains(trimmed, "{") || strings.HasSuffix(trimmed, ";") {
				// Empty `{}` on its own line
				waitingClassBrace = false
				pendingModelName = ""
				classIgnored = false
			}
			continue
		}

		if !inClass {
			if strings.HasPrefix(trimmed, "[") {
				if m := csTableAttrRegex.FindStringSubmatch(trimmed); m != nil {
					pendingTableName = m[1]
				}
				if ignored {
					pendingClassIgnore = true
				}
				if !csClassDeclRegex.MatchString(trimmed) {
					continue
				}
			}

			// Positional C# record OR C# 12 primary constructor class/struct
			if rm := csRecordDeclRegex.FindStringSubmatch(trimmed); rm != nil {
				rawName := rm[1]
				entName := rawName
				if pendingTableName != "" {
					entName = pendingTableName
				}
				skip := isInfraTypeName(rawName) || csSkipBaseRegex.MatchString(trimmed)
				clsIgn := pendingClassIgnore || ignored
				pendingTableName = ""
				pendingClassIgnore = false

				if !skip {
					if idx := strings.Index(trimmed, "("); idx >= 0 {
						rest := trimmed[idx+1:]
						pd := 1
						seg, closed := cutRecordParamSegment(rest, &pd)
						if !clsIgn {
							extractCSharpRecordParams(seg, entName, lineNum, &out)
						}
						if !closed {
							inRecordHeader = true
							recordParenDepth = pd
							className = entName
							classIgnored = clsIgn
							continue
						}
					}
				}
				depth += delta
				if skip && delta > 0 {
					skipDepth = depth
				} else if !skip && delta > 0 {
					inClass = true
					className = entName
					classIgnored = clsIgn
					classDepth = depth
				}
				continue
			}

			if cm := csClassDeclRegex.FindStringSubmatch(trimmed); cm != nil {
				rawName := cm[1]
				entName := rawName
				if pendingTableName != "" {
					entName = pendingTableName
				}
				skip := isInfraTypeName(rawName) || csSkipBaseRegex.MatchString(trimmed) || csStaticClassRegex.MatchString(trimmed)
				clsIgn := pendingClassIgnore || ignored
				pendingTableName = ""
				pendingClassIgnore = false
				pendingColName = ""
				pendingNotMapped = false

				// C# 12 primary constructor on non-infra class
				if !skip && csPrimaryCtorRegex.MatchString(trimmed) {
					if idx := strings.Index(trimmed, "("); idx >= 0 {
						rest := trimmed[idx+1:]
						pd := 1
						seg, closed := cutRecordParamSegment(rest, &pd)
						if !clsIgn {
							extractCSharpRecordParams(seg, entName, lineNum, &out)
						}
						if !closed {
							inRecordHeader = true
							recordParenDepth = pd
							className = entName
							classIgnored = clsIgn
							continue
						}
					}
				}

				depth += delta
				if skip {
					if delta > 0 {
						skipDepth = depth
					} else if !strings.Contains(trimmed, "{") && !strings.HasSuffix(trimmed, ";") {
						waitingSkipBrace = true
					}
					continue
				}
				if delta > 0 {
					inClass = true
					className = entName
					classIgnored = clsIgn
					classDepth = depth
				} else if strings.Contains(trimmed, "{") && !clsIgn {
					// Single-line C# class body: e.g. `public class Client { public string Email { get; set; } }`
					if idx := strings.Index(trimmed, "{"); idx >= 0 {
						body := strings.TrimSpace(strings.TrimSuffix(trimmed[idx+1:], "}"))
						if pm := csPropDeclRegex.FindStringSubmatch(body); pm != nil {
							out = append(out, rawField{
								source:    "csharp-efcore",
								entity:    entName,
								field:     pm[2],
								fieldType: strings.TrimSpace(pm[1]),
								line:      lineNum,
							})
						}
					}
				} else if !strings.Contains(trimmed, "{") && !strings.HasSuffix(trimmed, ";") {
					waitingClassBrace = true
					pendingModelName = entName
					classIgnored = clsIgn
				}
				continue
			}

			if strings.HasPrefix(trimmed, "using ") || strings.HasPrefix(trimmed, "namespace ") {
				pendingTableName = ""
				pendingClassIgnore = false
			}
			depth += delta
			continue
		}

		// Inside C# model class
		if depth == classDepth {
			// Check if previous line was a multi-line property header (`public string Cpf`)
			if hasPendingProp {
				if strings.HasPrefix(trimmed, "{") {
					colName := pendingPropName
					altName := ""
					if pendingPropCol != "" {
						colName = pendingPropCol
						altName = pendingPropName
					}
					out = append(out, rawField{
						source:    "csharp-efcore",
						entity:    className,
						field:     colName,
						altField:  altName,
						fieldType: pendingPropType,
						line:      pendingPropLine,
					})
					hasPendingProp = false
					depth += delta
					if depth < classDepth {
						inClass = false
					}
					continue
				}
				hasPendingProp = false
			}

			if strings.HasPrefix(trimmed, "[") {
				if strings.Contains(trimmed, "NotMapped") {
					pendingNotMapped = true
				}
				if m := csColAttrRegex.FindStringSubmatch(trimmed); m != nil {
					pendingColName = m[1]
				}
				afterAttr := stripLeadingCSharpAttrs(trimmed)
				if afterAttr == "" {
					depth += delta
					if depth < classDepth {
						inClass = false
					}
					continue
				}
				trimmed = afterAttr
			}

			if !classIgnored && !ignored && !pendingNotMapped &&
				!strings.Contains(trimmed, " static ") &&
				!strings.HasPrefix(trimmed, "static ") &&
				!strings.Contains(trimmed, " const ") {
				if pm := csPropDeclRegex.FindStringSubmatch(trimmed); pm != nil {
					fieldType := strings.TrimSpace(pm[1])
					propName := pm[2]
					colName := propName
					altName := ""
					if pendingColName != "" {
						colName = pendingColName
						altName = propName
					}
					out = append(out, rawField{
						source:    "csharp-efcore",
						entity:    className,
						field:     colName,
						altField:  altName,
						fieldType: fieldType,
						line:      lineNum,
					})
				} else if !strings.Contains(trimmed, "(") && !strings.Contains(trimmed, ";") && !strings.Contains(trimmed, "=>") {
					if hm := csPropHeaderRegex.FindStringSubmatch(trimmed); hm != nil {
						hasPendingProp = true
						pendingPropType = strings.TrimSpace(hm[1])
						pendingPropName = hm[2]
						pendingPropCol = pendingColName
						pendingPropLine = lineNum
					}
				}
			}
			pendingColName = ""
			pendingNotMapped = false
		}

		depth += delta
		if depth < classDepth {
			inClass = false
			hasPendingProp = false
			className = ""
			classIgnored = false
			pendingColName = ""
			pendingNotMapped = false
		}
	}
	return out
}

func extractCSharpRecordParams(segment, entity string, lineNum int, out *[]rawField) {
	for _, part := range splitTopLevelCommas(segment) {
		p := stripLeadingCSharpAttrs(strings.TrimSpace(part))
		if eqIdx := strings.Index(p, "="); eqIdx >= 0 {
			p = strings.TrimSpace(p[:eqIdx])
		}
		fields := strings.Fields(p)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimRight(fields[len(fields)-1], ",);")
		typ := strings.Join(fields[:len(fields)-1], " ")
		if name != "" {
			*out = append(*out, rawField{
				source:    "csharp-efcore",
				entity:    entity,
				field:     name,
				fieldType: typ,
				line:      lineNum,
			})
		}
	}
}

func stripLeadingCSharpAttrs(s string) string {
	for {
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, "[") {
			return s
		}
		bd := 0
		inStr := false
		i := 0
		for i < len(s) {
			ch := s[i]
			if ch == '\\' && inStr && i+1 < len(s) {
				i += 2
				continue
			}
			if ch == '"' {
				inStr = !inStr
			} else if !inStr {
				if ch == '[' {
					bd++
				} else if ch == ']' {
					bd--
					if bd == 0 {
						i++
						break
					}
				}
			}
			i++
		}
		s = s[i:]
	}
}

// stripAndCountCSharp strips C# // and /* */ comments while handling verbatim strings (@"...", $@"...", @"...")
// across lines (with "" escaping instead of \") and returns the cleaned line plus net '{' - '}' delta.
func stripAndCountCSharp(line string, inBlock, inVerbatim *bool) (string, int) {
	var b strings.Builder
	b.Grow(len(line))
	delta := 0
	inSingle, inDouble := false, false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if *inBlock {
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				*inBlock = false
				i++
			}
			continue
		}
		if *inVerbatim {
			if c == '"' {
				if i+1 < len(line) && line[i+1] == '"' {
					i++ // escaped "" inside verbatim string
					continue
				}
				*inVerbatim = false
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
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			// Detect C# verbatim string start: @", $@", @$"
			if c == '@' && i+1 < len(line) && line[i+1] == '"' {
				*inVerbatim = true
				b.WriteString(`""`)
				i++
				continue
			}
			if c == '$' && i+2 < len(line) && line[i+1] == '@' && line[i+2] == '"' {
				*inVerbatim = true
				b.WriteString(`""`)
				i += 2
				continue
			}
			if c == '@' && i+2 < len(line) && line[i+1] == '$' && line[i+2] == '"' {
				*inVerbatim = true
				b.WriteString(`""`)
				i += 2
				continue
			}
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			if c == '/' && i+1 < len(line) && line[i+1] == '/' {
				break
			}
			if c == '/' && i+1 < len(line) && line[i+1] == '*' {
				*inBlock = true
				i++
				continue
			}
			if c == '{' {
				delta++
			} else if c == '}' {
				delta--
			}
		}
		b.WriteByte(c)
	}
	return b.String(), delta
}

// =========================================================================
// 8. PHP (Laravel Eloquent Models, Laravel Schema Migrations & Doctrine ORM)
// =========================================================================

var (
	phpSchemaCreateRegex  = regexp.MustCompile(`Schema::(?:create|table)\s*\(\s*['"]([a-zA-Z0-9_]+)['"]`)
	phpBlueprintColRegex  = regexp.MustCompile(`\$[a-zA-Z_][a-zA-Z0-9_]*->([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*['"]([a-zA-Z0-9_]+)['"]`)
	phpEloquentClassRegex = regexp.MustCompile(`\bclass\s+([A-Z][A-Za-z0-9_]*)\s+extends\s+(?:[\\A-Za-z0-9_]*\\)?(Model|Authenticatable|Pivot)\b`)
	phpClassDeclRegex     = regexp.MustCompile(`\bclass\s+([A-Z][A-Za-z0-9_]*)\b`)
	phpTablePropRegex     = regexp.MustCompile(`\$table\s*=\s*['"]([a-zA-Z0-9_]+)['"]`)
	phpFillableStartRegex = regexp.MustCompile(`\$(?:fillable|hidden)\s*=\s*(?:\[|array\s*\()`)
	phpCastsStartRegex    = regexp.MustCompile(`\$casts\s*=\s*(?:\[|array\s*\()`)
	phpSingleQuotedRegex  = regexp.MustCompile(`['"]([a-zA-Z_][a-zA-Z0-9_]*)['"]`)
	phpCastEntryRegex     = regexp.MustCompile(`['"]([a-zA-Z_][a-zA-Z0-9_]*)['"]\s*=>\s*['"]([^'"]+)['"]`)
	phpDoctrineAttrEntity = regexp.MustCompile(`#\[(?:ORM\\)?Entity\b`)
	phpDoctrineDocEntity  = regexp.MustCompile(`@(?:ORM\\)?Entity\b`)
	phpDoctrineAttrTable  = regexp.MustCompile(`#\[(?:ORM\\)?Table\s*\([^)]*name\s*:\s*['"]([^'"]+)['"]`)
	phpDoctrineDocTable   = regexp.MustCompile(`@(?:ORM\\)?Table\s*\([^)]*name\s*=\s*['"]([^'"]+)['"]`)
	phpDoctrineAttrCol    = regexp.MustCompile(`#\[(?:ORM\\)?Column\s*\(([^)]*)\)`)
	phpDoctrineDocCol     = regexp.MustCompile(`@(?:ORM\\)?Column\s*\(([^)]*)\)`)
	phpDoctrineNameArg    = regexp.MustCompile(`name\s*[:=]\s*['"]([^'"]+)['"]`)
	phpDoctrineTypeArg    = regexp.MustCompile(`type\s*[:=]\s*['"]([^'"]+)['"]`)
	phpPropDeclRegex      = regexp.MustCompile(`^(?:(?:private|protected|public|readonly)\s+)+(?:(\??[A-Za-z_\\][A-Za-z0-9_\\|]*)\s+)?\$([a-zA-Z_][a-zA-Z0-9_]*)\b`)
	phpPromotedPropRegex  = regexp.MustCompile(`\b(?:private|protected|public)\s+(?:readonly\s+)?(?:(\??[A-Za-z_\\][A-Za-z0-9_\\|]*)\s+)?\$([a-zA-Z_][a-zA-Z0-9_]*)\b`)
)

func parsePHP(src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0
	inBlockComment := false

	// Laravel Schema::create/table state
	inSchema := false
	waitingSchemaBrace := false
	schemaTable := ""
	schemaIgnored := false
	schemaDepth := 0

	// Eloquent / Doctrine class state
	pendingDoctrineEntity := false
	pendingDoctrineTable := ""
	pendingClassIgnore := false

	inModelClass := false
	waitingModelBrace := false
	modelSource := ""
	modelName := ""
	modelIgnored := false
	modelDepth := 0
	modelStartIdx := 0
	depth := 0

	// Multi-line $fillable / $hidden / $casts state
	inFillable := false
	fillableClose := "]"
	inCasts := false
	castsClose := "]"
	seenModelFields := make(map[string]bool)

	// Pending Doctrine column metadata
	pendingDocColName := ""
	pendingDocColType := ""

	for sc.Scan() {
		lineNum++
		rawLine := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ignored := strings.Contains(rawLine, "lgpd-lint:ignore")

		// Check DocBlock Doctrine annotations ONLY inside /** ... */ docblocks (never in // comments)
		trimmedRaw := strings.TrimSpace(rawLine)
		inDocLine := inBlockComment || strings.HasPrefix(trimmedRaw, "/**") || strings.HasPrefix(trimmedRaw, "*")
		if inDocLine {
			if !inModelClass {
				if phpDoctrineDocEntity.MatchString(rawLine) {
					pendingDoctrineEntity = true
					if ignored {
						pendingClassIgnore = true
					}
				}
				if m := phpDoctrineDocTable.FindStringSubmatch(rawLine); m != nil {
					pendingDoctrineTable = m[1]
				}
			} else if modelSource == "php-doctrine" && depth == modelDepth {
				if m := phpDoctrineDocCol.FindStringSubmatch(rawLine); m != nil {
					if nm := phpDoctrineNameArg.FindStringSubmatch(m[1]); nm != nil {
						pendingDocColName = nm[1]
					}
					if tm := phpDoctrineTypeArg.FindStringSubmatch(m[1]); tm != nil {
						pendingDocColType = tm[1]
					}
				}
			}
		}

		clean := stripPHPComments(rawLine, &inBlockComment)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}

		// Check PHP 8 #[ORM\...] attributes on comment-stripped `clean`
		if !inModelClass {
			if phpDoctrineAttrEntity.MatchString(trimmed) {
				pendingDoctrineEntity = true
				if ignored {
					pendingClassIgnore = true
				}
			}
			if m := phpDoctrineAttrTable.FindStringSubmatch(trimmed); m != nil {
				pendingDoctrineTable = m[1]
			}
		} else if modelSource == "php-doctrine" && depth == modelDepth {
			if m := phpDoctrineAttrCol.FindStringSubmatch(trimmed); m != nil {
				if nm := phpDoctrineNameArg.FindStringSubmatch(m[1]); nm != nil {
					pendingDocColName = nm[1]
				}
				if tm := phpDoctrineTypeArg.FindStringSubmatch(m[1]); tm != nil {
					pendingDocColType = tm[1]
				}
			}
		}

		// 1. Laravel Schema::create / Schema::table migrations
		if waitingSchemaBrace {
			delta := countBracesOutsideStrings(trimmed)
			depth += delta
			if !schemaIgnored && !ignored {
				extractLaravelBlueprintCols(trimmed, schemaTable, lineNum, &out)
			}
			if delta > 0 {
				waitingSchemaBrace = false
				inSchema = true
				schemaDepth = depth
			} else if strings.Contains(trimmed, "{") || strings.HasSuffix(trimmed, ";") {
				waitingSchemaBrace = false
				schemaTable = ""
				schemaIgnored = false
			}
			continue
		}

		if !inSchema {
			if sm := phpSchemaCreateRegex.FindStringSubmatch(trimmed); sm != nil {
				schemaTable = sm[1]
				schemaIgnored = ignored
				delta := countBracesOutsideStrings(trimmed)
				depth += delta
				if !schemaIgnored {
					extractLaravelBlueprintCols(trimmed, schemaTable, lineNum, &out)
				}
				if delta > 0 {
					inSchema = true
					schemaDepth = depth
				} else if !strings.Contains(trimmed, "{") && !strings.HasSuffix(trimmed, ";") {
					waitingSchemaBrace = true
				}
				continue
			}
		} else {
			if !schemaIgnored && !ignored {
				extractLaravelBlueprintCols(trimmed, schemaTable, lineNum, &out)
			}
			depth += countBracesOutsideStrings(trimmed)
			if depth < schemaDepth {
				inSchema = false
				schemaTable = ""
				schemaIgnored = false
			}
			continue
		}

		// 2. Model class detection (Eloquent or Doctrine)
		if waitingModelBrace {
			delta := countBracesOutsideStrings(trimmed)
			depth += delta
			if delta > 0 {
				waitingModelBrace = false
				inModelClass = true
				modelDepth = depth
				modelStartIdx = len(out)
			} else if strings.Contains(trimmed, "{") || strings.HasSuffix(trimmed, ";") {
				// Empty single-line `{}` — do not enter class state
				waitingModelBrace = false
				modelName = ""
				modelSource = ""
				modelIgnored = false
			}
			continue
		}

		if !inModelClass {
			if em := phpEloquentClassRegex.FindStringSubmatch(trimmed); em != nil {
				rawName := em[1]
				if !isInfraTypeName(rawName) {
					modelName = rawName
					modelSource = "php-laravel"
					modelIgnored = pendingClassIgnore || ignored
					seenModelFields = make(map[string]bool)
					modelStartIdx = len(out)

					delta := countBracesOutsideStrings(trimmed)
					depth += delta
					if delta > 0 {
						inModelClass = true
						modelDepth = depth
					} else if strings.Contains(trimmed, "{") {
						// Single-line Eloquent class `{ protected $fillable = ['cpf']; }`
						if !modelIgnored {
							extractPHPSingleLineBody(trimmed, modelSource, modelName, lineNum, seenModelFields, &out)
						}
					} else if !strings.HasSuffix(trimmed, ";") {
						waitingModelBrace = true
					}
				} else {
					depth += countBracesOutsideStrings(trimmed)
				}
				pendingDoctrineEntity = false
				pendingDoctrineTable = ""
				pendingClassIgnore = false
				continue
			}

			if pendingDoctrineEntity {
				if cm := phpClassDeclRegex.FindStringSubmatch(trimmed); cm != nil {
					rawName := cm[1]
					if !isInfraTypeName(rawName) {
						modelName = rawName
						if pendingDoctrineTable != "" {
							modelName = pendingDoctrineTable
						}
						modelSource = "php-doctrine"
						modelIgnored = pendingClassIgnore || ignored
						seenModelFields = make(map[string]bool)
						modelStartIdx = len(out)

						delta := countBracesOutsideStrings(trimmed)
						depth += delta
						if delta > 0 {
							inModelClass = true
							modelDepth = depth
						} else if !strings.Contains(trimmed, "{") && !strings.HasSuffix(trimmed, ";") {
							waitingModelBrace = true
						}
					} else {
						depth += countBracesOutsideStrings(trimmed)
					}
					pendingDoctrineEntity = false
					pendingDoctrineTable = ""
					pendingClassIgnore = false
					continue
				}
			}

			depth += countBracesOutsideStrings(trimmed)
			continue
		}

		// Inside Eloquent or Doctrine model class
		if depth == modelDepth {
			if tm := phpTablePropRegex.FindStringSubmatch(trimmed); tm != nil {
				modelName = tm[1]
				// Backfill entity name on fields already emitted for this model
				for i := modelStartIdx; i < len(out); i++ {
					out[i].entity = modelName
				}
			}

			// Handle $fillable / $hidden arrays (`[...]` or `array(...)`)
			if phpFillableStartRegex.MatchString(trimmed) {
				inFillable = true
				if strings.Contains(trimmed, "array") && !strings.Contains(trimmed, "[") {
					fillableClose = ")"
				} else {
					fillableClose = "]"
				}
			}
			if inFillable {
				if !modelIgnored && !ignored {
					seg := trimmed
					if idx := strings.Index(seg, "["); idx >= 0 {
						seg = seg[idx+1:]
					} else if idx := strings.Index(seg, "("); idx >= 0 {
						seg = seg[idx+1:]
					}
					for _, sm := range phpSingleQuotedRegex.FindAllStringSubmatch(seg, -1) {
						fName := sm[1]
						if !seenModelFields[fName] {
							seenModelFields[fName] = true
							out = append(out, rawField{
								source:    modelSource,
								entity:    modelName,
								field:     fName,
								fieldType: "eloquent",
								line:      lineNum,
							})
						}
					}
				}
				if strings.Contains(trimmed, fillableClose) {
					inFillable = false
				}
				depth += countBracesOutsideStrings(trimmed)
				if depth < modelDepth {
					inModelClass = false
				}
				continue
			}

			// Handle $casts arrays (`[...]` or `array(...)`)
			if phpCastsStartRegex.MatchString(trimmed) {
				inCasts = true
				if strings.Contains(trimmed, "array") && !strings.Contains(trimmed, "[") {
					castsClose = ")"
				} else {
					castsClose = "]"
				}
			}
			if inCasts {
				if !modelIgnored && !ignored {
					for _, cm := range phpCastEntryRegex.FindAllStringSubmatch(trimmed, -1) {
						fName := cm[1]
						fType := cm[2]
						if !seenModelFields[fName] {
							seenModelFields[fName] = true
							out = append(out, rawField{
								source:    modelSource,
								entity:    modelName,
								field:     fName,
								fieldType: fType,
								line:      lineNum,
							})
						}
					}
				}
				if strings.Contains(trimmed, castsClose) {
					inCasts = false
				}
				depth += countBracesOutsideStrings(trimmed)
				if depth < modelDepth {
					inModelClass = false
				}
				continue
			}

			// PHP 8 constructor property promotion (e.g. `public function __construct(private string $email)`)
			if strings.Contains(trimmed, "function __construct") {
				if !modelIgnored && !ignored {
					for _, pm := range phpPromotedPropRegex.FindAllStringSubmatch(trimmed, -1) {
						fType := pm[1]
						if fType == "" {
							fType = "mixed"
						}
						fName := pm[2]
						if !seenModelFields[fName] {
							seenModelFields[fName] = true
							out = append(out, rawField{
								source:    modelSource,
								entity:    modelName,
								field:     fName,
								fieldType: fType,
								line:      lineNum,
							})
						}
					}
				}
				pendingDocColName = ""
				pendingDocColType = ""
				depth += countBracesOutsideStrings(trimmed)
				if depth < modelDepth {
					inModelClass = false
				}
				continue
			}

			// Strip inline PHP 8 attributes `#[...]` before checking property declaration
			propCandidate := stripLeadingPHPAttrs(trimmed)
			if propCandidate != "" && !strings.Contains(propCandidate, "function ") && !strings.Contains(propCandidate, " static ") {
				if pm := phpPropDeclRegex.FindStringSubmatch(propCandidate); pm != nil {
					fType := pm[1]
					fName := pm[2]
					// For Eloquent, skip untyped framework properties like `protected $table`, `$fillable`, `$casts`
					isTypedOrDoctrine := fType != "" || modelSource == "php-doctrine" || pendingDocColName != "" || pendingDocColType != ""
					if isTypedOrDoctrine && !modelIgnored && !ignored {
						colName := fName
						altName := ""
						if pendingDocColName != "" {
							colName = pendingDocColName
							altName = fName
						}
						if pendingDocColType != "" {
							fType = pendingDocColType
						}
						if fType == "" {
							fType = "mixed"
						}
						if !seenModelFields[colName] {
							seenModelFields[colName] = true
							out = append(out, rawField{
								source:    modelSource,
								entity:    modelName,
								field:     colName,
								altField:  altName,
								fieldType: fType,
								line:      lineNum,
							})
						}
					}
					pendingDocColName = ""
					pendingDocColType = ""
				}
			} else if strings.Contains(trimmed, "function ") {
				pendingDocColName = ""
				pendingDocColType = ""
			}
		}

		depth += countBracesOutsideStrings(trimmed)
		if depth < modelDepth {
			inModelClass = false
			inFillable = false
			inCasts = false
			modelName = ""
			modelSource = ""
			modelIgnored = false
			pendingDocColName = ""
			pendingDocColType = ""
		}
	}
	return out
}

func extractLaravelBlueprintCols(line, table string, lineNum int, out *[]rawField) {
	for _, bm := range phpBlueprintColRegex.FindAllStringSubmatch(line, -1) {
		colType := bm[1]
		colName := bm[2]
		if !isLaravelBlueprintMetaMethod(colType) {
			*out = append(*out, rawField{
				source:    "php-laravel",
				entity:    table,
				field:     colName,
				fieldType: colType,
				line:      lineNum,
			})
		}
	}
}

func extractPHPSingleLineBody(line, source, entity string, lineNum int, seen map[string]bool, out *[]rawField) {
	if phpFillableStartRegex.MatchString(line) {
		if idx := strings.Index(line, "["); idx >= 0 {
			for _, sm := range phpSingleQuotedRegex.FindAllStringSubmatch(line[idx+1:], -1) {
				if !seen[sm[1]] {
					seen[sm[1]] = true
					*out = append(*out, rawField{
						source:    source,
						entity:    entity,
						field:     sm[1],
						fieldType: "eloquent",
						line:      lineNum,
					})
				}
			}
		}
	}
}

func stripLeadingPHPAttrs(s string) string {
	for {
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, "#[") {
			return s
		}
		bd := 0
		inSingle, inDouble := false, false
		i := 1
		for i < len(s) {
			ch := s[i]
			if ch == '\\' && (inSingle || inDouble) && i+1 < len(s) {
				i += 2
				continue
			}
			if ch == '\'' && !inDouble {
				inSingle = !inSingle
			} else if ch == '"' && !inSingle {
				inDouble = !inDouble
			} else if !inSingle && !inDouble {
				if ch == '[' {
					bd++
				} else if ch == ']' {
					bd--
					if bd == 0 {
						i++
						break
					}
				}
			}
			i++
		}
		s = s[i:]
	}
}

func isLaravelBlueprintMetaMethod(m string) bool {
	switch strings.ToLower(m) {
	case "index", "unique", "primary", "foreign", "dropcolumn", "dropindex", "dropunique", "dropforeign",
		"renamecolumn", "comment", "engine", "charset", "collation",
		"after", "before", "fulltext", "spatialindex", "rawindex", "renameindex":
		return true
	}
	return false
}

// stripPHPComments removes //, /* ... */, and # comments while preserving strings and PHP 8 #[Attributes].
func stripPHPComments(line string, inBlock *bool) string {
	var b strings.Builder
	b.Grow(len(line))
	inSingle, inDouble := false, false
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
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			if c == '/' && i+1 < len(line) && line[i+1] == '/' {
				break
			}
			if c == '/' && i+1 < len(line) && line[i+1] == '*' {
				*inBlock = true
				i++
				continue
			}
			if c == '#' && (i+1 >= len(line) || line[i+1] != '[') {
				break
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// =========================================================================
// 9. COBOL (Copybooks .cpy & DATA DIVISION in .cbl / .cob)
// =========================================================================

var (
	cobolLevelDeclRegex = regexp.MustCompile(`(?i)^\s*(0?[1-9]|[1-4][0-9]|77)\s+([A-Z][A-Z0-9_-]*)\b(.*)$`)
	cobolPicClauseRegex = regexp.MustCompile(`(?i)\bPIC(?:TURE)?\s+(?:IS\s+)?([A-Z0-9()VXS.,+-]+)`)
	cobolDataDivRe      = regexp.MustCompile(`(?i)\bDATA\s+DIVISION\b`)
	cobolProcDivRe      = regexp.MustCompile(`(?i)\bPROCEDURE\s+DIVISION\b`)
	cobolFixedSeqDigits = regexp.MustCompile(`^[0-9]{6}$`)
)

func parseCOBOL(displayPath string, src []byte) []rawField {
	var out []rawField
	sc := newLargeScanner(src)
	lineNum := 0

	ext := strings.ToLower(filepath.Ext(displayPath))
	inDataDiv := ext == ".cpy"
	fileEntity := strings.TrimSuffix(filepath.Base(displayPath), filepath.Ext(displayPath))
	currentRecord := fileEntity
	recordIgnored := false

	// Multi-line PIC support (e.g. `05 WS-DATA-NASCIMENTO\n    PIC 9(08).`)
	pendingFieldName := ""
	pendingFieldEntity := ""
	pendingFieldLine := 0
	pendingFieldIgnored := false

	for sc.Scan() {
		lineNum++
		rawLine := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ignored := strings.Contains(rawLine, "lgpd-lint:ignore")

		// Fixed-format COBOL comment: cols 1-6 are 6 spaces or 6 digits, and col 7 is '*' or '/'
		isFixed := isFixedFormatCOBOLLine(rawLine)
		if isFixed && len(rawLine) >= 7 && (rawLine[6] == '*' || rawLine[6] == '/') {
			continue
		}
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "*>") {
			continue
		}

		code := rawLine
		if isFixed && len(code) >= 7 {
			code = code[6:]
			// Strip identification area beyond col 72 (66 bytes after cols 1-6) on UTF-8 rune boundary
			if len(code) > 66 {
				cut := 66
				for cut > 0 && !utf8.RuneStart(code[cut]) {
					cut--
				}
				code = code[:cut]
			}
		}
		// Strip free-format inline comments (*>)
		if idx := strings.Index(code, "*>"); idx >= 0 {
			code = code[:idx]
		}
		code = strings.TrimSpace(code)
		if code == "" {
			continue
		}

		if cobolProcDivRe.MatchString(code) {
			inDataDiv = false
			pendingFieldName = ""
			continue
		}
		if cobolDataDivRe.MatchString(code) {
			inDataDiv = true
			continue
		}
		if !inDataDiv {
			continue
		}

		// Check if this line continues a previous multi-line field declaration with PIC
		if lm := cobolLevelDeclRegex.FindStringSubmatch(code); lm != nil {
			pendingFieldName = "" // new level declaration supersedes any pending group item
			lvl := strings.TrimLeft(lm[1], "0")
			name := strings.TrimRight(lm[2], ".")
			rest := lm[3]

			if lvl == "1" {
				if !strings.EqualFold(name, "FILLER") {
					currentRecord = name
					recordIgnored = ignored
				}
				// Also support elementary 01 items with PIC (e.g. `01 WS-CPF PIC 9(11).`)
				if !recordIgnored && !strings.EqualFold(name, "FILLER") {
					if pm := cobolPicClauseRegex.FindStringSubmatch(rest); pm != nil {
						emitCOBOLField(fileEntity, name, pm[1], lineNum, &out)
					} else if !strings.HasSuffix(code, ".") {
						pendingFieldName = name
						pendingFieldEntity = fileEntity
						pendingFieldLine = lineNum
						pendingFieldIgnored = ignored
					}
				}
				continue
			}

			if lvl == "77" {
				// Independent 77-level item resets any previous 01 recordIgnored
				recordIgnored = false
				if !ignored && !strings.EqualFold(name, "FILLER") {
					if pm := cobolPicClauseRegex.FindStringSubmatch(rest); pm != nil {
						emitCOBOLField(fileEntity, name, pm[1], lineNum, &out)
					} else if !strings.HasSuffix(code, ".") {
						pendingFieldName = name
						pendingFieldEntity = fileEntity
						pendingFieldLine = lineNum
						pendingFieldIgnored = ignored
					}
				}
				continue
			}

			if recordIgnored || ignored || strings.EqualFold(name, "FILLER") {
				continue
			}

			if pm := cobolPicClauseRegex.FindStringSubmatch(rest); pm != nil {
				emitCOBOLField(currentRecord, name, pm[1], lineNum, &out)
			} else if !strings.HasSuffix(code, ".") {
				pendingFieldName = name
				pendingFieldEntity = currentRecord
				pendingFieldLine = lineNum
				pendingFieldIgnored = ignored
			}
			continue
		}

		// Continuation line for a multi-line COBOL field (`05 WS-DATA-NASCIMENTO\n PIC 9(08).`)
		if pendingFieldName != "" {
			if !pendingFieldIgnored && !ignored {
				if pm := cobolPicClauseRegex.FindStringSubmatch(code); pm != nil {
					emitCOBOLField(pendingFieldEntity, pendingFieldName, pm[1], pendingFieldLine, &out)
					pendingFieldName = ""
					continue
				}
			}
			if strings.HasSuffix(code, ".") {
				pendingFieldName = ""
			}
		}
	}
	return out
}

func emitCOBOLField(entity, fieldName, pic string, lineNum int, out *[]rawField) {
	picType := "PIC " + strings.TrimRight(pic, ".")
	altName := normalizeCOBOLFieldName(fieldName)
	*out = append(*out, rawField{
		source:    "cobol-copybook",
		entity:    entity,
		field:     fieldName,
		altField:  altName,
		fieldType: picType,
		line:      lineNum,
	})
}

// isFixedFormatCOBOLLine distinguishes fixed-format COBOL (cols 1-6 are 6 spaces or 6 digits,
// col 7 is a valid indicator) from free-format COBOL indented with 2-5 spaces (`   05 LK-CPF`).
func isFixedFormatCOBOLLine(line string) bool {
	if len(line) < 7 {
		return false
	}
	ind := line[6]
	if ind != ' ' && ind != '*' && ind != '/' && ind != '-' && ind != 'D' && ind != 'd' {
		return false
	}
	seq := line[:6]
	return seq == "      " || cobolFixedSeqDigits.MatchString(seq)
}

// normalizeCOBOLFieldName converts hyphenated COBOL field names (e.g. "WS-CLI-CPF", "PAC-DATA-NASCIMENTO")
// by replacing '-' with '_' and stripping common short 2-4 char record/section prefixes for classification,
// while protecting boolean/qualifier/non-PII guard tokens so anti-FP filters are never bypassed.
func normalizeCOBOLFieldName(name string) string {
	lower := strings.ToLower(strings.ReplaceAll(name, "-", "_"))
	parts := strings.Split(lower, "_")
	if len(parts) <= 1 {
		return lower
	}
	start := 0
	for start < len(parts)-1 && len(parts[start]) >= 2 && len(parts[start]) <= 4 {
		p := parts[start]
		if isProtectedCOBOLToken(p) {
			break
		}
		start++
		if start == 2 {
			break
		}
	}
	return strings.Join(parts[start:], "_")
}

func isProtectedCOBOLToken(p string) bool {
	switch p {
	case "cpf", "cnpj", "cnh", "cns", "pis", "nis", "nit", "rg", "cep", "pix", "iban",
		"nome", "name", "mail", "tel", "fone", "cel", "sexo", "raca", "cor", "cid", "mae", "pai",
		"data", "nasc", "pass", "card", "bank", "cont", "agen",
		// Anti-FP boolean / technical / cloud / crypto qualifier tokens:
		"is", "has", "can", "ssh", "tls", "ssl", "cert", "key", "file", "aws", "gcp", "dev",
		"app", "api", "cfg", "env", "err", "log", "msg", "url", "uri", "req", "res",
		"jwt", "sha", "md5", "crc", "hex", "bin", "num", "qtd", "qty", "cnt", "flg", "ind":
		return true
	}
	return false
}

// =========================================================================
// Shared helpers for Java / Kotlin / C#
// =========================================================================

// cutRecordParamSegment scans a record/constructor parameter segment using balanced parens
// outside strings, stopping only at the unmatched closing ')' that terminates the parameter list.
func cutRecordParamSegment(segment string, depth *int) (string, bool) {
	inSingle, inDouble := false, false
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if c == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble {
			if c == '(' {
				*depth++
			} else if c == ')' {
				*depth--
				if *depth <= 0 {
					return segment[:i], true
				}
			}
		}
	}
	return segment, false
}

func countParensOutsideStrings(line string) int {
	delta := 0
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble {
			if c == '(' {
				delta++
			} else if c == ')' {
				delta--
			}
		}
	}
	return delta
}

func splitTopLevelCommas(s string) []string {
	var parts []string
	start := 0
	angle, paren, bracket := 0, 0, 0
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && inStr {
			i++
			continue
		}
		if c == '"' {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		switch c {
		case '<':
			angle++
		case '>':
			if angle > 0 {
				angle--
			}
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		case ',':
			if angle == 0 && paren == 0 && bracket == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	if start < len(s) {
		parts = append(parts, s[start:])
	}
	return parts
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// stripCStyleComments removes // and /* ... */ comments while preserving quoted strings.
func stripCStyleComments(line string, inBlock *bool) string {
	var b strings.Builder
	b.Grow(len(line))
	inSingle, inDouble := false, false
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
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			if c == '/' && i+1 < len(line) && line[i+1] == '/' {
				break
			}
			if c == '/' && i+1 < len(line) && line[i+1] == '*' {
				*inBlock = true
				i++
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// countBracesOutsideStrings returns net '{' minus '}' outside single/double-quoted strings.
func countBracesOutsideStrings(line string) int {
	delta := 0
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble {
			if c == '{' {
				delta++
			} else if c == '}' {
				delta--
			}
		}
	}
	return delta
}
