package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/baseline"
	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
	"github.com/LuisHSalvadori/lgpd-lint/internal/report"
	"github.com/LuisHSalvadori/lgpd-lint/internal/scanner"
)

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "text", "Formato de saída: text, json, sarif")
	outFile := fs.String("out", "", "Caminho opcional para salvar o relatório em arquivo")
	minSev := fs.String("min-severity", "low", "Severidade mínima reportada: low, medium, high, critical")
	failOn := fs.String("fail-on", "high", "Severidade mínima para retornar exit code 1 (none para nunca falhar)")
	noLogs := fs.Bool("no-logs", false, "Desativa a detecção de logs com variáveis sensíveis (LGPD006)")
	noSinks := fs.Bool("no-sinks", false, "Desativa a detecção de envio de PII para SDKs de IA/observabilidade (LGPD016)")
	staged := fs.Bool("staged", false, "Escaneia apenas arquivos staged no Git (ideal para pre-commit)")
	diffRef := fs.String("diff", "", "Escaneia apenas arquivos alterados em relação à referência Git (ex: origin/main)")
	baselineFile := fs.String("baseline", "", "Ignora achados legados presentes no arquivo de baseline SHA-256")
	writeBaseline := fs.String("write-baseline", "", "Gera um arquivo .lgpd-baseline.json com hashes SHA-256 (sem PII bruto)")

	boolFlags := map[string]bool{"no-logs": true, "no-sinks": true, "staged": true, "h": true, "help": true}
	if rc := parseFlagSet(fs, args, boolFlags); rc >= 0 {
		return rc
	}

	// Validate all flags up front before scanning or writing files
	if *staged && *diffRef != "" {
		fmt.Fprintln(stderr, "Erro: não é possível usar --staged e --diff ao mesmo tempo")
		return 2
	}
	if *writeBaseline != "" && (*staged || *diffRef != "") {
		fmt.Fprintln(stderr, "Erro: --write-baseline requer um scan completo (não combine com --staged ou --diff)")
		return 2
	}

	parsedMin, ok := detector.ParseSeverity(*minSev)
	if !ok {
		fmt.Fprintf(stderr, "Erro: --min-severity inválido: %q\n", *minSev)
		return 2
	}

	fmtLower := strings.ToLower(strings.TrimSpace(*format))
	if fmtLower != "text" && fmtLower != "json" && fmtLower != "sarif" {
		fmt.Fprintf(stderr, "Erro: formato inválido %q (use text, json ou sarif)\n", *format)
		return 2
	}

	failRank := 0
	if !strings.EqualFold(*failOn, "none") {
		failSev, ok := detector.ParseSeverity(*failOn)
		if !ok {
			fmt.Fprintf(stderr, "Erro: --fail-on inválido: %q\n", *failOn)
			return 2
		}
		failRank = detector.SeverityRank(failSev)
	}

	var loadedBaseline baseline.File
	if *baselineFile != "" {
		b, err := baseline.Load(*baselineFile)
		if err != nil {
			fmt.Fprintf(stderr, "Erro ao carregar baseline %q: %v\n", *baselineFile, err)
			return 2
		}
		loadedBaseline = b
	}

	targets := []string{"."}
	if fs.NArg() > 0 {
		targets = fs.Args()
	}

	opts := detector.Options{
		MinSeverity:  parsedMin,
		IncludeLogs:  !*noLogs,
		IncludeSinks: !*noSinks,
	}

	res := scanner.Result{Findings: []detector.Finding{}}
	for _, target := range targets {
		var part scanner.Result
		var err error
		if *staged || *diffRef != "" {
			if *staged {
				part, err = scanner.ScanStaged(target, opts)
				if err != nil {
					fmt.Fprintf(stderr, "Erro Git: %v\n", err)
					return 2
				}
			} else {
				baseDir, relPaths, gitErr := scanner.GitChangedFiles(target, false, *diffRef)
				if gitErr != nil {
					fmt.Fprintf(stderr, "Erro Git: %v\n", gitErr)
					return 2
				}
				part, err = scanner.ScanFiles(baseDir, relPaths, opts)
			}
			// Preserve relative directory prefix (matching ScanPath) so --baseline fingerprints match
			cleanTarget := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(target), `\`, "/"), "./")
			cleanTarget = strings.TrimSuffix(cleanTarget, "/")
			prefix := cleanTarget
			if fi, statErr := os.Lstat(target); statErr == nil && !fi.IsDir() {
				if idx := strings.LastIndexByte(cleanTarget, '/'); idx > 0 {
					prefix = cleanTarget[:idx]
				} else {
					prefix = ""
				}
			}
			if prefix != "" && prefix != "." && !strings.HasPrefix(prefix, "/") && !strings.Contains(prefix, ":") {
				for i := range part.Findings {
					if !strings.HasPrefix(part.Findings[i].File, prefix+"/") && part.Findings[i].File != prefix {
						part.Findings[i].File = prefix + "/" + part.Findings[i].File
					}
				}
			}
		} else {
			part, err = scanner.ScanPath(target, opts)
		}
		if err != nil {
			fmt.Fprintf(stderr, "Erro ao escanear %q: %v\n", target, err)
			return 2
		}
		res.FilesScanned += part.FilesScanned
		res.Findings = append(res.Findings, part.Findings...)
	}

	if *writeBaseline != "" {
		bf := baseline.Build(res.Findings)
		data, err := baseline.Marshal(bf)
		if err != nil {
			fmt.Fprintf(stderr, "Erro ao serializar baseline: %v\n", err)
			return 2
		}
		if err := atomicWriteFile(*writeBaseline, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "Erro ao salvar baseline %q: %v\n", *writeBaseline, err)
			return 2
		}
		fmt.Fprintf(stdout, "OK: baseline salvo com %d fingerprint(s) SHA-256 (zero PII bruto) -> %s\n", bf.Total, *writeBaseline)
		return 0
	}

	if *baselineFile != "" {
		filtered, silenced := baseline.Filter(res.Findings, loadedBaseline)
		res.Findings = filtered
		if silenced > 0 {
			fmt.Fprintf(stderr, "Info: %d achado(s) legado(s) silenciado(s) pelo baseline %s.\n", silenced, *baselineFile)
		}
	}

	var buf bytes.Buffer
	var err error
	switch fmtLower {
	case "text":
		err = report.FormatText(&buf, res)
	case "json":
		err = report.FormatJSON(&buf, res)
	case "sarif":
		err = report.FormatSARIF(&buf, version, res)
	}
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao gerar relatório: %v\n", err)
		return 2
	}

	if *outFile != "" {
		// Use 0o644 for redacted scan reports (SARIF/JSON/text) so CI runners outside Docker root can read them.
		if err := atomicWriteFile(*outFile, buf.Bytes(), 0o644); err != nil {
			fmt.Fprintf(stderr, "Erro ao salvar relatório %q: %v\n", *outFile, err)
			return 2
		}
	} else {
		if _, err := io.Copy(stdout, &buf); err != nil {
			fmt.Fprintf(stderr, "Erro ao escrever saída: %v\n", err)
			return 2
		}
	}

	if failRank > 0 {
		for _, f := range res.Findings {
			if detector.SeverityRank(f.Severity) >= failRank {
				return 1
			}
		}
	}
	return 0
}
