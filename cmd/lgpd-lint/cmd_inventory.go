package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/inventory"
)

func runInventory(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "markdown", "Formato de saída: markdown, json, csv")
	outFile := fs.String("out", "", "Caminho opcional para salvar o inventário ROPA/RIPD")
	includeTests := fs.Bool("include-tests", false, "Inclui arquivos de teste (*_test.go, *.spec.ts, test_*.py, *Test.java/*Test.cs/*Test.php)")
	minRisk := fs.String("min-risk", "baixo", "Risco RCIS mínimo incluído: baixo, medio, alto, critico")

	if rc := parseFlagSet(fs, args, map[string]bool{"include-tests": true, "h": true, "help": true}); rc >= 0 {
		return rc
	}

	fmtLower := strings.ToLower(strings.TrimSpace(*format))
	if fmtLower != "markdown" && fmtLower != "md" && fmtLower != "json" && fmtLower != "csv" {
		fmt.Fprintf(stderr, "Erro: formato inválido %q (use markdown, json ou csv)\n", *format)
		return 2
	}

	parsedRisk, ok := inventory.ParseRisk(*minRisk)
	if !ok {
		fmt.Fprintf(stderr, "Erro: --min-risk inválido: %q (use baixo, medio, alto ou critico)\n", *minRisk)
		return 2
	}

	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "Erro: o comando inventory aceita apenas um caminho alvo por vez")
		return 2
	}
	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}

	rep, err := inventory.Scan(target, inventory.Options{
		IncludeTests: *includeTests,
		MinRisk:      parsedRisk,
	})
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao gerar inventário de %q: %v\n", target, err)
		return 2
	}

	var buf bytes.Buffer
	switch fmtLower {
	case "markdown", "md":
		err = inventory.FormatMarkdown(&buf, rep)
	case "json":
		err = inventory.FormatJSON(&buf, rep)
	case "csv":
		err = inventory.FormatCSV(&buf, rep)
	}
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao formatar inventário: %v\n", err)
		return 2
	}

	if *outFile != "" {
		if err := atomicWriteFile(*outFile, buf.Bytes(), 0o644); err != nil {
			fmt.Fprintf(stderr, "Erro ao salvar inventário %q: %v\n", *outFile, err)
			return 2
		}
		fmt.Fprintf(stdout, "OK: inventário ROPA gerado (%d entidade(s), %d campo(s), %d operador(es)/tracker(s)) -> %s\n",
			rep.Summary.EntitiesCount, rep.Summary.FieldsCount, rep.Summary.TrackersCount, *outFile)
		return 0
	}

	if _, err := io.Copy(stdout, &buf); err != nil {
		fmt.Fprintf(stderr, "Erro ao escrever saída: %v\n", err)
		return 2
	}
	return 0
}
