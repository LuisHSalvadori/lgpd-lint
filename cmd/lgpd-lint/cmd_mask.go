package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/LuisHSalvadori/lgpd-lint/internal/mask"
)

func runMask(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mask", flag.ContinueOnError)
	fs.SetOutput(stderr)

	outFile := fs.String("out", "", "Arquivo de saída (se omitido, imprime no stdout)")
	inPlace := fs.Bool("in-place", false, "Sobrescreve o arquivo original com os dados mascarados")

	if rc := parseFlagSet(fs, args, map[string]bool{"in-place": true, "h": true, "help": true}); rc >= 0 {
		return rc
	}
	if *outFile != "" && *inPlace {
		fmt.Fprintln(stderr, "Erro: não é possível usar --out e --in-place ao mesmo tempo")
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "Uso: lgpd-lint mask [--out arquivo | --in-place] <arquivo>")
		return 2
	}

	inputPath := fs.Arg(0)
	raw, err := readRegularFile(inputPath, maxCLIFileBytes)
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao ler %q: %v\n", inputPath, err)
		return 2
	}

	masked, stats := mask.Text(string(raw))

	dest := *outFile
	if *inPlace {
		dest = inputPath
	}

	summary := fmt.Sprintf("OK: %d dado(s) mascarado(s) (CPF=%d CNPJ=%d CNH=%d CNS=%d PIS=%d Titulo=%d Banco=%d Cartão=%d Email=%d Tel=%d Pix=%d Token=%d)",
		stats.Total(), stats.CPFs, stats.CNPJs, stats.CNHs, stats.CNS, stats.PIS, stats.Voters, stats.Banks, stats.Cards, stats.Emails, stats.Phones, stats.Pix, stats.Secrets)

	if dest != "" {
		if err := atomicWriteFile(dest, []byte(masked), 0o600); err != nil {
			fmt.Fprintf(stderr, "Erro ao salvar %q: %v\n", dest, err)
			return 2
		}
		fmt.Fprintf(stdout, "%s -> %s\n", summary, dest)
		return 0
	}

	fmt.Fprint(stdout, masked)
	fmt.Fprintln(stderr, summary)
	return 0
}
