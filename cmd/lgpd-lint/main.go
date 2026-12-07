package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
	"github.com/LuisHSalvadori/lgpd-lint/internal/mask"
	"github.com/LuisHSalvadori/lgpd-lint/internal/report"
	"github.com/LuisHSalvadori/lgpd-lint/internal/scanner"
	"github.com/LuisHSalvadori/lgpd-lint/internal/seal"
)

const version = "0.3.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "mask":
		return runMask(args[1:], stdout, stderr)
	case "seal":
		return runSeal(args[1:], stdin, stdout, stderr)
	case "unseal":
		return runUnseal(args[1:], stdin, stdout, stderr)
	case "rules":
		return runRules(stdout)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "lgpd-lint v%s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "Erro: comando desconhecido %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

// reorderFlags moves flags before positional arguments so invocations like
// "lgpd-lint scan . --format json" work naturally, while preserving "--"
// so positional arguments starting with "-" cannot inject flags.
func reorderFlags(args []string, boolFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if !boolFlags[name] && i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
		} else {
			positional = append(positional, arg)
		}
	}
	if len(positional) > 0 {
		return append(append(flags, "--"), positional...)
	}
	return flags
}

func parseFlagSet(fs *flag.FlagSet, args []string, boolFlags map[string]bool) int {
	reordered := reorderFlags(args, boolFlags)
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	return -1 // continue execution
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "text", "Formato de saída: text, json, sarif")
	outFile := fs.String("out", "", "Caminho opcional para salvar o relatório em arquivo")
	minSev := fs.String("min-severity", "low", "Severidade mínima reportada: low, medium, high, critical")
	failOn := fs.String("fail-on", "high", "Severidade mínima para retornar exit code 1 (none para nunca falhar)")
	noLogs := fs.Bool("no-logs", false, "Desativa a detecção de logs com variáveis sensíveis (LGPD006)")

	if rc := parseFlagSet(fs, args, map[string]bool{"no-logs": true, "h": true, "help": true}); rc >= 0 {
		return rc
	}

	// Validate all flags up front before scanning or creating any output file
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

	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	opts := detector.Options{
		MinSeverity: parsedMin,
		IncludeLogs: !*noLogs,
	}

	res, err := scanner.ScanPath(target, opts)
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao escanear %q: %v\n", target, err)
		return 2
	}

	var out io.Writer = stdout
	if *outFile != "" {
		f, err := os.OpenFile(*outFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "Erro ao criar arquivo de saída %q: %v\n", *outFile, err)
			return 2
		}
		defer f.Close()
		out = f
	}

	switch fmtLower {
	case "text":
		err = report.FormatText(out, res)
	case "json":
		err = report.FormatJSON(out, res)
	case "sarif":
		err = report.FormatSARIF(out, version, res)
	}
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao gerar relatório: %v\n", err)
		return 2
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
	raw, err := os.ReadFile(inputPath)
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao ler %q: %v\n", inputPath, err)
		return 2
	}

	masked, stats := mask.Text(string(raw))

	dest := *outFile
	if *inPlace {
		dest = inputPath
	}

	summary := fmt.Sprintf("OK: %d dado(s) mascarado(s) (CPF=%d CNPJ=%d CNH=%d Cartão=%d Email=%d Tel=%d Pix=%d Token=%d)",
		stats.Total(), stats.CPFs, stats.CNPJs, stats.CNHs, stats.Cards, stats.Emails, stats.Phones, stats.Pix, stats.Secrets)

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

func runSeal(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	fs.SetOutput(stderr)

	keysFlag := fs.String("keys", "", "Lista separada por vírgula de variáveis para criptografar (vazio = todas)")
	passFlag := fs.String("passphrase", "", "Senha mestre (evite em shell; prefira LGPD_LINT_KEY, --passphrase-stdin ou prompt interativo)")
	passStdin := fs.Bool("passphrase-stdin", false, "Lê a senha mestre da entrada padrão (stdin)")
	outFile := fs.String("out", "", "Arquivo de saída (se omitido, sobrescreve o arquivo de entrada)")

	if rc := parseFlagSet(fs, args, map[string]bool{"passphrase-stdin": true, "h": true, "help": true}); rc >= 0 {
		return rc
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "Uso: lgpd-lint seal [--keys VAR1,VAR2] [--passphrase-stdin] [--out .env.enc] <.env>")
		return 2
	}

	pass, err := resolvePassphrase(*passFlag, *passStdin, stdin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "Erro: %v\n", err)
		return 2
	}

	inputPath := fs.Arg(0)
	raw, err := os.ReadFile(inputPath)
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao ler %q: %v\n", inputPath, err)
		return 2
	}

	targetKeys := parseKeys(*keysFlag)
	sealed, count, err := seal.SealEnv(string(raw), pass, targetKeys)
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao criptografar: %v\n", err)
		return 2
	}
	if count == 0 {
		fmt.Fprintf(stdout, "Aviso: nenhuma variável elegível encontrada para criptografar em %s.\n", inputPath)
		return 0
	}

	dest := *outFile
	if dest == "" {
		dest = inputPath
	}
	if err := atomicWriteFile(dest, []byte(sealed), 0o600); err != nil {
		fmt.Fprintf(stderr, "Erro ao salvar %q: %v\n", dest, err)
		return 2
	}

	fmt.Fprintf(stdout, "OK: %d variável(is) criptografada(s) com AES-256-GCM (v2 AAD) -> %s\n", count, dest)
	return 0
}

func runUnseal(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("unseal", flag.ContinueOnError)
	fs.SetOutput(stderr)

	passFlag := fs.String("passphrase", "", "Senha mestre (evite em shell; prefira LGPD_LINT_KEY, --passphrase-stdin ou prompt interativo)")
	passStdin := fs.Bool("passphrase-stdin", false, "Lê a senha mestre da entrada padrão (stdin)")
	outFile := fs.String("out", "", "Arquivo de saída (se omitido, sobrescreve o arquivo de entrada)")

	if rc := parseFlagSet(fs, args, map[string]bool{"passphrase-stdin": true, "h": true, "help": true}); rc >= 0 {
		return rc
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "Uso: lgpd-lint unseal [--passphrase-stdin] [--out .env] <.env.enc>")
		return 2
	}

	pass, err := resolvePassphrase(*passFlag, *passStdin, stdin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "Erro: %v\n", err)
		return 2
	}

	inputPath := fs.Arg(0)
	raw, err := os.ReadFile(inputPath)
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao ler %q: %v\n", inputPath, err)
		return 2
	}

	unsealed, count, err := seal.UnsealEnv(string(raw), pass)
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao descriptografar: %v\n", err)
		return 2
	}
	if count == 0 {
		fmt.Fprintf(stdout, "Aviso: nenhuma variável criptografada encontrada em %s.\n", inputPath)
		return 0
	}

	dest := *outFile
	if dest == "" {
		dest = inputPath
	}
	if err := atomicWriteFile(dest, []byte(unsealed), 0o600); err != nil {
		fmt.Fprintf(stderr, "Erro ao salvar %q: %v\n", dest, err)
		return 2
	}

	fmt.Fprintf(stdout, "OK: %d variável(is) descriptografada(s) -> %s\n", count, dest)
	return 0
}

// atomicWriteFile writes data to a temporary file in the destination directory
// with restrictive permissions, syncs it, and atomically renames it into place.
// Refuses to overwrite symlinks.
func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(dest); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("recusado: destino %q é um symlink", dest)
		}
	}

	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".lgpd-lint-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, perm)

	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func runRules(stdout io.Writer) int {
	fmt.Fprintln(stdout, "Regras embutidas do lgpd-lint:")
	for _, r := range detector.Rules {
		fmt.Fprintf(stdout, "  %-8s [%-8s] %-30s %s (%s)\n", r.ID, strings.ToUpper(string(r.Severity)), r.Name, r.Description, r.Article)
	}
	return 0
}

func resolvePassphrase(flagVal string, fromStdin bool, stdin io.Reader, stderr io.Writer) (string, error) {
	if flagVal != "" {
		fmt.Fprintln(stderr, "Aviso de segurança: --passphrase fica visível no histórico do shell e na lista de processos. Prefira LGPD_LINT_KEY, --passphrase-stdin ou o prompt interativo oculto.")
		return flagVal, nil
	}
	if fromStdin {
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", fmt.Errorf("falha ao ler senha do stdin: %w", err)
		}
		pass := strings.TrimRight(line, "\r\n")
		if pass == "" {
			return "", fmt.Errorf("nenhuma senha recebida via stdin")
		}
		return pass, nil
	}
	if env := os.Getenv("LGPD_LINT_KEY"); env != "" {
		return env, nil
	}
	pass, err := readHiddenPassphrase("Senha mestre: ", stderr)
	if err != nil {
		return "", fmt.Errorf("informe a senha via LGPD_LINT_KEY, --passphrase-stdin ou terminal interativo (%v)", err)
	}
	if pass == "" {
		return "", fmt.Errorf("senha mestre não pode ser vazia")
	}
	return pass, nil
}

func parseKeys(raw string) map[string]bool {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	m := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		k := strings.TrimSpace(part)
		if k != "" {
			m[k] = true
		}
	}
	return m
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `lgpd-lint v%s — Scanner, anonimizador e cofre .env focado em LGPD (100%% offline)

Uso:
  lgpd-lint scan   [flags] [caminho]   Escaneia código, CSV, JSON, SQL e logs em busca de riscos LGPD
  lgpd-lint mask   [flags] <arquivo>   Mascara PII brasileiro (CPF, CNPJ, CNH, cartão, e-mail, tel, Pix, tokens)
  lgpd-lint seal   [flags] <.env>      Criptografa valores de variáveis .env com AES-256-GCM (v2 AAD)
  lgpd-lint unseal [flags] <.env>      Descriptografa valores de variáveis .env
  lgpd-lint rules                      Lista todas as regras de detecção
  lgpd-lint version                    Exibe a versão

Exemplos:
  lgpd-lint scan .
  lgpd-lint scan . --format sarif --out lgpd.sarif --fail-on high
  lgpd-lint mask clientes.csv --out clientes_safe.csv
  lgpd-lint seal .env --keys DB_PASS,API_KEY   (abre prompt interativo oculto)
  echo "minha-senha" | lgpd-lint seal .env --passphrase-stdin --out .env.sealed
`, version)
}
