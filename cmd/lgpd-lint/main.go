package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
)

var version = "1.5.1"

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
	case "inventory":
		return runInventory(args[1:], stdout, stderr)
	case "mask":
		return runMask(args[1:], stdout, stderr)
	case "seal":
		return runSeal(args[1:], stdin, stdout, stderr)
	case "unseal":
		return runUnseal(args[1:], stdin, stdout, stderr)
	case "mcp":
		return runMCP(args[1:], stdin, stdout, stderr)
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
	danglingValueFlag := false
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
				if !boolFlags[name] {
					if i+1 < len(args) {
						i++
						flags = append(flags, args[i])
					} else {
						danglingValueFlag = true
					}
				}
			}
		} else {
			positional = append(positional, arg)
		}
	}
	// If a value flag was missing its argument, do NOT append positional args after it
	// (otherwise flag.Parse would consume a preceding positional file as the flag's value,
	// e.g. "lgpd-lint scan data.csv --out" overwriting data.csv).
	if danglingValueFlag {
		return flags
	}
	if len(positional) > 0 {
		return append(append(flags, "--"), positional...)
	}
	return flags
}

func parseFlagSet(fs *flag.FlagSet, args []string, extraBoolFlags ...map[string]bool) int {
	boolFlags := map[string]bool{"h": true, "help": true}
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})
	for _, m := range extraBoolFlags {
		for k, v := range m {
			if v {
				boolFlags[k] = true
			}
		}
	}
	reordered := reorderFlags(args, boolFlags)
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	return -1 // continue execution
}

func runRules(stdout io.Writer) int {
	fmt.Fprintln(stdout, "Regras embutidas do lgpd-lint:")
	for _, r := range detector.Rules {
		fmt.Fprintf(stdout, "  %-8s [%-8s] %-38s %s (%s)\n", r.ID, strings.ToUpper(string(r.Severity)), r.Name, r.Description, r.Article)
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `lgpd-lint v%s — Scanner LGPD, mapa ROPA/DPO, anonimizador e cofre .env (100%% offline)

Uso:
  lgpd-lint scan      [flags] [caminho]   Escaneia código, CSV, JSON, SQL, logs e certs (LGPD001–LGPD016)
  lgpd-lint inventory [flags] [caminho]   Gera mapa de dados pessoais ROPA (Art. 37) e triagem RIPD (Art. 38)
  lgpd-lint mask      [flags] <arquivo>   Mascara PII brasileiro e tokens em CSV, JSON, SQL e logs
  lgpd-lint seal      [flags] <.env>      Criptografa variáveis .env com AES-256-GCM (v2 AAD)
  lgpd-lint unseal    [flags] <.env>      Descriptografa variáveis .env
  lgpd-lint mcp                           Inicia servidor MCP (JSON-RPC 2.0 via stdio) para agentes de IA
  lgpd-lint rules                         Lista todas as 16 regras de detecção
  lgpd-lint version                       Exibe a versão

Exemplos:
  lgpd-lint scan .
  lgpd-lint scan . --staged --fail-on high
  lgpd-lint scan . --diff origin/main --baseline .lgpd-baseline.json
  lgpd-lint inventory . --format markdown --out ROPA.md
  lgpd-lint mask clientes.csv --out clientes_safe.csv
  lgpd-lint seal .env --keys DB_PASS,API_KEY --out .env.sealed
`, version)
}
