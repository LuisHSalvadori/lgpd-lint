package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/seal"
)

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
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Uso: lgpd-lint seal [--keys VAR1,VAR2] [--passphrase-stdin] [--out .env.enc] <.env>")
		return 2
	}
	if *passFlag != "" && *passStdin {
		fmt.Fprintln(stderr, "Erro: não é possível usar --passphrase e --passphrase-stdin ao mesmo tempo")
		return 2
	}

	pass, err := resolvePassphrase(*passFlag, *passStdin, stdin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "Erro: %v\n", err)
		return 2
	}

	inputPath := fs.Arg(0)
	raw, err := readRegularFile(inputPath, maxCLIFileBytes)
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
		fmt.Fprintf(stderr, "Aviso: nenhuma variável elegível encontrada para criptografar em %s.\n", inputPath)
		if *outFile != "" {
			if err := atomicWriteFile(*outFile, []byte(sealed), 0o600); err != nil {
				fmt.Fprintf(stderr, "Erro ao salvar %q: %v\n", *outFile, err)
				return 2
			}
		}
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
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Uso: lgpd-lint unseal [--passphrase-stdin] [--out .env] <.env.enc>")
		return 2
	}
	if *passFlag != "" && *passStdin {
		fmt.Fprintln(stderr, "Erro: não é possível usar --passphrase e --passphrase-stdin ao mesmo tempo")
		return 2
	}

	pass, err := resolvePassphrase(*passFlag, *passStdin, stdin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "Erro: %v\n", err)
		return 2
	}

	inputPath := fs.Arg(0)
	raw, err := readRegularFile(inputPath, maxCLIFileBytes)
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
		fmt.Fprintf(stderr, "Aviso: nenhuma variável criptografada encontrada em %s.\n", inputPath)
		if *outFile != "" {
			if err := atomicWriteFile(*outFile, []byte(unsealed), 0o600); err != nil {
				fmt.Fprintf(stderr, "Erro ao salvar %q: %v\n", *outFile, err)
				return 2
			}
		}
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
