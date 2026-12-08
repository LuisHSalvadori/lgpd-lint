package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/LuisHSalvadori/lgpd-lint/internal/mcp"
)

func runMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	rootDir := fs.String("root", "", "Diretório raiz permitido para leitura nas ferramentas MCP (padrão: diretório atual)")

	if rc := parseFlagSet(fs, args); rc >= 0 {
		return rc
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "Erro: o comando mcp não aceita argumentos posicionais (usa stdio JSON-RPC 2.0)")
		return 2
	}

	srv := &mcp.Server{
		Version: version,
		RootDir: *rootDir,
	}
	if err := srv.Serve(stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "Erro no servidor MCP: %v\n", err)
		return 2
	}
	return 0
}
