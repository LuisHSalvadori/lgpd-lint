package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPHandshakeToolsListAndErrors(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"unknown/method"}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	srv := &Server{Version: "1.4.0"}
	if err := srv.Serve(strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 5 responses expected (notifications/initialized must NOT emit a response)
	if len(lines) != 5 {
		t.Fatalf("expected 5 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}

	var initResp rpcResponse
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("invalid init response: %v", err)
	}
	if initResp.Error != nil {
		t.Fatalf("unexpected init error: %+v", initResp.Error)
	}

	var listResp struct {
		Result struct {
			Tools []toolDefinition `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &listResp); err != nil {
		t.Fatalf("invalid tools/list response: %v", err)
	}
	if len(listResp.Result.Tools) != 4 {
		t.Fatalf("expected 4 MCP tools, got %d", len(listResp.Result.Tools))
	}

	var unknownResp rpcResponse
	_ = json.Unmarshal([]byte(lines[3]), &unknownResp)
	if unknownResp.Error == nil || unknownResp.Error.Code != -32601 {
		t.Fatalf("expected -32601 method not found, got %+v", unknownResp.Error)
	}

	var parseErrResp rpcResponse
	_ = json.Unmarshal([]byte(lines[4]), &parseErrResp)
	if parseErrResp.Error == nil || parseErrResp.Error.Code != -32700 {
		t.Fatalf("expected -32700 parse error, got %+v", parseErrResp.Error)
	}
}

func TestMCPToolCallsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	sampleFile := filepath.Join(dir, "leak.ts")
	sampleContent := `
export interface Paciente {
  cpf: string;
  prontuario: string;
}
const raw = "529.982.247-25";
const ga = "https://www.googletagmanager.com/gtag/js?id=G-ABC1234567";
`
	if err := os.WriteFile(sampleFile, []byte(sampleContent), 0o600); err != nil {
		t.Fatal(err)
	}

	scanReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "lgpd_scan",
			"arguments": map[string]any{
				"path": dir,
			},
		},
	})
	invReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "lgpd_inventory",
			"arguments": map[string]any{
				"path":   dir,
				"format": "markdown",
			},
		},
	})
	maskReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      12,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "lgpd_mask_text",
			"arguments": map[string]any{
				"text": "CPF 529.982.247-25 e contato@cliente.com.br",
			},
		},
	})
	rulesReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      13,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "lgpd_rules",
			"arguments": map[string]any{},
		},
	})
	badToolReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      14,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "nonexistent_tool",
			"arguments": map[string]any{},
		},
	})

	stream := string(scanReq) + "\n" + string(invReq) + "\n" + string(maskReq) + "\n" + string(rulesReq) + "\n" + string(badToolReq) + "\n"
	var out bytes.Buffer
	srv := &Server{Version: "1.4.0"}
	if err := srv.Serve(strings.NewReader(stream), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d", len(lines))
	}

	// 1. lgpd_scan must detect CPF and redact it (never output raw 529.982.247-25)
	if !strings.Contains(lines[0], "LGPD001") {
		t.Errorf("expected LGPD001 in lgpd_scan output, got: %s", lines[0])
	}
	if strings.Contains(lines[0], "529.982.247-25") {
		t.Errorf("lgpd_scan leaked raw CPF in MCP response: %s", lines[0])
	}

	// 2. lgpd_inventory must detect Paciente + Google Analytics
	if !strings.Contains(lines[1], "Paciente") || !strings.Contains(lines[1], "Google Analytics") {
		t.Errorf("expected Paciente and Google Analytics in lgpd_inventory output, got: %s", lines[1])
	}

	// 3. lgpd_mask_text must redact both CPF and email
	if strings.Contains(lines[2], "529.982.247-25") || strings.Contains(lines[2], "contato@cliente.com.br") {
		t.Errorf("lgpd_mask_text failed to redact PII: %s", lines[2])
	}

	// 4. lgpd_rules must list LGPD001 and LGPD016
	if !strings.Contains(lines[3], "LGPD001") || !strings.Contains(lines[3], "LGPD016") {
		t.Errorf("expected LGPD001 and LGPD016 in lgpd_rules output, got: %s", lines[3])
	}

	// 5. unknown tool must set isError: true
	if !strings.Contains(lines[4], `"isError":true`) {
		t.Errorf("expected isError:true for unknown tool, got: %s", lines[4])
	}
}
