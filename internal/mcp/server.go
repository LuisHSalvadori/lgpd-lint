package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/baseline"
	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
	"github.com/LuisHSalvadori/lgpd-lint/internal/inventory"
	"github.com/LuisHSalvadori/lgpd-lint/internal/mask"
	"github.com/LuisHSalvadori/lgpd-lint/internal/scanner"
)

const (
	protocolVersion    = "2024-11-05"
	maxMCPMessageBytes = 4 * 1024 * 1024 // 4 MB safety cap per JSON-RPC message
	maxMCPFindings     = 500             // cap findings per response to keep MCP payloads bounded
)

// Server implements a pure-stdlib Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
// All exposed tools are non-destructive / read-only on disk to prevent unintended file overwrites.
type Server struct {
	Version string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type callToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callToolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Serve reads newline-delimited JSON-RPC 2.0 requests from in and writes responses to out.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), maxMCPMessageBytes)

	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}

		if line[0] != '{' {
			// Distinguish invalid JSON (-32700) from valid non-object JSON (-32600)
			var probe any
			var errResp rpcResponse
			if err := json.Unmarshal(line, &probe); err != nil {
				errResp = rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &rpcError{Code: -32700, Message: "parse error: invalid JSON"},
				}
			} else {
				errResp = rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &rpcError{Code: -32600, Message: "invalid request: expected JSON-RPC object"},
				}
			}
			if err := enc.Encode(errResp); err != nil {
				return err
			}
			continue
		}

		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if wErr := enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: invalid JSON"},
			}); wErr != nil {
				return wErr
			}
			continue
		}

		// JSON-RPC notifications have no id and must not receive a response.
		isNotification := len(bytes.TrimSpace(req.ID)) == 0
		resp := s.handleRequest(req)
		if isNotification || resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}

	return sc.Err()
}

func (s *Server) handleRequest(req rpcRequest) *rpcResponse {
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(req.ID),
			Error:   &rpcError{Code: -32600, Message: "invalid request: expected jsonrpc 2.0 and non-empty method"},
		}
	}

	switch req.Method {
	case "initialize":
		ver := s.Version
		if ver == "" {
			ver = "dev"
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(req.ID),
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "lgpd-lint",
					"version": ver,
				},
			},
		}

	case "notifications/initialized", "notifications/cancelled":
		return nil

	case "ping":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(req.ID),
			Result:  map[string]any{},
		}

	case "resources/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(req.ID),
			Result:  map[string]any{"resources": []any{}},
		}

	case "prompts/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(req.ID),
			Result:  map[string]any{"prompts": []any{}},
		}

	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(req.ID),
			Result: map[string]any{
				"tools": toolDefinitions(),
			},
		}

	case "tools/call":
		var p callToolParams
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      normalizeID(req.ID),
				Error:   &rpcError{Code: -32602, Message: "invalid params: expected {name, arguments}"},
			}
		}
		res := s.callTool(p.Name, p.Arguments)
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(req.ID),
			Result:  res,
		}

	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(req.ID),
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func normalizeID(id json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	return trimmed
}

func toolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "lgpd_scan",
			Description: "Scan a local file or directory 100% offline for Brazilian LGPD/PII leaks, payment/messaging API tokens, PEM/ICP-Brasil A1 certificates, sensitive logs, and AI/telemetry PII sinks (LGPD001-LGPD016). Returns redacted JSON findings.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "File or directory path to scan (defaults to '.').",
					},
					"min_severity": map[string]any{
						"type":        "string",
						"enum":        []string{"low", "medium", "high", "critical"},
						"description": "Minimum severity to include (default: low).",
					},
					"no_logs": map[string]any{
						"type":        "boolean",
						"description": "Disable LGPD006 sensitive log detection.",
					},
					"no_sinks": map[string]any{
						"type":        "boolean",
						"description": "Disable LGPD016 external AI/observability sink detection.",
					},
					"baseline": map[string]any{
						"type":        "string",
						"description": "Optional path to a .lgpd-baseline.json file to silence legacy SHA-256 findings.",
					},
				},
			},
		},
		{
			Name:        "lgpd_inventory",
			Description: "Generate an offline LGPD DPO/ROPA (Art. 37), RIPD triage (Art. 38), and Frontend External Trackers / International Transfer (Art. 33) inventory from SQL DDL, Prisma, Go structs, TypeScript, Python models, and web analytics/ad trackers.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "File or directory path to analyze (defaults to '.').",
					},
					"format": map[string]any{
						"type":        "string",
						"enum":        []string{"markdown", "json", "csv"},
						"description": "Output format (default: markdown).",
					},
					"min_risk": map[string]any{
						"type":        "string",
						"enum":        []string{"baixo", "medio", "alto", "critico", "low", "medium", "high", "critical"},
						"description": "Minimum RCIS risk tier to include (default: baixo).",
					},
					"include_tests": map[string]any{
						"type":        "boolean",
						"description": "Include test files (*_test.go, *.spec.ts, test_*.py).",
					},
				},
			},
		},
		{
			Name:        "lgpd_mask_text",
			Description: "Redact Brazilian PII (CPF, CNPJ, CNH, CNS, PIS, Voter ID, credit cards, bank accounts, emails, phones, Pix), payment/messaging API tokens, and PEM private keys from a text string in memory (ideal before sharing logs or fixtures).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"text"},
				"properties": map[string]any{
					"text": map[string]any{
						"type":        "string",
						"description": "Raw text (CSV, JSON, SQL, or logs) to redact.",
					},
				},
			},
		},
		{
			Name:        "lgpd_rules",
			Description: "List all 16 built-in LGPD detection rules (LGPD001-LGPD016) with severities and LGPD/ANPD legal articles.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
	}
}

func (s *Server) callTool(name string, rawArgs json.RawMessage) (res callToolResult) {
	defer func() {
		if r := recover(); r != nil {
			res = errorToolResult(fmt.Sprintf("internal tool error: %v", r))
		}
	}()
	switch name {
	case "lgpd_scan":
		return s.toolScan(rawArgs)
	case "lgpd_inventory":
		return s.toolInventory(rawArgs)
	case "lgpd_mask_text":
		return s.toolMaskText(rawArgs)
	case "lgpd_rules":
		return s.toolRules()
	default:
		return errorToolResult(fmt.Sprintf("unknown tool: %s", name))
	}
}

func (s *Server) toolScan(rawArgs json.RawMessage) callToolResult {
	var args struct {
		Path        string `json:"path"`
		MinSeverity string `json:"min_severity"`
		NoLogs      bool   `json:"no_logs"`
		NoSinks     bool   `json:"no_sinks"`
		Baseline    string `json:"baseline"`
	}
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errorToolResult("invalid arguments for lgpd_scan: " + err.Error())
		}
	}
	if strings.TrimSpace(args.Path) == "" {
		args.Path = "."
	}
	minSev := detector.SeverityLow
	if strings.TrimSpace(args.MinSeverity) != "" {
		parsed, ok := detector.ParseSeverity(args.MinSeverity)
		if !ok {
			return errorToolResult(fmt.Sprintf("invalid min_severity %q (use low, medium, high, or critical)", args.MinSeverity))
		}
		minSev = parsed
	}

	opts := detector.Options{
		MinSeverity:  minSev,
		IncludeLogs:  !args.NoLogs,
		IncludeSinks: !args.NoSinks,
	}

	res, err := scanner.ScanPath(args.Path, opts)
	if err != nil {
		return errorToolResult("scan error: " + err.Error())
	}

	silenced := 0
	if strings.TrimSpace(args.Baseline) != "" {
		bf, err := baseline.Load(args.Baseline)
		if err != nil {
			return errorToolResult("baseline error: " + err.Error())
		}
		res.Findings, silenced = baseline.Filter(res.Findings, bf)
	}

	totalFindings := len(res.Findings)
	truncated := false
	if totalFindings > maxMCPFindings {
		res.Findings = res.Findings[:maxMCPFindings]
		truncated = true
	}

	payload := map[string]any{
		"files_scanned":    res.FilesScanned,
		"findings_count":   totalFindings,
		"truncated":        truncated,
		"silenced_by_base": silenced,
		"findings":         res.Findings,
	}
	return jsonToolResult(payload)
}

func (s *Server) toolInventory(rawArgs json.RawMessage) callToolResult {
	var args struct {
		Path         string `json:"path"`
		Format       string `json:"format"`
		MinRisk      string `json:"min_risk"`
		IncludeTests bool   `json:"include_tests"`
	}
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errorToolResult("invalid arguments for lgpd_inventory: " + err.Error())
		}
	}
	if strings.TrimSpace(args.Path) == "" {
		args.Path = "."
	}
	format := strings.ToLower(strings.TrimSpace(args.Format))
	if format == "" {
		format = "markdown"
	}
	minRisk := inventory.RiskLow
	if strings.TrimSpace(args.MinRisk) != "" {
		parsed, ok := inventory.ParseRisk(args.MinRisk)
		if !ok {
			return errorToolResult(fmt.Sprintf("invalid min_risk %q (use baixo/low, medio/medium, alto/high, or critico/critical)", args.MinRisk))
		}
		minRisk = parsed
	}

	rep, err := inventory.Scan(args.Path, inventory.Options{
		IncludeTests: args.IncludeTests,
		MinRisk:      minRisk,
	})
	if err != nil {
		return errorToolResult("inventory error: " + err.Error())
	}

	var buf bytes.Buffer
	switch format {
	case "markdown", "md":
		err = inventory.FormatMarkdown(&buf, rep)
	case "json":
		err = inventory.FormatJSON(&buf, rep)
	case "csv":
		err = inventory.FormatCSV(&buf, rep)
	default:
		return errorToolResult(fmt.Sprintf("invalid format %q (use markdown, json, or csv)", format))
	}
	if err != nil {
		return errorToolResult("format error: " + err.Error())
	}
	return callToolResult{
		Content: []toolContent{{Type: "text", Text: buf.String()}},
	}
}

func (s *Server) toolMaskText(rawArgs json.RawMessage) callToolResult {
	var args struct {
		Text *string `json:"text"`
	}
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		return errorToolResult("invalid arguments for lgpd_mask_text: missing required field 'text'")
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return errorToolResult("invalid arguments for lgpd_mask_text: " + err.Error())
	}
	if args.Text == nil {
		return errorToolResult("invalid arguments for lgpd_mask_text: missing required field 'text'")
	}
	masked, stats := mask.Text(*args.Text)
	return jsonToolResult(map[string]any{
		"masked_text":  masked,
		"total_masked": stats.Total(),
		"stats":        stats,
	})
}

func (s *Server) toolRules() callToolResult {
	return jsonToolResult(map[string]any{
		"count": len(detector.Rules),
		"rules": detector.Rules,
	})
}

func jsonToolResult(v any) callToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return errorToolResult("marshal error: " + err.Error())
	}
	return callToolResult{
		Content: []toolContent{{Type: "text", Text: string(b)}},
	}
}

func errorToolResult(msg string) callToolResult {
	return callToolResult{
		Content: []toolContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}
