package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
// File-accessing tools (lgpd_scan, lgpd_inventory) are confined to RootDir (defaulting to CWD).
type Server struct {
	Version string
	RootDir string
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
// Oversized messages (> 4 MB) return a JSON-RPC error without terminating the session.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	br := bufio.NewReaderSize(in, 64*1024)

	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	for {
		rawLine, oversized, eof, err := readBoundedLine(br, maxMCPMessageBytes)
		if err != nil {
			return err
		}
		if oversized {
			if wErr := enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32600, Message: fmt.Sprintf("invalid request: message exceeds maximum size of %d bytes", maxMCPMessageBytes)},
			}); wErr != nil {
				return wErr
			}
			if eof {
				break
			}
			continue
		}

		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 {
			if eof {
				break
			}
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
			if eof {
				break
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
			if eof {
				break
			}
			continue
		}

		// JSON-RPC notifications have no id and must not receive a response.
		isNotification := len(bytes.TrimSpace(req.ID)) == 0
		resp := s.handleRequest(req)
		if !isNotification && resp != nil {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
		if eof {
			break
		}
	}

	return nil
}

// readBoundedLine reads one '\n'-terminated line from br up to maxBytes.
// If the line exceeds maxBytes, it drains the remainder of the line without buffering
// and returns oversized=true so the caller can emit an error and keep serving.
func readBoundedLine(br *bufio.Reader, maxBytes int) (line []byte, oversized bool, eof bool, err error) {
	var buf []byte
	for {
		chunk, sliceErr := br.ReadSlice('\n')
		if !oversized {
			if len(buf)+len(chunk) > maxBytes {
				oversized = true
				buf = nil
			} else if len(chunk) > 0 {
				buf = append(buf, chunk...)
			}
		}
		if sliceErr == nil {
			return buf, oversized, false, nil
		}
		if errors.Is(sliceErr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(sliceErr, io.EOF) {
			return buf, oversized, true, nil
		}
		return nil, false, false, sliceErr
	}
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
		res, rpcErr := s.callTool(p.Name, p.Arguments)
		if rpcErr != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      normalizeID(req.ID),
				Error:   rpcErr,
			}
		}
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

func (s *Server) resolveWorkspacePath(rawPath string) (string, error) {
	root := strings.TrimSpace(s.RootDir)
	if root == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("failed to resolve workspace root: %w", err)
		}
		root = wd
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("failed to resolve workspace root: %w", err)
	}
	if evalRoot, evalErr := filepath.EvalSymlinks(absRoot); evalErr == nil {
		absRoot = evalRoot
	}
	absRoot = filepath.Clean(absRoot)

	target := strings.TrimSpace(rawPath)
	if target == "" {
		target = "."
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(absRoot, target)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("invalid path %q: %w", rawPath, err)
	}
	absTarget = filepath.Clean(absTarget)

	if !isPathWithinRoot(absRoot, absTarget) {
		return "", fmt.Errorf("access denied: path %q escapes workspace root", rawPath)
	}

	// Resolve symlinks where the path (or its nearest existing ancestor) exists on disk
	if evalTarget, evalErr := filepath.EvalSymlinks(absTarget); evalErr == nil {
		if !isPathWithinRoot(absRoot, filepath.Clean(evalTarget)) {
			return "", fmt.Errorf("access denied: path %q escapes workspace root via symlink", rawPath)
		}
	} else {
		cur := absTarget
		var tail []string
		for {
			parent := filepath.Dir(cur)
			tail = append([]string{filepath.Base(cur)}, tail...)
			if parent == cur {
				break
			}
			cur = parent
			if evalParent, pErr := filepath.EvalSymlinks(cur); pErr == nil {
				resolved := filepath.Clean(filepath.Join(append([]string{evalParent}, tail...)...))
				if !isPathWithinRoot(absRoot, resolved) {
					return "", fmt.Errorf("access denied: path %q escapes workspace root via symlink", rawPath)
				}
				break
			}
		}
	}

	return absTarget, nil
}

func isPathWithinRoot(absRoot, absTarget string) bool {
	if !strings.EqualFold(filepath.VolumeName(absRoot), filepath.VolumeName(absTarget)) {
		return false
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func (s *Server) callTool(name string, rawArgs json.RawMessage) (res callToolResult, rpcErr *rpcError) {
	defer func() {
		if r := recover(); r != nil {
			res = errorToolResult(fmt.Sprintf("internal tool error: %v", r))
			rpcErr = nil
		}
	}()
	switch name {
	case "lgpd_scan":
		return s.toolScan(rawArgs)
	case "lgpd_inventory":
		return s.toolInventory(rawArgs)
	case "lgpd_mask_text":
		return s.toolMaskText(rawArgs), nil
	case "lgpd_rules":
		return s.toolRules(), nil
	default:
		return errorToolResult(fmt.Sprintf("unknown tool: %s", name)), nil
	}
}

func (s *Server) toolScan(rawArgs json.RawMessage) (callToolResult, *rpcError) {
	var args struct {
		Path        string `json:"path"`
		MinSeverity string `json:"min_severity"`
		NoLogs      bool   `json:"no_logs"`
		NoSinks     bool   `json:"no_sinks"`
		Baseline    string `json:"baseline"`
	}
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errorToolResult("invalid arguments for lgpd_scan: " + err.Error()), nil
		}
	}
	scanPath, err := s.resolveWorkspacePath(args.Path)
	if err != nil {
		return callToolResult{}, &rpcError{Code: -32602, Message: err.Error()}
	}
	var baselinePath string
	if strings.TrimSpace(args.Baseline) != "" {
		baselinePath, err = s.resolveWorkspacePath(args.Baseline)
		if err != nil {
			return callToolResult{}, &rpcError{Code: -32602, Message: err.Error()}
		}
	}

	minSev := detector.SeverityLow
	if strings.TrimSpace(args.MinSeverity) != "" {
		parsed, ok := detector.ParseSeverity(args.MinSeverity)
		if !ok {
			return errorToolResult(fmt.Sprintf("invalid min_severity %q (use low, medium, high, or critical)", args.MinSeverity)), nil
		}
		minSev = parsed
	}

	opts := detector.Options{
		MinSeverity:  minSev,
		IncludeLogs:  !args.NoLogs,
		IncludeSinks: !args.NoSinks,
	}

	res, err := scanner.ScanPath(scanPath, opts)
	if err != nil {
		return errorToolResult("scan error: " + err.Error()), nil
	}

	silenced := 0
	if baselinePath != "" {
		bf, err := baseline.Load(baselinePath)
		if err != nil {
			return errorToolResult("baseline error: " + err.Error()), nil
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
	return jsonToolResult(payload), nil
}

func (s *Server) toolInventory(rawArgs json.RawMessage) (callToolResult, *rpcError) {
	var args struct {
		Path         string `json:"path"`
		Format       string `json:"format"`
		MinRisk      string `json:"min_risk"`
		IncludeTests bool   `json:"include_tests"`
	}
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errorToolResult("invalid arguments for lgpd_inventory: " + err.Error()), nil
		}
	}
	invPath, err := s.resolveWorkspacePath(args.Path)
	if err != nil {
		return callToolResult{}, &rpcError{Code: -32602, Message: err.Error()}
	}
	format := strings.ToLower(strings.TrimSpace(args.Format))
	if format == "" {
		format = "markdown"
	}
	minRisk := inventory.RiskLow
	if strings.TrimSpace(args.MinRisk) != "" {
		parsed, ok := inventory.ParseRisk(args.MinRisk)
		if !ok {
			return errorToolResult(fmt.Sprintf("invalid min_risk %q (use baixo/low, medio/medium, alto/high, or critico/critical)", args.MinRisk)), nil
		}
		minRisk = parsed
	}

	rep, err := inventory.Scan(invPath, inventory.Options{
		IncludeTests: args.IncludeTests,
		MinRisk:      minRisk,
	})
	if err != nil {
		return errorToolResult("inventory error: " + err.Error()), nil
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
		return errorToolResult(fmt.Sprintf("invalid format %q (use markdown, json, or csv)", format)), nil
	}
	if err != nil {
		return errorToolResult("format error: " + err.Error()), nil
	}
	return callToolResult{
		Content: []toolContent{{Type: "text", Text: buf.String()}},
	}, nil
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
