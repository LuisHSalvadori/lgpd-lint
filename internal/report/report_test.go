package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
	"github.com/LuisHSalvadori/lgpd-lint/internal/scanner"
)

func TestFormats(t *testing.T) {
	res := scanner.Result{
		FilesScanned: 2,
		Findings: []detector.Finding{
			{
				RuleID:   "LGPD001",
				RuleName: "CPF Exposto",
				Severity: detector.SeverityHigh,
				File:     "seed.sql",
				Line:     10,
				Column:   15,
				Match:    "529*********25",
				Message:  "CPF válido detectado em texto plano.",
				Article:  "LGPD Art. 5º, I e Art. 46",
			},
		},
	}

	var textBuf bytes.Buffer
	if err := FormatText(&textBuf, res); err != nil {
		t.Fatalf("FormatText error: %v", err)
	}
	if !strings.Contains(textBuf.String(), "LGPD001") || !strings.Contains(textBuf.String(), "seed.sql:10:15") {
		t.Errorf("unexpected text output:\n%s", textBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := FormatJSON(&jsonBuf, res); err != nil {
		t.Fatalf("FormatJSON error: %v", err)
	}
	var decoded scanner.Result
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("FormatJSON produced invalid JSON: %v", err)
	}

	var sarifBuf bytes.Buffer
	if err := FormatSARIF(&sarifBuf, "0.1.0", res); err != nil {
		t.Fatalf("FormatSARIF error: %v", err)
	}
	if !strings.Contains(sarifBuf.String(), `"version": "2.1.0"`) || !strings.Contains(sarifBuf.String(), `"ruleId": "LGPD001"`) {
		t.Errorf("unexpected SARIF output:\n%s", sarifBuf.String())
	}
}

func TestEncodeSARIFURIAbsoluteAndRelative(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`./src/my file.go`, `src/my%20file.go`},
		{`dir\sub\file.csv`, `dir/sub/file.csv`},
		{`C:\Users\dev\my file.go`, `file:///C:/Users/dev/my%20file.go`},
		{`C:/proj/src/app.go`, `file:///C:/proj/src/app.go`},
		{`/var/app/my file.go`, `file:///var/app/my%20file.go`},
	}
	for _, tc := range cases {
		if got := encodeSARIFURI(tc.in); got != tc.want {
			t.Errorf("encodeSARIFURI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSanitizeTerminalStripsBidiControls(t *testing.T) {
	dirty := "safe\x1b[31m\u202Eevil\u202C\u2066iso\u2069\u061C\u200E\u200F.txt"
	got := sanitizeTerminal(dirty)
	if strings.ContainsAny(got, "\x1b\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069\u061C\u200E\u200F") {
		t.Fatalf("sanitizeTerminal left control/bidi chars: %q", got)
	}
	if !strings.Contains(got, "safe") || !strings.Contains(got, "evil") {
		t.Fatalf("sanitizeTerminal stripped visible text: %q", got)
	}
}
