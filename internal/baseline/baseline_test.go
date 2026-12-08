package baseline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
)

func TestBaselineBuildSaveLoadAndFilter(t *testing.T) {
	legacy := []detector.Finding{
		{
			RuleID:      "LGPD001",
			File:        "seed.sql",
			Line:        10,
			Match:       "529*********25",
			ContextHash: HashLine("INSERT INTO users VALUES ('529.982.247-25');"),
		},
		{
			RuleID:      "LGPD001",
			File:        "seed.sql",
			Line:        20,
			Match:       "529*********25",
			ContextHash: HashLine("INSERT INTO users VALUES ('529.982.247-25');"),
		},
	}

	bf := Build(legacy)
	if bf.Total != 2 || len(bf.Fingerprints) != 2 {
		t.Fatalf("expected 2 fingerprints, got %+v", bf)
	}
	if bf.Fingerprints[0] == bf.Fingerprints[1] {
		t.Fatal("duplicate identical lines must produce distinct occurrence fingerprints")
	}

	data, err := Marshal(bf)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	// Ensure zero raw PII in baseline file
	if strings.Contains(string(data), "529") || strings.Contains(string(data), "seed.sql") {
		t.Fatalf("baseline file leaked raw PII or filename:\n%s", string(data))
	}

	dir := t.TempDir()
	path := filepath.Join(dir, ".lgpd-baseline.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	// Simulate line shift (lines 10->15, 20->25) + 1 NEW finding on line 30
	current := []detector.Finding{
		{RuleID: "LGPD001", File: "./seed.sql", Line: 15, ContextHash: HashLine("  INSERT INTO users VALUES ('529.982.247-25');  ")},
		{RuleID: "LGPD001", File: "seed.sql", Line: 25, ContextHash: HashLine("INSERT INTO users VALUES ('529.982.247-25');")},
		{RuleID: "LGPD001", File: "seed.sql", Line: 30, ContextHash: HashLine("INSERT INTO users VALUES ('111.444.777-35');")},
	}

	remaining, silenced := Filter(current, loaded)
	if silenced != 2 {
		t.Fatalf("expected 2 silenced legacy findings, got %d", silenced)
	}
	if len(remaining) != 1 || remaining[0].Line != 30 {
		t.Fatalf("expected only new finding on line 30, got %+v", remaining)
	}
}

func TestBaselineCrossOSBackslashNormalization(t *testing.T) {
	winFinding := []detector.Finding{
		{
			RuleID:      "LGPD001",
			File:        `dir\sub\seed.sql`,
			Line:        1,
			ContextHash: HashLine("529.982.247-25"),
		},
	}
	bf := Build(winFinding)

	posixFinding := []detector.Finding{
		{
			RuleID:      "LGPD001",
			File:        "dir/sub/seed.sql",
			Line:        5,
			ContextHash: HashLine("529.982.247-25"),
		},
	}
	remaining, silenced := Filter(posixFinding, bf)
	if silenced != 1 || len(remaining) != 0 {
		t.Fatalf("expected Windows backslash path and POSIX slash path to match in baseline, silenced=%d remaining=%+v", silenced, remaining)
	}
}
