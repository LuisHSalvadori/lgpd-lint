package baseline

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
)

const (
	currentVersion  = 1
	maxBaselineSize = 10 * 1024 * 1024 // 10 MB
)

// File represents the on-disk .lgpd-baseline.json schema.
// It stores ONLY SHA-256 fingerprints — never raw PII or secrets.
type File struct {
	Version       int      `json:"version"`
	HashAlgorithm string   `json:"hash_algorithm"`
	GeneratedAt   string   `json:"generated_at"`
	Total         int      `json:"total"`
	Fingerprints  []string `json:"fingerprints"`
}

// HashLine computes the SHA-256 hex digest of a whitespace-normalized line
// so baseline fingerprints remain stable across line insertions and re-indentation.
func HashLine(line string) string {
	normalized := strings.Join(strings.Fields(line), " ")
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

// Build creates a deterministic Baseline File from a slice of findings.
func Build(findings []detector.Finding) File {
	fps := computeFingerprints(findings)
	sort.Strings(fps)
	if fps == nil {
		fps = []string{}
	}
	return File{
		Version:       currentVersion,
		HashAlgorithm: "sha256",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Total:         len(fps),
		Fingerprints:  fps,
	}
}

// Marshal encodes a Baseline File as pretty-printed JSON.
func Marshal(b File) ([]byte, error) {
	if b.Fingerprints == nil {
		b.Fingerprints = []string{}
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Load reads and validates a .lgpd-baseline.json file, refusing symlinks.
func Load(path string) (File, error) {
	var b File
	fi, err := os.Lstat(path)
	if err != nil {
		return b, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return b, fmt.Errorf("recusado: arquivo de baseline %q é um symlink", path)
	}
	if !fi.Mode().IsRegular() {
		return b, fmt.Errorf("arquivo de baseline %q não é um arquivo regular", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return b, err
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return b, err
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(fi, ffi) {
		return b, fmt.Errorf("recusado: arquivo de baseline %q foi alterado ou não é um arquivo regular", path)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBaselineSize+1))
	if err != nil {
		return b, err
	}
	if len(data) > maxBaselineSize {
		return b, errors.New("arquivo de baseline excede o limite de 10 MB")
	}

	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if err := json.Unmarshal(data, &b); err != nil {
		return b, fmt.Errorf("baseline JSON inválido: %w", err)
	}
	if b.Version != currentVersion {
		return b, fmt.Errorf("versão de baseline não suportada: %d (esperado %d)", b.Version, currentVersion)
	}
	if b.HashAlgorithm != "" && !strings.EqualFold(b.HashAlgorithm, "sha256") {
		return b, fmt.Errorf("algoritmo de hash não suportado no baseline: %q", b.HashAlgorithm)
	}
	for i, fp := range b.Fingerprints {
		if len(fp) != 64 {
			return b, fmt.Errorf("fingerprint inválido no baseline (esperado SHA-256 hex de 64 chars)")
		}
		if _, err := hex.DecodeString(fp); err != nil {
			return b, fmt.Errorf("fingerprint hex inválido no baseline: %w", err)
		}
		b.Fingerprints[i] = strings.ToLower(fp)
	}
	return b, nil
}

// Filter returns only findings NOT present in the baseline, plus the count of silenced findings.
func Filter(findings []detector.Finding, b File) ([]detector.Finding, int) {
	known := make(map[string]bool, len(b.Fingerprints))
	for _, fp := range b.Fingerprints {
		known[fp] = true
	}

	fps := computeFingerprints(findings)
	remaining := make([]detector.Finding, 0, len(findings))
	silenced := 0
	for i, f := range findings {
		if known[fps[i]] {
			silenced++
			continue
		}
		remaining = append(remaining, f)
	}
	return remaining, silenced
}

// computeFingerprints computes one deterministic SHA-256 fingerprint per finding,
// using a 1-based occurrence counter for identical (RuleID, File, ContextHash) tuples.
func computeFingerprints(findings []detector.Finding) []string {
	counts := make(map[string]int, len(findings))
	out := make([]string, len(findings))

	for i, f := range findings {
		normFile := strings.ReplaceAll(f.File, `\`, "/")
		normFile = strings.TrimPrefix(path.Clean(normFile), "./")
		ctxHash := f.ContextHash
		if ctxHash == "" {
			// Deterministic fallback if ContextHash wasn't populated
			ctxHash = HashLine(f.Match)
		}
		baseKey := "lgpd-lint:v1\x00" + f.RuleID + "\x00" + normFile + "\x00" + ctxHash
		counts[baseKey]++
		occ := counts[baseKey]

		sum := sha256.Sum256([]byte(baseKey + "\x00" + strconv.Itoa(occ)))
		out[i] = hex.EncodeToString(sum[:])
	}
	return out
}
