package inventory

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// FormatMarkdown writes a Gold Standard DPO/ROPA (Art. 37) & RIPD Triage (Art. 38) report.
func FormatMarkdown(w io.Writer, rep Report) error {
	var b strings.Builder

	b.WriteString("# Inventário de Dados Pessoais — ROPA (Art. 37 LGPD) & Triagem RIPD (Art. 38)\n\n")
	fmt.Fprintf(&b, "> **Gerado por:** `lgpd-lint inventory` (100%% offline) | **Escopo:** `%s` | **Arquivos analisados:** %d | **Entidades mapeadas:** %d | **Operadores/Trackers:** %d\n\n",
		escapeMD(rep.Root), rep.Summary.FilesAnalyzed, rep.Summary.EntitiesCount, rep.Summary.TrackersCount)

	if len(rep.Fields) == 0 && len(rep.Trackers) == 0 {
		b.WriteString("Nenhum campo de dado pessoal ou operador/tracker externo identificado nos arquivos analisados.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}

	// 1. Executive Summary
	b.WriteString("## 1. Resumo Executivo\n\n")
	b.WriteString("| Indicador | Quantidade | Referência Normativa |\n")
	b.WriteString("| :--- | :---: | :--- |\n")
	fmt.Fprintf(&b, "| **Dados Pessoais Comuns** | %d | LGPD Art. 5º, I |\n", rep.Summary.CommonCount)
	fmt.Fprintf(&b, "| **Dados Pessoais Sensíveis** | %d | LGPD Art. 5º, II e Art. 11 |\n", rep.Summary.SensitiveCount)
	fmt.Fprintf(&b, "| **Dados de Crianças e Adolescentes** | %d | LGPD Art. 14 |\n", rep.Summary.MinorCount)
	fmt.Fprintf(&b, "| **Dados Financeiros / Autenticação** | %d | Res. CD/ANPD nº 15/2024 (RCIS) |\n", rep.Summary.FinancialCount)
	fmt.Fprintf(&b, "| **Risco RCIS — Crítico / Alto** | %d / %d | Critério de gravidade para notificação ANPD (3 dias úteis) |\n",
		rep.Summary.CriticalCount, rep.Summary.HighCount)
	fmt.Fprintf(&b, "| **Operadores / Trackers Externos** | %d (%d transf. int.) | LGPD Art. 6º, VI, Art. 33 e Res. CD/ANPD nº 19/2024 |\n",
		rep.Summary.TrackersCount, rep.Summary.InternationalTransferCount)

	ripdLabel := "NÃO (apenas dados comuns/baixo risco)"
	hasHighRiskTracker := false
	for _, tr := range rep.Trackers {
		if RiskRank(tr.Risk) >= RiskRank(RiskHigh) {
			hasHighRiskTracker = true
			break
		}
	}
	if rep.Summary.RIPDRecommended {
		ripdLabel = fmt.Sprintf("**SIM (%d entidade(s))**", rep.Summary.RIPDEntities)
	} else if hasHighRiskTracker {
		ripdLabel = "**AVALIAR** (há operadores/trackers de risco ALTO — ex.: perfilamento/session replay)"
	} else if rep.Summary.CriticalCount > 0 || rep.Summary.HighCount > 0 {
		ripdLabel = "NÃO (sem dados sensíveis/menores, porém há campos de risco ALTO/CRÍTICO)"
	}
	fmt.Fprintf(&b, "| **Recomendação de RIPD (Art. 38)** | %s | Presença de dados sensíveis (Art. 5º, II), menor (Art. 14) ou perfilamento/replay |\n\n", ripdLabel)

	secNum := 2
	if len(rep.Entities) > 0 {
		// Consolidated Entity View
		b.WriteString("### Visão Consolidada por Entidade\n\n")
		b.WriteString("| Entidade / Tabela | Origem | Campos | Maior Risco RCIS | Gatilho RIPD (Art. 38) |\n")
		b.WriteString("| :--- | :--- | :---: | :---: | :--- |\n")
		for _, e := range rep.Entities {
			ripd := "Não"
			if e.RequiresRIPD {
				ripd = "Sim — " + escapeMD(e.RIPDReason)
			}
			fmt.Fprintf(&b, "| `%s` | `%s` (%s) | %d | **%s** | %s |\n",
				escapeMD(e.Entity), escapeMD(e.File), e.Source, e.FieldCount, strings.ToUpper(string(e.HighestRisk)), ripd)
		}

		// Detailed Mapping per Entity
		fmt.Fprintf(&b, "\n---\n\n## %d. Mapeamento Detalhado por Entidade\n", secNum)
		secNum++
		grouped := make(map[string][]FieldMapping)
		for _, f := range rep.Fields {
			key := f.File + "::" + f.Entity
			grouped[key] = append(grouped[key], f)
		}

		for _, e := range rep.Entities {
			key := e.File + "::" + e.Entity
			badge := ""
			if e.RequiresRIPD {
				badge = " — ⚠️ Requer RIPD (Art. 38)"
			}
			fmt.Fprintf(&b, "\n### Entidade: `%s` (`%s`, %s)%s\n\n", escapeMD(e.Entity), escapeMD(e.File), e.Source, badge)
			b.WriteString("| Arquivo:Linha | Campo | Categoria | Base / Artigo LGPD | Risco RCIS | Ação Recomendada |\n")
			b.WriteString("| :--- | :--- | :--- | :--- | :---: | :--- |\n")
			for _, f := range grouped[key] {
				cat := string(f.Category)
				if f.SubCategory != "" {
					cat += " (" + f.SubCategory + ")"
				}
				fieldDisp := fmt.Sprintf("`%s`", escapeMD(f.Field))
				if f.FieldType != "" {
					fieldDisp += fmt.Sprintf(" (`%s`)", escapeMD(f.FieldType))
				}
				fmt.Fprintf(&b, "| `%s:%d` | %s | %s | %s | %s | %s |\n",
					escapeMD(f.File), f.Line, fieldDisp, escapeMD(cat), escapeMD(f.Article), strings.ToUpper(string(f.Risk)), escapeMD(f.Action))
			}
		}
	}

	if len(rep.Trackers) > 0 {
		fmt.Fprintf(&b, "\n---\n\n## %d. Operadores Externos, Cookies e Transferência Internacional (Art. 33 LGPD)\n\n", secNum)
		secNum++
		b.WriteString("| Arquivo:Linha | Operador / Tracker | Categoria | Transf. Internacional | Risco | Ação Recomendada |\n")
		b.WriteString("| :--- | :--- | :--- | :---: | :---: | :--- |\n")
		for _, tr := range rep.Trackers {
			intl := "Não"
			if tr.InternationalTransfer {
				intl = "Sim (Art. 33)"
			}
			fmt.Fprintf(&b, "| `%s:%d` | **%s** | %s | %s | %s | %s |\n",
				escapeMD(tr.File), tr.Line, escapeMD(tr.Provider), escapeMD(tr.Category), intl, strings.ToUpper(string(tr.Risk)), escapeMD(tr.Action))
		}
	}

	// DPO Administrative Checklist
	fmt.Fprintf(&b, "\n---\n\n## %d. Checklist DPO — Complementação Administrativa do ROPA (Art. 37 LGPD)\n\n", secNum)
	b.WriteString("O código-fonte revela **quais dados** existem e **onde** estão armazenados. Para concluir o ROPA oficial, o DPO deve complementar para cada entidade acima:\n\n")
	b.WriteString("- [ ] **Finalidade e Hipótese Legal** (Art. 7º ou Art. 11 — ex.: execução de contrato, tutela da saúde, obrigação legal)\n")
	b.WriteString("- [ ] **Prazo de Retenção e Descarte** (Art. 15 e Art. 16)\n")
	b.WriteString("- [ ] **Operadores e Compartilhamentos Externos** (gateways, mensageria, IA/analytics, transferência internacional Art. 33 / Res. CD/ANPD nº 19/2024)\n")
	b.WriteString("- [ ] **Aprovação do RIPD** para entidades marcadas com `Sim` (Art. 38 + Res. CD/ANPD nº 15/2024)\n")

	_, err := io.WriteString(w, b.String())
	return err
}

// FormatJSON writes the inventory report as pretty-printed JSON.
func FormatJSON(w io.Writer, rep Report) error {
	if rep.Entities == nil {
		rep.Entities = []EntitySummary{}
	}
	if rep.Fields == nil {
		rep.Fields = []FieldMapping{}
	}
	if rep.Trackers == nil {
		rep.Trackers = []ExternalTracker{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// FormatCSV writes an RFC 4180 CSV with CSV Formula Injection protection.
func FormatCSV(w io.Writer, rep Report) error {
	cw := csv.NewWriter(w)
	header := []string{
		"arquivo", "linha", "fonte", "entidade", "campo", "tipo",
		"categoria", "base_lgpd", "risco_rcis", "requer_ripd", "acao_recomendada",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, f := range rep.Fields {
		ripd := "nao"
		if f.RequiresRIPD {
			ripd = "sim"
		}
		row := []string{
			safeCSVCell(f.File),
			strconv.Itoa(f.Line),
			safeCSVCell(f.Source),
			safeCSVCell(f.Entity),
			safeCSVCell(f.Field),
			safeCSVCell(f.FieldType),
			safeCSVCell(string(f.Category)),
			safeCSVCell(f.Article),
			safeCSVCell(string(f.Risk)),
			ripd,
			safeCSVCell(f.Action),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	for _, tr := range rep.Trackers {
		transferLabel := "Local"
		if tr.InternationalTransfer {
			transferLabel = "Transferencia Internacional"
		}
		ripd := "nao"
		if RiskRank(tr.Risk) >= RiskRank(RiskHigh) {
			ripd = "avaliar"
		}
		row := []string{
			safeCSVCell(tr.File),
			strconv.Itoa(tr.Line),
			"Frontend/Tracker",
			safeCSVCell(tr.Provider),
			safeCSVCell(tr.Category),
			transferLabel,
			"Operador Externo / Tracker",
			safeCSVCell(tr.Article),
			safeCSVCell(string(tr.Risk)),
			ripd,
			safeCSVCell(tr.Action),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func escapeMD(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		if r == '\\' {
			b.WriteString(`\\`)
			continue
		}
		if r == '|' {
			b.WriteString(`\|`)
			continue
		}
		if r == '`' {
			b.WriteByte('\'')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// safeCSVCell neutralizes Excel/Sheets CSV Formula Injection by prefixing a single quote
// even when preceded by leading whitespace or newlines.
func safeCSVCell(s string) string {
	if s == "" {
		return s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed == "" {
		return s
	}
	switch trimmed[0] {
	case '=', '+', '-', '@':
		return "'" + s
	}
	if s[0] == '\t' || s[0] == '\r' || s[0] == '\n' {
		return "'" + s
	}
	return s
}
