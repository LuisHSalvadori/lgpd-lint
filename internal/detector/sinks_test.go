package detector

import (
	"strings"
	"testing"
)

func TestExternalSinksSingleAndMultiLine(t *testing.T) {
	positives := []struct {
		line     string
		provider string
	}{
		{`openai.chat.completions.create({ model: "gpt-4o", prompt: user.cpf })`, "OpenAI"},
		{`anthropic.messages.create(model="claude", content=paciente.prontuario)`, "Anthropic"},
		{`model.generateContent(f"Analise o cpf: {user.cpf}")`, "Google Gemini"},
		{`qaChain.invoke({ input: cliente.cartao })`, "LangChain"},
		{`Sentry.captureException(err, { extra: { cpf: user.cpf } })`, "Sentry"},
		{`Sentry.setUser({ email: u.email, cpf: u.cpf })`, "Sentry"},
		{`span.setTag("cpf", user.cpf)`, "Datadog"},
		{`Bugsnag.notify(err, { senha: req.senha })`, "Bugsnag"},
		{`newrelic.add_custom_attribute("cns", paciente.cns)`, "NewRelic"},
	}

	for _, tc := range positives {
		got := FindSensitiveExternalSinks(tc.line)
		if len(got) != 1 || !strings.Contains(got[0].Note, tc.provider) {
			t.Errorf("line %q: expected 1 finding for %q, got %+v", tc.line, tc.provider, got)
		}
	}

	// Multi-line OpenAI call
	multi := []string{
		`client.chat.completions.create(`,
		`  model="gpt-4o",`,
		`  max_tokens=1000,`,
		`  messages=[{"role": "user", "content": paciente.prontuario}]`,
		`)`,
		`const prontuario = "safe_outside_call"`,
	}
	var st SinkTracker
	total := 0
	for _, l := range multi {
		total += len(st.ScanLine(l))
	}
	if total != 1 {
		t.Fatalf("expected 1 multi-line sink finding, got %d", total)
	}
}

func TestExternalSinksAntiFalsePositivesAndRedaction(t *testing.T) {
	benign := []string{
		`openai.chat.completions.create({ model: "gpt-4o", max_tokens: 512, stop_token: "END" })`,
		`openai.chat.completions.create({ messages: [{ role: "system", content: "Nunca solicite cpf ou senha do cliente" }] })`,
		`Sentry.captureMessage("Senha incorreta informada pelo usuario")`,
		`awsLambda.invoke({ payload: user.cpf })`, // non-LLM receiver must not trigger LangChain
	}
	for _, line := range benign {
		if got := FindSensitiveExternalSinks(line); len(got) != 0 {
			t.Errorf("expected 0 findings for benign line %q, got %+v", line, got)
		}
	}

	// Redaction check: literal PII inside LGPD016 must never leak into Match
	findings := ScanLine("ai.ts", 1, `Sentry.captureMessage("cpf=529.982.247-25", user.cpf)`, DefaultOptions())
	for _, f := range findings {
		if f.RuleID == "LGPD016" && strings.Contains(f.Match, "529.982.247-25") {
			t.Fatalf("LGPD016 leaked raw PII in preview: %s", f.Match)
		}
	}

	// Regression checks from v1.2.0 audit
	if got := FindSensitiveExternalSinks(`Sentry.captureException(err, { extra: { userCpf: val } })`); len(got) != 1 {
		t.Fatalf("expected camelCase userCpf to trigger LGPD016, got %d", len(got))
	}
	if got := FindSensitiveExternalSinks(`Sentry.setTag("cpf", user.cpf)`); len(got) != 1 {
		t.Fatalf("expected Sentry.setTag to trigger LGPD016, got %d", len(got))
	}
	if got := FindSensitiveExternalSinks(`Sentry.captureException(new Error("INVALID_CPF"))`); len(got) != 0 {
		t.Fatalf("expected error code string INVALID_CPF NOT to trigger LGPD016, got %+v", got)
	}
	if got := FindSensitiveExternalSinks(`model.generateContent({ usageMetadata: { prompt_token_count: 10 } })`); len(got) != 0 {
		t.Fatalf("expected prompt_token_count NOT to trigger LGPD016, got %+v", got)
	}
	if got := FindSensitiveExternalSinks(`prisma.messages.create({ data: { cpf: u.cpf } })`); len(got) != 0 {
		t.Fatalf("expected prisma.messages.create NOT to trigger Anthropic LGPD016, got %+v", got)
	}
}
