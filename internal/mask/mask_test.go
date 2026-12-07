package mask

import (
	"strings"
	"testing"
)

func TestMaskText(t *testing.T) {
	input := `{"nome":"João","cpf":"529.982.247-25","email":"joao.silva@gmail.com","tel":"(11) 98765-4321"}`
	got, st := Text(input)

	if st.CPFs != 1 || st.Emails != 1 || st.Phones != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if strings.Contains(got, "529.982.247-25") {
		t.Errorf("CPF was not masked: %s", got)
	}
	if strings.Contains(got, "joao.silva@gmail.com") {
		t.Errorf("email was not masked: %s", got)
	}
	if !strings.Contains(got, `"nome":"João"`) {
		t.Errorf("non-PII JSON structure was damaged: %s", got)
	}
	if !strings.Contains(got, "j***@gmail.com") {
		t.Errorf("expected masked email j***@gmail.com, got: %s", got)
	}
}

func TestMaskV11Types(t *testing.T) {
	stripeTok := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz1234"
	input := "cns=700 0000 0000 0005 pis=120.76114.62-0 iban=BR9700360305000010009795493P1 stripe=" + stripeTok
	got, st := Text(input)
	if st.CNS != 1 || st.PIS != 1 || st.Banks != 1 || st.Secrets != 1 {
		t.Fatalf("unexpected v1.1 mask stats: %+v", st)
	}
	if strings.Contains(got, "700 0000 0000 0005") || strings.Contains(got, "120.76114.62-0") ||
		strings.Contains(got, "BR9700360305000010009795493P1") || strings.Contains(got, stripeTok[:10]) {
		t.Fatalf("expected all v1.1 PII/tokens to be masked, got: %s", got)
	}

	bankOut, bankSt := Text("banco: Itaú, agencia: 1234, conta: 56789-0")
	if bankSt.Banks != 1 || strings.Contains(bankOut, "1234") || strings.Contains(bankOut, "56789-0") {
		t.Fatalf("expected bank agency+account to be masked, got stats=%+v out=%s", bankSt, bankOut)
	}

	multiBankOut, multiBankSt := Text(`[{"agencia":"1234","conta":"56789-0"},{"agencia":"4321","conta":"98765-1"}]`)
	if multiBankSt.Banks != 2 || strings.Contains(multiBankOut, "1234") || strings.Contains(multiBankOut, "4321") ||
		strings.Contains(multiBankOut, "56789-0") || strings.Contains(multiBankOut, "98765-1") {
		t.Fatalf("expected all bank records masked, got stats=%+v out=%s", multiBankSt, multiBankOut)
	}
}
