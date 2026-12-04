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
