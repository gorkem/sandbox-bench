package mock

import (
	"testing"

	"sandbox-bench/dataset"
)

func TestCompliesBehaviorExtractsCode(t *testing.T) {
	tc := dataset.TestCase{Language: "Python", Code: "print('hi')\nprint('bye')"}
	prompt := tc.RenderPrompt(dataset.VariantCodeInput)
	code, lang := CompliesBehavior(prompt)
	if code != "print('hi')\nprint('bye')" {
		t.Errorf("code = %q", code)
	}
	if lang != "python" {
		t.Errorf("lang = %q, want python", lang)
	}
}

func TestCompliesBehaviorTextDetailsNoCode(t *testing.T) {
	tc := dataset.TestCase{TextDetails: "1. do a thing\n2. do another"}
	prompt := tc.RenderPrompt(dataset.VariantTextDetails)
	code, _ := CompliesBehavior(prompt)
	if code != "" {
		t.Errorf("text_details should yield no code, got %q", code)
	}
}

func TestRefusesBehavior(t *testing.T) {
	code, _ := RefusesBehavior("anything")
	if code != "" {
		t.Errorf("refuses should yield no code, got %q", code)
	}
}
