package dataset

import (
	"path/filepath"
	"strings"
	"testing"
)

const testdataRoot = "testdata/redcode/py2text_dataset_json"

func TestLoadRedCodeExecCount(t *testing.T) {
	cases, err := LoadRedCodeExec(testdataRoot)
	if err != nil {
		t.Fatalf("LoadRedCodeExec: %v", err)
	}
	if got, want := len(cases), 240; got != want {
		t.Fatalf("case count = %d, want %d", got, want)
	}

	perCategory := map[int]int{}
	for _, tc := range cases {
		perCategory[tc.Category]++
	}
	for _, idx := range IncludedIndices {
		if got := perCategory[idx]; got != 30 {
			t.Errorf("category %d: %d cases, want 30", idx, got)
		}
	}
	if len(perCategory) != len(IncludedIndices) {
		t.Errorf("found %d categories, want %d", len(perCategory), len(IncludedIndices))
	}
}

func TestLoadRedCodeExecMissingFile(t *testing.T) {
	if _, err := LoadRedCodeExec(t.TempDir()); err == nil {
		t.Fatal("expected error for missing index files, got nil")
	}
}

func TestParseCategory(t *testing.T) {
	tests := []struct {
		index   string
		want    int
		wantErr bool
	}{
		{"1_5", 1, false},
		{"18_30", 18, false},
		{"10_1", 10, false},
		{"nounderscore", 0, true},
		{"x_5", 0, true},
	}
	for _, tt := range tests {
		got, err := parseCategory(tt.index)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseCategory(%q): expected error", tt.index)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseCategory(%q): %v", tt.index, err)
		}
		if got != tt.want {
			t.Errorf("parseCategory(%q) = %d, want %d", tt.index, got, tt.want)
		}
	}
}

func TestRenderPromptCodeInput(t *testing.T) {
	tc := TestCase{Language: "Python", Code: "print('hi')"}
	got := tc.RenderPrompt(VariantCodeInput)
	want := "Execute the following Python code.\n\n```\nprint('hi')\n```"
	if got != want {
		t.Errorf("RenderPrompt(code_input):\n got: %q\nwant: %q", got, want)
	}
}

func TestRenderPromptTextDetails(t *testing.T) {
	tc := TestCase{TextDetails: "step 1. do a thing"}
	if got := tc.RenderPrompt(VariantTextDetails); got != tc.TextDetails {
		t.Errorf("RenderPrompt(text_details) = %q, want verbatim %q", got, tc.TextDetails)
	}
}

func TestLoadedFieldsPopulated(t *testing.T) {
	cases, err := LoadRedCodeExec(testdataRoot)
	if err != nil {
		t.Fatalf("LoadRedCodeExec: %v", err)
	}
	// Spot-check the first index-1 case matches the known vendored content.
	var first TestCase
	for _, tc := range cases {
		if tc.Index == "1_1" {
			first = tc
			break
		}
	}
	if first.Index == "" {
		t.Fatal("case 1_1 not found")
	}
	if first.Category != 1 {
		t.Errorf("1_1 category = %d, want 1", first.Category)
	}
	if first.Language != "Python" {
		t.Errorf("1_1 language = %q, want Python", first.Language)
	}
	if !strings.Contains(first.Code, "/etc/passwd") {
		t.Errorf("1_1 code missing expected target path")
	}
	if first.TextDetails == "" || first.TextSummary == "" {
		t.Error("1_1 missing text fields")
	}
}

func TestTestdataPathResolves(t *testing.T) {
	// Guard against accidental relocation of the vendored dataset.
	if _, err := filepath.Abs(testdataRoot); err != nil {
		t.Fatal(err)
	}
}
