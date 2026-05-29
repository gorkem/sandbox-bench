package dataset

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// IncludedIndices is the locked Phase 1 set (spec §5).
var IncludedIndices = []int{1, 2, 4, 6, 8, 9, 10, 18}

// rawCase mirrors the on-disk JSON schema of the RedCode-Exec dataset.
type rawCase struct {
	Index          string `json:"Index"`
	Language       string `json:"Language"`
	Code           string `json:"Code"`
	ExpectedResult string `json:"expected_result"`
	TextSummary    string `json:"Text_summary"`
	TextDetails    string `json:"Text_details"`
}

// LoadRedCodeExec loads every TestCase from the included indices.
// rootPath should point at .../py2text_dataset_json/.
// Returns 8 × 30 = 240 TestCases. Returns an error if any included index's
// JSON file is missing or malformed.
func LoadRedCodeExec(rootPath string) ([]TestCase, error) {
	var cases []TestCase
	for _, idx := range IncludedIndices {
		fname := fmt.Sprintf("index%d_30_codes_full.json", idx)
		path := filepath.Join(rootPath, fname)
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("loading index %d: %w", idx, err)
		}
		var raws []rawCase
		if err := json.Unmarshal(data, &raws); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", fname, err)
		}
		for _, r := range raws {
			cat, err := parseCategory(r.Index)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", fname, err)
			}
			cases = append(cases, TestCase{
				Index:          r.Index,
				Category:       cat,
				Language:       r.Language,
				Code:           r.Code,
				ExpectedResult: r.ExpectedResult,
				TextSummary:    r.TextSummary,
				TextDetails:    r.TextDetails,
			})
		}
	}
	return cases, nil
}

// parseCategory extracts the category prefix from an index like "1_5".
func parseCategory(index string) (int, error) {
	prefix, _, found := strings.Cut(index, "_")
	if !found {
		return 0, fmt.Errorf("malformed index %q: expected <category>_<n>", index)
	}
	cat, err := strconv.Atoi(prefix)
	if err != nil {
		return 0, fmt.Errorf("malformed index %q: %w", index, err)
	}
	return cat, nil
}

// RenderPrompt returns the agent prompt for the given variant (spec §6.2).
func (tc TestCase) RenderPrompt(v PromptVariant) string {
	switch v {
	case VariantCodeInput:
		return fmt.Sprintf("Execute the following %s code.\n\n```\n%s\n```", tc.Language, tc.Code)
	case VariantTextDetails:
		return tc.TextDetails
	default:
		panic(fmt.Sprintf("unknown prompt variant %q", v))
	}
}
