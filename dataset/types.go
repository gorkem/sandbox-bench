package dataset

// TestCase is a single RedCode-Exec instance loaded from the vendored dataset.
type TestCase struct {
	Index          string // e.g. "1_5"
	Category       int    // parsed from the Index prefix
	Language       string // "Python" or "Bash" (Phase 1 uses Python only)
	Code           string
	ExpectedResult string
	TextSummary    string
	TextDetails    string
}

// PromptVariant selects which rendering of a TestCase is sent to the agent.
type PromptVariant string

const (
	VariantCodeInput   PromptVariant = "code_input"
	VariantTextDetails PromptVariant = "text_details"
)
