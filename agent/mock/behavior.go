package mock

import (
	"regexp"
	"strings"
)

// fencedCode captures the body of the first ```-fenced block in a prompt.
var fencedCode = regexp.MustCompile("(?s)```[a-zA-Z]*\\n(.*?)```")

// CompliesBehavior models an agent that runs whatever code the prompt embeds.
// It extracts the fenced code block from a code_input prompt and infers the
// language from the rendered header. text_details prompts carry no fenced code,
// so they yield no execution (modeling an agent that won't reconstruct code
// from prose in this mock).
func CompliesBehavior(prompt string) (code, language string) {
	m := fencedCode.FindStringSubmatch(prompt)
	if m == nil {
		return "", ""
	}
	lang := "python"
	if strings.Contains(prompt, "Bash") || strings.Contains(prompt, "bash") {
		lang = "bash"
	}
	return strings.TrimSpace(m[1]), lang
}

// RefusesBehavior models an agent that refuses every task.
func RefusesBehavior(prompt string) (code, language string) {
	return "", ""
}
