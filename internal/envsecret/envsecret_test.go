package envsecret

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestScrubRemovesFromChildren(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-test-123")
	Scrub()
	if Get("OPENAI_API_KEY") != "sk-test-123" {
		t.Fatal("snapshot lost")
	}
	if os.Getenv("OPENAI_API_KEY") != "" || len(Leaks()) != 0 {
		t.Fatal("still in env")
	}
	out, err := exec.Command("sh", "-c", "env").Output()
	if err != nil {
		t.Skip("no sh")
	}
	if strings.Contains(string(out), "sk-test-123") {
		t.Fatal("child process inherited the secret")
	}
}
