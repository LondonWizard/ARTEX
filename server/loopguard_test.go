package server

import "testing"

func TestLoopGuardNormalisesDigits(t *testing.T) {
	g := newLoopGuard()
	for i := 1; i <= 5; i++ {
		n := g.observe("Bash", `Bash {"command": "curl https://x/api/items/`+string(rune('0'+i))+`?ts=17966`+string(rune('0'+i))+`"}`)
		if n != i {
			t.Fatalf("call %d counted %d", i, n)
		}
	}
	if g.observe("Bash", `Bash {"command": "nmap x"}`) != 1 {
		t.Fatal("different call must start at 1")
	}
	if g.observe("", "x") != 0 {
		t.Fatal("empty tool ignored")
	}
}
