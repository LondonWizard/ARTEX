package server

import (
	"errors"
	"testing"

	"github.com/bcyw/artex/sandbox"
)

func TestStrictContainmentRequiresRecordingProxy(t *testing.T) {
	t.Setenv("ARTEX_FLEET_SANDBOX", "1")
	t.Setenv("ARTEX_ATTACK_ENABLED", "0")
	m, err := NewManager(t.TempDir(), "")
	if m != nil {
		m.Close()
		t.Fatal("strict manager started without recording proxy")
	}
	if !errors.Is(err, sandbox.ErrContainmentUnproven) {
		t.Fatalf("error = %v, want ErrContainmentUnproven", err)
	}
}

func TestStrictContainmentRequiresGlobalEgressProxy(t *testing.T) {
	t.Setenv("ARTEX_FLEET_SANDBOX", "1")
	t.Setenv("ARTEX_ATTACK_ENABLED", "0")
	t.Setenv("ARTEX_GLOBAL_PROXY", "")
	m, err := NewManager(t.TempDir(), "127.0.0.1:0")
	if m != nil {
		m.Close()
		t.Fatal("strict manager started without global egress proxy")
	}
	if !errors.Is(err, sandbox.ErrContainmentUnproven) {
		t.Fatalf("error = %v, want ErrContainmentUnproven", err)
	}
}

func TestStrictContainmentRejectsUnownedScopeAtBoot(t *testing.T) {
	t.Setenv("ARTEX_FLEET_SANDBOX", "1")
	t.Setenv("ARTEX_ATTACK_ENABLED", "1")
	t.Setenv("ARTEX_GLOBAL_PROXY", "http://127.0.0.1:1")
	t.Setenv("ARTEX_SCOPE", "203.0.113.9")
	t.Setenv("ARTEX_SCOPE_OWNER", "")
	m, err := NewManager(t.TempDir(), "127.0.0.1:0")
	if m != nil {
		m.Close()
		t.Fatal("strict manager started with unowned scope")
	}
	if err == nil {
		t.Fatal("expected strict scope error")
	}
}
