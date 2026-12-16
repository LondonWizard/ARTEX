//go:build linux

package sandbox

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func validNetnsTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("ARTEX_SCOPE_OWNER", "task:1")
	t.Setenv("ARTEX_NETNS_GATEWAY", "192.168.50.60")
	t.Setenv("ARTEX_NETNS_HOST_INTERFACE", "eth0")
	t.Setenv("ARTEX_NETNS_SUBNET", "10.99.64.0/18")
	t.Setenv("ARTEX_NETNS_SCOPE", "203.0.113.5/32")
	t.Setenv("ARTEX_NETNS_DNS", "")
	t.Setenv("ARTEX_RECORDING_PROXY_ADDR", "127.0.0.1:8788")
	t.Setenv("ARTEX_NETNS_CAPTURE_DIR", t.TempDir())
	a := map[string]any{"daita": true, "lockdown": true, "exit_ip": "198.51.100.10", "checked_at": float64(time.Now().Unix())}
	data, _ := json.Marshal(a)
	path := filepath.Join(t.TempDir(), "daita.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_DAITA_ATTESTATION_FILE", path)
}

func TestNetnsConfigRefusesEmptyBroadAndPrivateScope(t *testing.T) {
	for _, tc := range []struct{ name, scope string }{
		{"empty", ""},
		{"broad", "203.0.113.0/23"},
		{"private", "192.168.50.92/32"},
		{"metadata", "169.254.169.254/32"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validNetnsTestEnv(t)
			t.Setenv("ARTEX_NETNS_SCOPE", tc.scope)
			_, err := loadNetnsConfig()
			if !errors.Is(err, ErrContainmentUnproven) {
				t.Fatalf("scope %q: err=%v", tc.scope, err)
			}
		})
	}
}

func TestNetnsConfigRefusesStaleAttestationAndInvalidPool(t *testing.T) {
	validNetnsTestEnv(t)
	t.Setenv("ARTEX_NETNS_SUBNET", "10.99.64.0/30")
	if _, err := loadNetnsConfig(); !errors.Is(err, ErrContainmentUnproven) {
		t.Fatalf("invalid pool: %v", err)
	}
	validNetnsTestEnv(t)
	path := os.Getenv("ARTEX_DAITA_ATTESTATION_FILE")
	if err := os.WriteFile(path, []byte(`{"daita":true,"lockdown":true,"exit_ip":"198.51.100.10","checked_at":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadNetnsConfig(); !errors.Is(err, ErrContainmentUnproven) {
		t.Fatalf("stale attestation: %v", err)
	}
}

func TestNetnsConfigAcceptsExplicitOwnedPublicScope(t *testing.T) {
	validNetnsTestEnv(t)
	cfg, err := loadNetnsConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.scope) != 1 || cfg.scope[0].String() != "203.0.113.5/32" {
		t.Fatalf("scope=%v", cfg.scope)
	}
}

func TestRawAttestationRequiresFreshConnectedMullvadInterface(t *testing.T) {
	validNetnsTestEnv(t)
	path := os.Getenv("ARTEX_DAITA_ATTESTATION_FILE")
	write := func(a map[string]any) {
		t.Helper()
		data, _ := json.Marshal(a)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	valid := map[string]any{"connected": true, "mullvad_interface": "wg0-mullvad", "daita": true, "lockdown": true, "exit_ip": "198.51.100.10", "checked_at": float64(time.Now().Unix())}
	write(valid)
	if err := verifyRawAttestation(); err != nil {
		t.Fatalf("valid raw attestation refused: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"disconnected", func(a map[string]any) { a["connected"] = false }},
		{"wrong interface", func(a map[string]any) { a["mullvad_interface"] = "eth0" }},
		{"DAITA off", func(a map[string]any) { a["daita"] = false }},
		{"lockdown off", func(a map[string]any) { a["lockdown"] = false }},
		{"private exit", func(a map[string]any) { a["exit_ip"] = "192.168.50.60" }},
		{"stale", func(a map[string]any) { a["checked_at"] = float64(time.Now().Unix() - 16) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := map[string]any{}
			for k, v := range valid {
				a[k] = v
			}
			tc.mutate(a)
			write(a)
			if err := verifyRawAttestation(); err == nil {
				t.Fatal("invalid raw attestation accepted")
			}
		})
	}
}
