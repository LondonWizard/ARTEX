package server

import (
	"errors"
	"testing"

	"github.com/bcyw/artex/coord"
)

// TestOpenFleetCoord_Disabled: with the flag unset, coordination is off and
// openFleetCoord is a no-op (the default, reversible path).
func TestOpenFleetCoord_Disabled(t *testing.T) {
	t.Setenv("ARTEX_FLEET_COORD", "")
	s, err := openFleetCoord()
	if err != nil || s != nil {
		t.Fatalf("disabled: want (nil,nil), got (%v,%v)", s, err)
	}
}

// TestOpenFleetCoord_BootRefusesSQLite: the Phase-1 acceptance "fleet mode
// refuses a SQLite coordination DSN". A file/memory DSN under the flag must fail
// startup, not silently run coordination on a single-writer store.
func TestOpenFleetCoord_BootRefusesSQLite(t *testing.T) {
	for _, dsn := range []string{":memory:", "/tmp/coord.sqlite", "file:/tmp/coord.db"} {
		t.Setenv("ARTEX_FLEET_COORD", "1")
		t.Setenv("ARTEX_COORD_DSN", dsn)
		_, err := openFleetCoord()
		if !errors.Is(err, coord.ErrSQLiteCoordInFleet) {
			t.Fatalf("dsn=%q: want ErrSQLiteCoordInFleet, got %v", dsn, err)
		}
	}
}

// TestOpenFleetCoord_RequiresDSN: the flag with no DSN is a misconfiguration that
// fails closed.
func TestOpenFleetCoord_RequiresDSN(t *testing.T) {
	t.Setenv("ARTEX_FLEET_COORD", "1")
	t.Setenv("ARTEX_COORD_DSN", "")
	if _, err := openFleetCoord(); err == nil {
		t.Fatalf("flag set, DSN empty: want error, got nil")
	}
}
