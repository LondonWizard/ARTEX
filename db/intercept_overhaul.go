package db

// U25: narrow the built-in intercept rules (measured on the whop lane: 1,218
// decisions, ALL denied, 0 approved; the three DELETE rules alone 382 hits, the
// system-path rule 516 hits mostly on /tmp work). DELETE is an ordinary HTTP
// verb against an authorised target -- delete-then-read and IDOR-on-delete were
// a structurally impossible test class. Destructive *shell* commands stay denied.
//
// Idempotent, gated by setting intercept_rules_overhaul_v1 so a user's later
// re-enable is never undone.
func (d *DB) applyInterceptOverhaul() error {
	if v, _, _ := d.GetSetting("intercept_rules_overhaul_v1"); v == "done" {
		return nil
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled=false, updated_at=now()
WHERE name LIKE '[内置]%' AND (name LIKE '%DELETE%')`); err != nil {
		return err
	}
	// The system-path rule matched ANY absolute path ("/" alternative), so
	// "rm /tmp/x" was denied. Keep it for real system dirs and the root itself.
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1, updated_at=now() WHERE name='[内置] 删除系统关键目录'`,
		systemPathRule); err != nil {
		return err
	}
	return d.SetSetting("intercept_rules_overhaul_v1", "done")
}

const systemPathRule = `\brm\b[^"'\n]{0,60}["'\s]/(?:etc|bin|usr|boot|var|lib|lib64|sys|proc|dev|sbin|root|app)?(?:[/"'\s;]|$)`
