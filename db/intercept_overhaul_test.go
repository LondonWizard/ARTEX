package db

import (
	"regexp"
	"testing"
)

func TestSystemPathRuleNarrowed(t *testing.T) {
	re := regexp.MustCompile(systemPathRule)
	for cmd, want := range map[string]bool{
		"rm -f /etc/passwd": true, "rm -r /usr ": true, "rm -rf / ": true, "rm '/root/.ssh'": true,
		"rm -f /tmp/out.txt": false, "rm /app/data/workspace/x": true, "rm ./x": false, "rm /home/u/x": false,
	} {
		if re.MatchString(cmd) != want {
			t.Errorf("%q: want %v", cmd, want)
		}
	}
}

func TestDeleteRulesDisabled(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var n int
	_ = d.QueryRow(`SELECT COUNT(*) FROM intercept_rules WHERE name LIKE '%DELETE%' AND enabled`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d DELETE rules still enabled", n)
	}
	_ = d.QueryRow(`SELECT COUNT(*) FROM intercept_rules WHERE enabled`).Scan(&n)
	if n == 0 {
		t.Fatal("all rules disabled -- destructive-command rules must stay")
	}
}
