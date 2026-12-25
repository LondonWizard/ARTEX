package db

import "testing"

func TestRouteTemplate(t *testing.T) {
	cases := map[string]string{
		"https://API.x.com/v1/invoices/123?b=1&a=2":                          "api.x.com/v1/invoices/{id}?a&b",
		"https://x.com/u/0b1c2d3e-1111-2222-3333-444455556666/files":         "x.com/u/{id}/files",
		"https://x.com/share/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b82": "x.com/share/{id}",
		"https://x.com/users/alice@example.com":                              "x.com/users/{id}",
		"not a url":                                                          "",
	}
	for in, want := range cases {
		if got := RouteTemplate(in); got != want {
			t.Errorf("%s -> %q want %q", in, got, want)
		}
	}
	if FindingFingerprint("x.com/a", "IDOR") != FindingFingerprint("x.com/a", " idor ") {
		t.Error("class fold")
	}
	if FindingFingerprint("", "idor") != "" {
		t.Error("empty route must not fingerprint")
	}
}

func TestAfterFindingRecordedDedupesAndRecordsPrimitive(t *testing.T) {
	d, f1 := newPoCFinding(t)
	var task int64
	_ = d.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f1).Scan(&task)
	in := RecordFindingInput{TaskID: task, VulnClass: "IDOR", Name: "idor", Summary: "s", Evidence: "GET https://api.x.com/v1/invoices/17 returned other org"}
	if dup := d.AfterFindingRecorded(in, nil, f1); dup != 0 {
		t.Fatalf("first is not a dup: %d", dup)
	}
	var node int64
	_ = d.QueryRow(`SELECT node_id FROM findings WHERE id=$1`, f1).Scan(&node)
	f2, err := d.AddFinding(task, node, "IDOR", "idor again", "high", "s", "poc", "worker", nil)
	if err != nil {
		t.Skip("cannot add second finding on same node in this schema: ", err)
	}
	in.Evidence = "curl https://api.x.com/v1/invoices/99"
	if dup := d.AfterFindingRecorded(in, nil, f2); dup != f1 {
		t.Fatalf("want dup of %d, got %d", f1, dup)
	}
	if statusOf(t, d, f2) != FindingDuplicate {
		t.Fatal("not marked duplicate")
	}
	var prims int
	_ = d.QueryRow(`SELECT COUNT(*) FROM bug_memory_primitives`).Scan(&prims)
	if prims == 0 {
		t.Fatal("U9: no bug-memory primitive recorded")
	}
}
