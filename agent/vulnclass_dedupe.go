package agent

import "github.com/bcyw/artex/db"

// Wire the finding-dedupe fingerprint (db package) to the hot-loaded vulnclass
// folder, so a bug reported twice under differently-spelled or differently-
// languaged class labels ("idor" / "越权访问" / "Broken Object Level Auth")
// fingerprints identically and the second is marked a duplicate. db cannot
// import agent (import cycle), so it exposes an injectable hook that defaults to
// the identity; this init() installs the real folder. Leg-4 item 4a.
func init() {
	db.VulnClassNormalizer = SrcFoldVulnClass
}
