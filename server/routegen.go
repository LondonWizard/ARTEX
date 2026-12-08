package server

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// routegen infers UNLINKED route candidates from the routes a host has already
// served, so host-side discovery (route_discovery.go) can probe for the
// endpoints no page or response links to -- exports, bulk/batch ops, previews,
// admin/internal twins, v2 copies -- where medium-difficulty authz/input bugs
// live. It is a faithful Go port of skills/route-inference/scripts/routegen.py
// (the opt-in LLM skill, which workers rarely invoke): it builds candidates from
// the target's OWN structure (observed prefixes x observed+standard vocabulary,
// collection items, and version/namespace twins), ranks API-shaped bases first,
// excludes already-observed paths, and caps the output. It names nothing
// specific to any one target -- it is a generic vocabulary.

var rgActions = strings.Fields(`export exports import imports bulk batch search query filter preview render download downloads upload uploads
attachments files file sync report reports stats statistics summary history audit audit-log logs activity events admin
internal private debug config configuration settings preferences options webhooks webhook callback callbacks hooks test
verify validate check confirm approve approval approvals reject cancel void refund refunds reset invite invites share
shares sharing token tokens keys api-keys apikeys secret secrets credentials sessions members users roles permissions
notes comments templates template schedule scheduled jobs tasks queue retry replay resend simulate dry-run estimate quote
convert merge split clone copy duplicate archive restore transfer move assign link unlink metadata meta raw full detail
details legacy old new next beta v2 v3 health status ping metrics version info me self current all count export.csv
export.json csv json xml pdf print feed rss lookup resolve fetch proxy redirect url image avatar thumbnail notify
notifications messages email emails sms otp mfa 2fa recovery backup backups snapshot snapshots migrate import-status
graphql openapi.json swagger.json docs api-docs schema recent latest pending public shared bulk-import bulk-export
bulk-update bulk-delete`)

var rgResources = strings.Fields(`files documents docs templates shares password passwords account accounts users user admin settings config
features flags feature-flags reports exports imports invoices payments payouts transfers orders customers teams members
orgs organizations companies projects tickets webhooks tokens keys sessions auth oauth sso billing subscriptions plans
notifications messages uploads attachments media images logs audit jobs tasks search internal debug system health metrics
backup backups console support partners integrations apps vendors approvals workflows roles permissions groups invites
profile me wallet wallets ledger transactions refunds credits coupons discounts employees directory people records data
storage assets content pages posts comments reviews events calendar schedule devices`)

var rgTop = strings.Fields(`export import download upload preview search reset verify confirm status history stats settings config share
recent bulk bulk-import batch approve cancel refund invite token keys admin`)

var rgTwins = map[string][]string{
	"v1": {"v2", "v0", "v3", "internal", "beta"}, "v2": {"v1", "v3"},
	"api": {"internal", "admin", "private", "_api"}, "public": {"internal", "private", "admin"},
	"user": {"admin"}, "users": {"admin"}, "app": {"admin", "internal"},
}

var rgIDLike = regexp.MustCompile(`(?i)^(\d+|[0-9a-f]{8,}|[0-9a-f-]{36}|[A-Za-z0-9_-]{22,})$`)
var rgWord = regexp.MustCompile(`^[A-Za-z0-9_-]{2,40}$`)

func rgNorm(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	var p string
	if strings.Contains(line, "://") {
		if u, err := url.Parse(line); err == nil {
			p = u.Path
		}
	} else {
		p = line
		if i := strings.IndexAny(p, "?#"); i >= 0 {
			p = p[:i]
		}
	}
	p = "/" + strings.Trim(p, "/")
	if len(p) >= 300 {
		return "", false
	}
	return p, true
}

// routegenCandidates mirrors routegen.py main(): observed paths/URLs in, ranked
// candidate paths (no leading slash) out, capped at max.
func routegenCandidates(observed []string, max int) []string {
	if max <= 0 {
		max = 6000
	}
	seen := map[string]bool{}
	prefixes := map[string]bool{}
	words := map[string]bool{}
	items := map[string]string{} // collection path -> representative item path

	for _, line := range observed {
		p, ok := rgNorm(line)
		if !ok {
			continue
		}
		seen[p] = true
		var segs []string
		for _, s := range strings.Split(p, "/") {
			if s != "" {
				segs = append(segs, s)
			}
		}
		for i, s := range segs {
			if rgIDLike.MatchString(s) {
				if i > 0 {
					coll := "/" + strings.Join(segs[:i], "/")
					if _, ok := items[coll]; !ok {
						items[coll] = "/" + strings.Join(segs[:i+1], "/")
					}
				}
				break // deeper segments hang off a concrete item; its collection is enough
			}
			if rgWord.MatchString(s) {
				words[s] = true
			}
			prefixes["/"+strings.Join(segs[:i+1], "/")] = true
		}
	}

	out := []string{}
	outset := map[string]bool{}
	reSlash := regexp.MustCompile(`/+`)
	add := func(path string) {
		path = reSlash.ReplaceAllString(path, "/")
		if !seen[path] && !outset[path] {
			outset[path] = true
			out = append(out, path)
		}
	}

	collSet := map[string]bool{}
	for c := range items {
		collSet[c[strings.LastIndex(c, "/")+1:]] = true
	}
	isAPI := func(b string) bool {
		lb := strings.ToLower(b)
		for _, x := range []string{"/api", "/v1", "/v2", "/internal", "/admin", "/graphql", "/rest"} {
			if strings.Contains(lb, x) {
				return true
			}
		}
		return false
	}
	rank := func(b string) (int, int, int, string) {
		a := 1
		if isAPI(b) {
			a = 0
		}
		c := 1
		if _, ok := items[b]; ok {
			c = 0
		}
		return a, c, strings.Count(b, "/"), b
	}
	less := func(x, y string) bool {
		a1, b1, c1, d1 := rank(x)
		a2, b2, c2, d2 := rank(y)
		if a1 != a2 {
			return a1 < a2
		}
		if b1 != b2 {
			return b1 < b2
		}
		if c1 != c2 {
			return c1 < c2
		}
		return d1 < d2
	}

	// bases = sorted(prefixes|{"/"}) then first 400, + first 200 collection items
	var baseList []string
	baseList = append(baseList, "/")
	for p := range prefixes {
		baseList = append(baseList, p)
	}
	sort.Slice(baseList, func(i, j int) bool { return less(baseList[i], baseList[j]) })
	if len(baseList) > 400 {
		baseList = baseList[:400]
	}
	var collItems []string
	for c := range items {
		collItems = append(collItems, c)
	}
	sort.Slice(collItems, func(i, j int) bool { return less(collItems[i], collItems[j]) })
	for i, c := range collItems {
		if i >= 200 {
			break
		}
		baseList = append(baseList, items[c])
	}

	// sorted observed words
	var sortedWords []string
	for w := range words {
		sortedWords = append(sortedWords, w)
	}
	sort.Strings(sortedWords)

	// 1) twins of observed prefixes, applied to observed routes
	var seenPaths []string
	for p := range seen {
		seenPaths = append(seenPaths, p)
	}
	sort.Strings(seenPaths)
	for _, p := range seenPaths {
		segs := strings.Split(strings.Trim(p, "/"), "/")
		for i, s := range segs {
			for _, alt := range rgTwins[strings.ToLower(s)] {
				ns := append([]string{}, segs[:i]...)
				ns = append(ns, alt)
				ns = append(ns, segs[i+1:]...)
				add("/" + strings.Join(ns, "/"))
			}
		}
	}

	// 2) two-level <resource>/<action> under each API root and the site root
	var roots []string
	roots = append(roots, "/")
	var apiBases []string
	for p := range prefixes {
		if strings.Count(p, "/") <= 2 && isAPI(p) {
			apiBases = append(apiBases, p)
		}
	}
	sort.Slice(apiBases, func(i, j int) bool { return less(apiBases[i], apiBases[j]) })
	for i, b := range apiBases {
		if i >= 2 {
			break
		}
		roots = append(roots, b)
	}
	// own vocabulary first (collection-like words), then generic resources
	own := append([]string{}, sortedWords...)
	sort.SliceStable(own, func(i, j int) bool {
		oi := !collSet[own[i]]
		oj := !collSet[own[j]]
		if oi != oj {
			return !oi // collection words first
		}
		return i < j
	})
	nouns := dedupKeep(append(append([]string{}, firstN(own, 60)...), append(rgResources, afterN(own, 60)...)...))
	if len(nouns) > 220 {
		nouns = nouns[:220]
	}
	actionSets := [][]string{rgTop, exclude(rgActions, rgTop)}
	for _, acts := range actionSets {
		for _, n := range nouns {
			for _, r := range roots {
				base := "/" + n
				if r != "/" {
					base = strings.TrimRight(r, "/") + "/" + n
				}
				add(base)
				for _, w := range acts {
					add(base + "/" + w)
				}
			}
		}
	}

	// 3) base x standard actions (all observed bases), then base x the target's own vocab
	vocabSets := [][]string{rgActions, exclude(sortedWords, rgActions)}
	for _, vs := range vocabSets {
		for _, b := range baseList {
			for _, w := range vs {
				if b == "/" {
					add("/" + w)
				} else {
					add(strings.TrimRight(b, "/") + "/" + w)
				}
			}
		}
	}

	if len(out) > max {
		out = out[:max]
	}
	res := make([]string, 0, len(out))
	for _, p := range out {
		res = append(res, strings.TrimLeft(p, "/"))
	}
	return res
}

// ---------------------------------------------------------------------------
// routegen v2 (leg 5). Same GENERIC vocabulary and inputs as routegenCandidates;
// two measured changes over the leg-4 ordering:
//   (1) template-normalize observed paths before twinning, so a version/namespace
//       twin is generated once per route TEMPLATE, not once per concrete id. On a
//       crawled app the leg-4 generator emitted a twin of every /coll/<id>/... URL
//       and those per-id duplicates filled the whole probe budget (measured: the
//       first item-level-action candidate began at #57 on docs, #3717 on pay).
//   (2) emit candidate FAMILIES by round-robin interleave into the cap, so no one
//       family (twins) starves the others (item-level actions, base x action,
//       api-root x noun x action) within the budget.
// Output contract is identical: ranked candidate paths, no leading slash, no dupes,
// observed paths excluded, capped at max. Names nothing app-specific.

// rgTemplateSeg reports whether a path segment is an id-like value (to be
// collapsed to a placeholder when templating).
func rgTemplateSeg(s string) bool { return rgIDLike.MatchString(s) }

// routegenCandidatesV2 is the leg-5 generator. See the block comment above.
func routegenCandidatesV2(observed []string, max int) []string {
	if max <= 0 {
		max = 20000
	}
	seen := map[string]bool{}         // exact observed paths (exclude from output)
	prefixes := map[string]bool{}     // observed non-id prefixes
	words := map[string]bool{}        // observed path words (own vocabulary)
	items := map[string]string{}      // collection path -> representative concrete item path
	collSet := map[string]bool{}      // last segment of each collection with a concrete item
	tmplReps := map[string][]string{} // route template -> representative concrete segments (first seen)

	for _, line := range observed {
		p, ok := rgNorm(line)
		if !ok {
			continue
		}
		seen[p] = true
		var segs []string
		for _, s := range strings.Split(p, "/") {
			if s != "" {
				segs = append(segs, s)
			}
		}
		// template of the full path, remembering the first concrete value seen for
		// each id-like position so twins stay probeable.
		tmpl := make([]string, len(segs))
		for i, s := range segs {
			if rgTemplateSeg(s) {
				tmpl[i] = "{id}"
			} else {
				tmpl[i] = s
			}
		}
		tk := "/" + strings.Join(tmpl, "/")
		if _, ok := tmplReps[tk]; !ok {
			tmplReps[tk] = segs // first concrete realisation of this template
		}
		for i, s := range segs {
			if rgTemplateSeg(s) {
				if i > 0 {
					coll := "/" + strings.Join(segs[:i], "/")
					if _, ok := items[coll]; !ok {
						items[coll] = "/" + strings.Join(segs[:i+1], "/")
						collSet[segs[i-1]] = true
					}
				}
				break
			}
			if rgWord.MatchString(s) {
				words[s] = true
			}
			prefixes["/"+strings.Join(segs[:i+1], "/")] = true
		}
	}

	reSlash := regexp.MustCompile(`/+`)
	norm := func(path string) string { return reSlash.ReplaceAllString(path, "/") }

	// Ranking helpers reused from v1 semantics (API-shaped bases first).
	isAPI := func(b string) bool {
		lb := strings.ToLower(b)
		for _, x := range []string{"/api", "/v1", "/v2", "/internal", "/admin", "/graphql", "/rest"} {
			if strings.Contains(lb, x) {
				return true
			}
		}
		return false
	}
	less := func(x, y string) bool {
		ax, ay := 1, 1
		if isAPI(x) {
			ax = 0
		}
		if isAPI(y) {
			ay = 0
		}
		if ax != ay {
			return ax < ay
		}
		if cx, cy := strings.Count(x, "/"), strings.Count(y, "/"); cx != cy {
			return cx < cy
		}
		return x < y
	}

	var sortedWords []string
	for w := range words {
		sortedWords = append(sortedWords, w)
	}
	sort.Strings(sortedWords)

	// bases: observed non-id prefixes, API-shaped first.
	var baseList []string
	baseList = append(baseList, "/")
	for p := range prefixes {
		baseList = append(baseList, p)
	}
	sort.Slice(baseList, func(i, j int) bool { return less(baseList[i], baseList[j]) })
	if len(baseList) > 400 {
		baseList = baseList[:400]
	}

	var collItems []string
	for c := range items {
		collItems = append(collItems, c)
	}
	sort.Slice(collItems, func(i, j int) bool { return less(collItems[i], collItems[j]) })

	// api roots (<=2 segments, API-shaped) + site root
	var apiBases []string
	for p := range prefixes {
		if strings.Count(p, "/") <= 2 && isAPI(p) {
			apiBases = append(apiBases, p)
		}
	}
	sort.Slice(apiBases, func(i, j int) bool { return less(apiBases[i], apiBases[j]) })
	roots := []string{"/"}
	for i, b := range apiBases {
		if i >= 2 {
			break
		}
		roots = append(roots, b)
	}

	// nouns: own collection-like words first, then generic resources.
	own := append([]string{}, sortedWords...)
	sort.SliceStable(own, func(i, j int) bool {
		return collSet[own[i]] && !collSet[own[j]]
	})
	nouns := dedupKeep(append(append([]string{}, firstN(own, 60)...), append(rgResources, afterN(own, 60)...)...))
	if len(nouns) > 220 {
		nouns = nouns[:220]
	}

	// ---- build each FAMILY as its own ordered list -----------------------
	// F1: template twins -- one per template, id positions filled by the first
	// concrete value, so 200 /coll/<id>/share collapse to one twin.
	var fTwins []string
	var tmplKeys []string
	for tk := range tmplReps {
		tmplKeys = append(tmplKeys, tk)
	}
	sort.Strings(tmplKeys)
	for _, tk := range tmplKeys {
		reps := tmplReps[tk]
		tsegs := strings.Split(strings.Trim(tk, "/"), "/")
		for i, ts := range tsegs {
			base := ts
			if ts == "{id}" {
				base = "" // the twin is of a non-id segment
			}
			for _, alt := range rgTwins[strings.ToLower(base)] {
				ns := make([]string, len(tsegs))
				for j := range tsegs {
					if tsegs[j] == "{id}" {
						ns[j] = reps[j] // concrete id
					} else {
						ns[j] = tsegs[j]
					}
				}
				ns[i] = alt
				fTwins = append(fTwins, norm("/"+strings.Join(ns, "/")))
			}
		}
	}

	// F2: item-level actions on each collection's representative item.
	var fItem []string
	itemActs := dedupKeep(append(append([]string{}, rgTop...), rgActions...))
	for i, c := range collItems {
		if i >= 200 {
			break
		}
		it := strings.TrimRight(items[c], "/")
		for _, w := range itemActs {
			fItem = append(fItem, norm(it+"/"+w))
		}
	}

	// F3: base x top-action (small, high-value action set over all bases).
	var fBaseTop []string
	for _, b := range baseList {
		for _, w := range rgTop {
			if b == "/" {
				fBaseTop = append(fBaseTop, norm("/"+w))
			} else {
				fBaseTop = append(fBaseTop, norm(strings.TrimRight(b, "/")+"/"+w))
			}
		}
	}

	// F4: api-root x noun x action (two-level resource/action under API roots).
	var fRootNoun []string
	actionSets := [][]string{rgTop, exclude(rgActions, rgTop)}
	for _, acts := range actionSets {
		for _, n := range nouns {
			for _, r := range roots {
				base := "/" + n
				if r != "/" {
					base = strings.TrimRight(r, "/") + "/" + n
				}
				fRootNoun = append(fRootNoun, norm(base))
				for _, w := range acts {
					fRootNoun = append(fRootNoun, norm(base+"/"+w))
				}
			}
		}
	}

	// F5: base x remaining actions, then base x own words (the long tail).
	var fTail []string
	vocabSets := [][]string{exclude(rgActions, rgTop), exclude(sortedWords, rgActions)}
	for _, vs := range vocabSets {
		for _, b := range baseList {
			for _, w := range vs {
				if b == "/" {
					fTail = append(fTail, norm("/"+w))
				} else {
					fTail = append(fTail, norm(strings.TrimRight(b, "/")+"/"+w))
				}
			}
		}
	}

	// ---- round-robin interleave into the cap -----------------------------
	families := [][]string{fTwins, fItem, fBaseTop, fRootNoun, fTail}
	out := []string{}
	outset := map[string]bool{}
	add := func(path string) bool {
		if seen[path] || outset[path] {
			return false
		}
		outset[path] = true
		out = append(out, path)
		return len(out) >= max
	}
	idx := make([]int, len(families))
	for {
		progressed := false
		for fi := range families {
			fam := families[fi]
			for idx[fi] < len(fam) {
				c := fam[idx[fi]]
				idx[fi]++
				progressed = true
				if add(c) {
					goto done
				}
				break // one candidate per family per round
			}
		}
		if !progressed {
			break
		}
	}
done:
	res := make([]string, 0, len(out))
	for _, p := range out {
		res = append(res, strings.TrimLeft(p, "/"))
	}
	return res
}

func firstN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
func afterN(s []string, n int) []string {
	if len(s) <= n {
		return nil
	}
	return s[n:]
}
func dedupKeep(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
func exclude(s, remove []string) []string {
	rm := map[string]bool{}
	for _, r := range remove {
		rm[r] = true
	}
	var out []string
	for _, v := range s {
		if !rm[v] {
			out = append(out, v)
		}
	}
	return out
}
