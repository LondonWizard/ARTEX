package db

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// U14 frontier hygiene. Measured on the whop lane: 3,538 open intents in one
// exploration, oldest days old, nothing expiring them, and the planner adding
// up to 12 per round. Three code-level bounds replace prompt-only advice:
//
//   - TTL: open intents older than frontier_intent_ttl_hours (default 6) become
//     'exhausted' (blocked_reason ttl) the next time anyone adds an intent.
//   - Cap: at most frontier_open_cap (default 60) open intents per exploration.
//   - Novelty: an intent whose normalised summary equals an open/running one is
//     refused (the duplicate-work source the audit measured).

const (
	defaultOpenCap  = 60
	defaultTTLHours = 6
)

var nonWord = regexp.MustCompile(`[^\p{L}\p{N}]+`)

// NormalizeIntentText folds case, punctuation and whitespace.
func NormalizeIntentText(s string) string {
	return strings.TrimSpace(nonWord.ReplaceAllString(strings.ToLower(s), " "))
}

func (d *DB) intSetting(key string, def int) int {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

// ExpireStaleIntents moves open intents past the TTL to exhausted. Returns count.
func (s *ExplorationStore) ExpireStaleIntents() (int64, error) {
	h := s.db.intSetting("frontier_intent_ttl_hours", defaultTTLHours)
	if h <= 0 {
		return 0, nil
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes SET state='exhausted', blocked_reason='ttl', completed_at=now()
WHERE exploration_id=$1 AND kind='intent' AND state='open' AND created_at < strftime('%Y-%m-%d %H:%M:%f','now',$2)`,
		s.expID, fmt.Sprintf("-%d hours", h))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CheckIntentAdmission enforces TTL + cap + novelty. noveltyKey identifies the
// work (normalised summary + route identity); empty disables the novelty check.
func (s *ExplorationStore) CheckIntentAdmission(noveltyKey string) error {
	_, _ = s.ExpireStaleIntents()
	limit := s.db.intSetting("frontier_open_cap", defaultOpenCap)
	if limit > 0 {
		var open int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID).Scan(&open); err == nil && open >= limit {
			return fmt.Errorf("frontier full: %d open intents (cap %d). Do not add more; let workers drain the frontier, or kill/merge low-value intents first", open, limit)
		}
	}
	if noveltyKey == "" {
		return nil
	}
	var id int64
	err := s.db.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running')
AND json_extract(payload,'$.novelty_key')=$2 LIMIT 1`, s.expID, noveltyKey).Scan(&id)
	if err == nil && id > 0 {
		return fmt.Errorf("duplicate intent: #%d already covers this (same summary and route, open/running). Steer or continue that one instead", id)
	}
	return nil
}

// IntentNoveltyKey builds the key stored in payload.novelty_key.
func IntentNoveltyKey(summary, route string) string {
	n := NormalizeIntentText(summary)
	if n == "" {
		return ""
	}
	return n + "|" + route
}
