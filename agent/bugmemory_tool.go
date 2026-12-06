package agent

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
)

// recallBugMemory lets the planner (and a worker building a specific exploit)
// consult ARTEX's durable, CROSS-target bug memory: reusable exploit primitives
// distilled from prior findings (a leaked key, an IDOR, an open redirect, an auth
// gap, SSRF, …), each with how often it has recurred and what higher-impact bugs
// it is known to chain into. The planner uses this to plan intents that CHAIN a
// known primitive into a new multi-step finding on the current target, instead of
// exploring every target from scratch. See db/bugmemory.go.
func (t *ToolSet) recallBugMemory() actool.CoreTool {
	return readTool(
		"recall_bug_memory",
		"查询 ARTEX 的【跨目标漏洞记忆】：从过往发现中沉淀的可复用利用原语(leaked_key/idor/open_redirect/"+
			"token_theft/auth_gap/ssrf/sqli/ssti/… )及它们已知能串联成的更高危漏洞(chains_into)。"+
			"规划新目标时先调它：看哪些原语在同类技术栈/同公司反复出现(times_seen)，"+
			"并据 chains 把已知原语串成新的多步利用意图(如 leaked_key→枚举→提权、open_redirect→窃取令牌→接管账户)。\n"+
			"可选过滤：kind(原语类型)、tech(技术/厂商，如 supabase/jwt/s3)、limit(默认12)。返回 {primitives:[{kind,title,tech,times_seen,chains_into,severity,confirmation}], chains:[{from_kind,to_kind,rationale,weight}]}。confirmation=confirmed 表示已被确定性 oracle(+反向对照)验证、可作为链条前提；likely/unknown 仅为候选。",
		obj(map[string]any{
			"kind":  str("按原语类型过滤(可选)，如 leaked_key/idor/ssrf/auth_gap/open_redirect/sqli…"),
			"tech":  str("按技术/厂商过滤(可选)，如 supabase/jwt/s3/graphql/nginx…"),
			"limit": intp("返回上限(可选，默认 12，最大 50)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("recall_bug_memory 需要任务上下文(当前无 exploration)"), nil
			}
			var a struct {
				Kind  string `json:"kind"`
				Tech  string `json:"tech"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			recall, err := t.ts.RecallBugMemory(a.Kind, a.Tech, a.Limit)
			if err != nil {
				return actool.Errorf("查询漏洞记忆失败: " + err.Error()), nil
			}
			return jsonResult(recall)
		},
	)
}
