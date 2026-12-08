# ARTEX overhaul deploy (r740)
- artex.env (0600, not in git): OPENAI_API_KEY=<openrouter key>, ARTEX_LLM_EXTRA_BODY=<provider pin JSON>, ARTEX_REQUIRED_HEADERS=<JSON>.
- ARTEX_SCOPE must list EXACT hosts (suffix match). Never a whole shared zone.
- Egress: sidecar -> mainbox artex-egress-forward.service (192.168.50.50:13128, r740-only) -> Mullvad netns CONNECT proxy.
- Start: docker compose up -d --build; UI on r740 127.0.0.1:18787. Preflight exit 78 = refused.
- llm.env (0600, not in git): LLMGW_API_KEY=<openrouter key>. artex.env must NOT contain the real key (U29b).
