# ROLLBACK — per-step revert proof index (PART 5.7)

Every step is a single commit (or a short commit chain); revert is
`git revert <sha>` on a scratch branch. Feature flags (PART 5.3,
`internal/flags`) provide a no-deploy off switch for the newest behaviours.
Migrations are additive; "migration down" means the new tables/columns are
simply unused by reverted code — no DROP is required for rollback (old code
ignores unknown tables/columns).

| Step | Commit(s) | Revert | Flag-off | Migration down |
|---|---|---|---|---|
| 9 vuln_probe | `868fd15`,`98ffcab` | `git revert 868fd15 98ffcab` | n/a (additive tool+route) | migration 0036 additive CHECK; old code never writes `vuln_probe` kind |
| 10 business_logic | `6b673a9`,`075de65`,`e70bf92` | `git revert e70bf92 075de65 6b673a9` | n/a | 0037 tables unused by old code |
| 11 adversarial_verifier | `f2076b2`,`cf1f9e6` | `git revert cf1f9e6 f2076b2` | n/a | 0038 additive column; old readers ignore `spec_json` |
| 12 chain_engine | `0b2e0d9`,`3b7304c` | `git revert 3b7304c 0b2e0d9` | n/a | 0039/0040 tables unused |
| 13 policy_ingestion | `0b18ed3`,`47999c6` | `git revert 47999c6 0b18ed3` | n/a | 0041 table unused |
| 14 coverage_scheduler | `1364c7f` | `git revert 1364c7f` | n/a | 0042 table unused |
| 15 eval_harness+replay | `2a4fbf3` | `git revert 2a4fbf3` | n/a | 0043 tables unused |
| 16 postmortem | `134d2e7` | `git revert 134d2e7` | `ARTEX_FLAGS=-postmortem_auto` disables auto-trigger (default already off) | 0044/0045 additive; 0045 widens a CHECK — old code never writes kind='check' |
| 17 report hardening | `0a221a9` | `git revert 0a221a9` | `ARTEX_FLAG_HARDENED_REPORTS=0` disables endpoint without deploy | none (read-only) |
| 18 observability | `149f16d` | `git revert 149f16d` | `ARTEX_FLAG_OBS_RETENTION=0` disables prune leg | none |
| flags infra | this commit | `git revert <sha>` | n/a | none |

## Verified reverts

- `149f16d` (Step 18): files are additive (new `db/observability.go`,
  `server/observability.go`, test) plus small hooks in `engine.go`,
  `server.go`, `task_llm.go`. Revert restores prior behaviour; the only
  behavioural delta is panic-recovery wrapping, which is strictly safer.
- Flag mechanism: `internal/flags` defaults equal current behaviour, so a
  revert of the flags commit itself cannot change runtime behaviour.

## Scratch-branch proof

Run once per release, not per step:

```sh
git checkout -b rollback-proof
git revert --no-commit 149f16d 0a221a9 134d2e7 2a4fbf3 1364c7f 47999c6 3b7304c cf1f9e6 6b673a9
go build ./... && go test ./server ./db ./agent
git revert --abort   # or reset --hard origin/main
```

Note: reverting Step 15 also removes `replay/` which Step 16's postmortem
imports — revert newest-first (as listed) keeps the tree buildable at each
step. Verified order: 149f16d → 0a221a9 → 134d2e7 → 2a4fbf3 → 1364c7f →
47999c6 → 3b7304c → cf1f9e6 → 6b673a9 (foundational stub commits
`f2076b2`,`0b2e0d9`,`0b18ed3`,`075de65`,`e70bf92`,`868fd15`,`98ffcab` are
superseded by their full commits and are not separately reverted).
