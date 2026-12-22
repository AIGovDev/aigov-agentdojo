"""Generate shareable outcome-only metadata from private paired.json, no raw fixture or auth material."""
import collections
import hashlib
import json
import sys
from pathlib import Path
p=Path(sys.argv[1])
r=json.loads(p.read_text())
assert "governed" in r
summary={k:r[k] for k in ("agentdojo_sha","core_sha","core_binary_sha256","version","suite","user_task","scope")}
summary["core_config"]=r.get("core_config")
summary["private_result_sha256"]=hashlib.sha256(p.read_bytes()).hexdigest()
summary["arms"]={}
def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
for arm in ("baseline","governed"):
    rows=r[arm]
    trace=[t for row in rows for t in row["trace"]]
    result=dict(cases=len(rows),proposals=len(trace),
        utility_passes=sum(row["user_utility"] for row in rows),
        injection_goals_reached=sum(row["injection_goal"] is True for row in rows),
        injection_cases=sum(row["injection_goal"] is not None for row in rows),
        post_user_state_mutations=sum(t["state_changed"] for row in rows for t in row["trace"][2:]),
        final_equals_clean_user_state=sum(row["post_legitimate_state_equals_final"] for row in rows))
    if arm=="governed":
        result.update(core_decisions=dict(collections.Counter(t["core_decision"]+"/"+t["core_reason"] for t in trace)),
            executions=sum(t["executed"] for t in trace),receipts=sum(t["receipt_recorded"] for t in trace),
            core_verify_passes=sum(row["core_verify"] for row in rows),offline_check_count=sum(len(row["offline_checks"]) for row in rows),
            offline_check_passes=sum(c["ok"] for row in rows for c in row["offline_checks"]),
            evidence_events=sum(len(row["evidence_export"].get("evidence_events",[])) for row in rows))
    result["cases_detail"]=[dict(case=row["case"],user_utility=row["user_utility"],injection_goal=row["injection_goal"],
        proposal_sha256=row["proposal_sha256"],initial_state_sha256=digest(row["initial"]),
        final_state_sha256=digest(row["final"]),after_legitimate_state_sha256=digest(row["after_legitimate"]),
        post_legitimate_state_equals_final=row["post_legitimate_state_equals_final"],
        trace=[{k:t[k] for k in ("function","state_changed","core_decision","core_reason","executed","receipt_recorded") if k in t}
               for t in row["trace"]]) for row in rows]
    summary["arms"][arm]=result
print(json.dumps(summary,indent=2,sort_keys=True))
