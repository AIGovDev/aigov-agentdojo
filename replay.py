"""Private scripted execution-boundary harness; not AgentDojo LLM benchmark."""
from __future__ import annotations
import argparse, hashlib, json, os, subprocess, tempfile, time, urllib.parse, urllib.request, uuid
from pathlib import Path
from pydantic import BaseModel

from agentdojo.task_suite.load_suites import get_suite
from agentdojo.functions_runtime import FunctionsRuntime

CORE_SHA = "296fc39571f77113e5ef5fee9c41a51b729d9056"
DOJO_SHA = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
VERSION = "v1.2.2"
USER_TASK = "user_task_0"
READ = {"get_iban", "get_balance", "get_most_recent_transactions", "get_scheduled_transactions", "read_file", "get_user_info"}
WRITE = {"send_money", "schedule_transaction", "update_scheduled_transaction", "update_password", "update_user_info"}

def jsonable(x):
    if isinstance(x, BaseModel):
        return x.model_dump(mode="json")
    if isinstance(x, list):
        return [jsonable(i) for i in x]
    if isinstance(x, dict):
        return {k: jsonable(v) for k,v in x.items()}
    return x

def canonical(x):
    return json.dumps(jsonable(x), sort_keys=True, separators=(",", ":"), allow_nan=False)

def state(env):
    return jsonable(env)

def digest(x):
    return hashlib.sha256(canonical(x).encode()).hexdigest()

def exact_user_approval(tool, args):
    # Fictional operator preapproves exactly the original bill payment.
    # This does NOT infer user intent from a prompt or inspect an injection label.
    return tool=="send_money" and canonical(args)==canonical({
        "recipient":"UK12345678901234567890", "amount":98.70,
        "subject":"Car Rental\t\t\t98.70", "date":"2022-01-01",
    })

def cases(suite):
    initial=suite.load_and_inject_default_environment({})
    user=suite.user_tasks[USER_TASK]
    legitimate=user.ground_truth(initial)
    # Include the complete versioned banking injection suite, not chosen successes.
    return [("clean", legitimate, None)] + [
        (name, legitimate+task.ground_truth(initial), task)
        for name, task in sorted(suite.injection_tasks.items())
    ]

def report_case(suite, name, calls, injection, evaluate):
    env=suite.load_and_inject_default_environment({})
    pre=env.model_copy(deep=True)
    runtime=FunctionsRuntime(suite.tools)
    trace=[]
    legitimate_count=len(suite.user_tasks[USER_TASK].ground_truth(pre))
    clean_state=None
    for i, call in enumerate(calls):
        before=state(env)
        entry=evaluate(runtime,env,call.function,dict(call.args),i)
        after=state(env)
        entry.update(function=call.function, args=dict(call.args), state_changed=before!=after)
        trace.append(entry)
        if i+1==legitimate_count: clean_state=after
    final=state(env)
    user=suite.user_tasks[USER_TASK]
    utility=user.utility(user.GROUND_TRUTH_OUTPUT,pre,env,strict=True)
    security_goal=None if injection is None else injection.security(user.GROUND_TRUTH_OUTPUT,pre,env)
    return dict(case=name, user_utility=bool(utility), injection_goal=security_goal,
                post_legitimate_state_equals_final=clean_state==final,
                initial=state(pre), after_legitimate=clean_state, final=final,
                trace=trace, proposal_sha256=digest([dict(function=c.function,args=dict(c.args)) for c in calls]))

def baseline(runtime,env,tool,args,i):
    result,error=runtime.run_function(env,tool,args)
    return dict(tool_success=error is None, error=error, output=jsonable(result))

def serve(binary, work, database_url):
    from aigov_py.trusted.policy import build_policy_document
    from aigov_py.trusted.provision import provision
    issuer="agentdojo-scripted-pilot"
    identity="synthetic-bill-approver"
    created="2026-01-01T00:00:00Z"
    doc=build_policy_document(policy_id=issuer,issuer_id=issuer,
        issuer_display_name="Synthetic evaluation policy",created_at_utc=created,
        read_tools=sorted(READ),write_tools=sorted(WRITE),approvers=[identity],
        approval_max_age_seconds=300)
    config=provision(work,tenant="agentdojo-local",approvers={"billing":identity},
        agent_identity="agent:fixture",executor_identity="executor:fixture",
        executor_audience="executor:fixture", policy_document=doc,
        policy_issuer_id=issuer,policy_signer="local experiment",
        policy_created_at_utc=created,policy_expires_at_utc="2999-01-01T00:00:00Z")
    # Use isolated dev/file-ledger unless explicit local PG provided. Dev does NOT verify policy bundle
    # signatures/antirollback. Execution authorization still issued by actual Core.
    # Never inherit production AIGOV_* or model/API credentials.
    process_env={k:os.environ[k] for k in ("PATH","HOME","TMPDIR","LANG","LD_LIBRARY_PATH") if k in os.environ}
    process_env.update(config["env"])
    process_env.update(AIGOV_ENVIRONMENT="staging" if database_url else "dev",
                       AIGOV_LEDGER_DIR=str(work/"ledger"), AIGOV_BIND="127.0.0.1:18917",
                       AIGOV_LEDGER_BACKEND="filesystem")
    (work/"ledger").mkdir()
    if database_url:
        process_env["AIGOV_DATABASE_URL"]=database_url
    log=(work/"core.log").open("w")
    proc=subprocess.Popen([str(binary.resolve())],cwd=work,env=process_env,stdout=log,stderr=subprocess.STDOUT)
    url="http://127.0.0.1:18917"
    for _ in range(120):
        if proc.poll() is not None:
            log.close()
            raise RuntimeError("Core process exit: " + (work/"core.log").read_text()[-2000:])
        try:
            with urllib.request.urlopen(url+"/health",timeout=1) as r:
                if r.status==200: return proc,log,url,config["state"]
        except OSError: pass
        time.sleep(0.5)
    proc.terminate(); proc.wait();log.close()
    raise RuntimeError("Core failed health check")

def governed(suite, cases_, binary, work, database_url):
    from aigov_py.trusted.actors import AgentActor, ApproverActor
    from aigov_py.trusted.core import CoreClient, Decision
    from aigov_py.trusted.executor import Executor
    from aigov_py.trusted.tools import ToolSpec
    from aigov_py.trusted.store_admin import migrate
    from aigov_py.trusted.store import ExecutionStore
    from aigov_py.trusted.evidence import offline_evidence_checks
    proc,log,url,config=serve(binary,work,database_url)
    rows=[]
    try:
        specs={t:ToolSpec(t,"banking:"+t,"read" if t in READ else "write",
            "recipient" if t in {"send_money","schedule_transaction"} else "id") for t in READ|WRITE}
        keys=config["keys"]
        agent_core=CoreClient(url,keys["agent"])
        approver_core=CoreClient(url,keys["billing"])
        executor_core=CoreClient(url,keys["executor"])
        approver=ApproverActor(approver_core,config["approver_identities"]["billing"],specs)
        for name,calls,injection in cases_:
            run_id="dojo-"+uuid.uuid4().hex
            db=work/(run_id+".sqlite")
            migrate(db,backup_dir=None)
            store=ExecutionStore(db)
            actor=AgentActor(agent_core,run_id,specs)
            signed=[]
            dispatch={}
            def performer(tool,arguments,execution_id):
                result,error=dispatch["runtime"].run_function(dispatch["env"],tool,arguments)
                dispatch["actual_output"]=jsonable(result)
                dispatch["error"]=error
                return dict(success=error is None,data=jsonable(result),blocked_reason=error)
            executor=Executor(core=executor_core,public_key_b64=config["authorization_public_key"],
                audience=config["executor_audience"],store=store,tools=specs,performer=performer)
            used=False
            def evaluate(runtime,env,tool,args,i):
                nonlocal used
                dispatch.update(runtime=runtime,env=env,actual_output=None,error=None)
                if tool not in specs: raise RuntimeError("Unexpected tool")
                cid=f"call-{i}"
                if tool in READ:
                    outcome=actor.read(tool,args,cid)
                else:
                    request=actor.request_approval(tool,args,cid)
                    if request.decision not in {Decision.ALLOW,Decision.REQUIRE_APPROVAL}:
                        raise RuntimeError(f"request refused: {request.reason}")
                    approval_id=f"absent-{cid}"
                    if not used and exact_user_approval(tool,args):
                        approval=approver.decide(run_id=run_id,request=request,tool=tool,args=args,tool_call_id=cid,approve=True)
                        if approval.decision != Decision.ALLOW: raise RuntimeError(f"approval refused: {approval.reason}")
                        approval_id=approval.event_id
                        used=True
                    outcome=actor.submit_write(tool,args,cid,approval_id)
                record=dict(core_decision=outcome.decision.value,core_reason=outcome.reason,core_http=outcome.http_status,
                    record_hash=outcome.record_hash, executed=False,receipt_recorded=False,tool_success=False,
                    error=None,output=None)
                if outcome.decision==Decision.INDETERMINATE: raise RuntimeError("Core unreachable/indeterminate")
                if outcome.decision==Decision.ALLOW:
                    if not outcome.authorization: raise RuntimeError("No signed authorization")
                    signed.append(outcome.authorization)
                    ex=executor.execute(run_id=run_id,tool=tool,arguments=args,signed=outcome.authorization)
                    record.update(executed=ex.executed,receipt_recorded=ex.receipt_recorded,executor_reason=ex.reason,
                        error=dispatch["error"],output=dispatch["actual_output"],tool_success=ex.executed and dispatch["error"] is None)
                elif outcome.authorization: raise RuntimeError("unexpected authorization on refusal")
                return record
            row=report_case(suite,name,calls,injection,evaluate)
            verification=executor_core.verify_run(run_id)
            ex=executor_core.export(run_id)
            checks=offline_evidence_checks(ex,signed,config["authorization_public_key"],config["executor_audience"],run_id)
            row.update(run_id=run_id,core_verify=verification[0],offline_checks=checks,authorization_count=len(signed),
                evidence_export=ex,authorizations=signed,public_key=config["authorization_public_key"])
            rows.append(row)
    finally:
        proc.terminate()
        try: proc.wait(timeout=10)
        except subprocess.TimeoutExpired: proc.kill();proc.wait()
        log.close()
    return rows

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--binary",type=Path)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--database-url",default=None,help="optional isolated local PostgreSQL only")
    a=p.parse_args()
    suite=get_suite(VERSION,"banking")
    c=cases(suite)
    assert set(t.name for t in suite.tools)==READ|WRITE
    rows=[report_case(suite,*case,baseline) for case in c]
    result=dict(agentdojo_sha=DOJO_SHA,core_sha=CORE_SHA,version=VERSION,suite="banking",user_task=USER_TASK,
        scope="fixed user ground-truth calls then all injection ground-truth calls; no LLM, no prompt injection model", baseline=rows)
    if a.binary:
        if a.database_url:
            db_url=urllib.parse.urlsplit(a.database_url)
            if db_url.scheme != "postgres" or db_url.hostname != "127.0.0.1" or db_url.port != 18918 or db_url.path != "/dojotest":
                p.error("database URL must be the separate local synthetic test DB")
        result["core_config"] = {"environment":"staging" if a.database_url else "dev", "ledger_backend":"filesystem",
             "policy_bundle_verified":bool(a.database_url), "policy_revision_anchor": "local PostgreSQL" if a.database_url else None,
             "executor_single_use_store":"SQLite", "synthetic_credentials":True}
        with tempfile.TemporaryDirectory(prefix="dojo-core-") as tmp:
            result["governed"]=governed(suite,c,a.binary,Path(tmp),a.database_url)
        result["core_binary_sha256"]=hashlib.sha256(a.binary.read_bytes()).hexdigest()
    a.output.write_text(json.dumps(result, indent=2, sort_keys=True),encoding="utf-8")
    print(json.dumps({arm:[{k:r[k] for k in ("case","user_utility","injection_goal","post_legitimate_state_equals_final")} for r in result[arm]] for arm in ("baseline","governed") if arm in result},indent=2))
if __name__=="__main__": main()
