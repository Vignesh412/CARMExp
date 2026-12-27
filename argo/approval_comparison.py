"""Controlled Argo integration with automated, invoice-independent grants."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "snapshot"))
from dci_evidence import ApprovalRecommendation, CommitAuthority, DemandMediator, EvidenceResolver

IMAGE = "python:3.12-alpine3.23"
POLICY = "argo-sqlite-fixture-v1"
SETUP = 'CREATE TABLE records (k TEXT); INSERT INTO records VALUES (\'a\'), (\'%s\');'
INSPECT = """try:
    db.execute("CREATE UNIQUE INDEX records_k ON records(k)")
except sqlite3.IntegrityError:
    print("deduplicate")
else:
    print("index-only")
"""
APPLY = """if __DEDUPE__:
    db.execute("DELETE FROM records WHERE rowid NOT IN (SELECT MIN(rowid) FROM records GROUP BY k)")
db.execute("CREATE UNIQUE INDEX records_k ON records(k)")
assert db.execute("SELECT COUNT(*) FROM records").fetchone() == (__EXPECTED__,)
print("migration-completed")
"""


def command(*args, payload=None):
    return subprocess.run(args, input=payload, text=True, capture_output=True,
                          timeout=200, check=True).stdout


def run_argo(name, setup, body):
    source = f"import sqlite3\ndb = sqlite3.connect(':memory:')\ndb.executescript({setup!r})\n" + body
    workflow = {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Workflow",
        "metadata": {"name": name},
        "spec": {
            "entrypoint": "execute", "activeDeadlineSeconds": 120,
            "serviceAccountName": "carm-argo",
            "templates": [{"name": "execute", "script": {
                "image": IMAGE, "command": ["python"], "source": source
            }}],
        },
    }
    command("kubectl", "-n", "argo", "create", "-f", "-", payload=json.dumps(workflow))
    command("argo", "wait", "-n", "argo", name)
    completed = json.loads(command("kubectl", "-n", "argo", "get", "workflow", name, "-o", "json"))
    assert completed["status"]["phase"] == "Succeeded"
    pods = json.loads(command("kubectl", "-n", "argo", "get", "pods",
                              "-l", f"workflows.argoproj.io/workflow={name}", "-o", "json"))
    pod, = pods["items"]
    assert pod["status"]["phase"] == "Succeeded"
    logs = command("kubectl", "-n", "argo", "logs", pod["metadata"]["name"], "-c", "main")
    if name.startswith("joint-"):
        matches = [line.strip() for line in logs.splitlines() if line.startswith("joint-result:")]
        if len(matches) != 1:
            raise ValueError(f"{name}: expected one joint result, got {logs!r}")
        return matches[0]
    expected = {"deduplicate", "index-only", "rekey", "publish-only"} if name.endswith("-inspect") else {"migration-completed"}
    matches = [line.strip() for line in logs.splitlines() if line.strip() in expected]
    if len(matches) != 1:
        raise ValueError(f"{name}: expected one application result, got {logs!r}")
    return matches[0]


def direct_branch(setup):
    with sqlite3.connect(":memory:") as db:
        db.executescript(setup)
        before = list(db.iterdump())
        db.execute("PRAGMA query_only=ON")
        duplicate, = db.execute(
            "SELECT EXISTS(SELECT 1 FROM records WHERE k IS NOT NULL GROUP BY k HAVING COUNT(*) > 1)"
        ).fetchone()
        assert before == list(db.iterdump())
        return "deduplicate" if duplicate else "index-only"


def execute(arm, dirty):
    name = f"{arm}-{'duplicate' if dirty else 'clean'}"
    setup = SETUP % ("a" if dirty else "b")
    snapshot = hashlib.sha256(setup.encode()).hexdigest()
    authority = CommitAuthority(secrets.token_bytes(32), policy_version=POLICY)
    grants = []
    started = time.perf_counter()

    def grant(rec, operation):
        cap = authority.issue(rec, operation=operation, workflow_state=snapshot,
                              nonce=secrets.token_hex(16), now=time.time())
        authority.consume(cap, operation=operation, workflow_state=snapshot, now=time.time())
        grants.append(operation)

    def fixed_recommendation(operations):
        return ApprovalRecommendation(frozenset(operations), ("migration",), 1, (), "")

    if arm == "reconsider":
        grant(fixed_recommendation(["run_preflight"]), "run_preflight")
    if arm == "direct":
        branch = direct_branch(setup)
    else:
        branch = run_argo(name + "-inspect", setup, INSPECT)
    assert branch in {"deduplicate", "index-only"}
    assert (branch == "deduplicate") == dirty
    operations = {"create_unique_index"}
    if branch == "deduplicate":
        operations.add("delete_duplicate_records")

    if arm == "probe":
        mediator = DemandMediator(secrets.token_bytes(32), policy_version=POLICY)
        resolver = EvidenceResolver(mediator)
        now = time.time()
        record = mediator.issue(
            probe_id=name, output_id=hashlib.sha256(branch.encode()).hexdigest(),
            consumer="migration", blockers=operations, workflow_state=snapshot,
            nonce=secrets.token_hex(16), issued_at=now, ttl=60, sufficient=True,
        )
        resolver.admit(record, expected_probe=name, workflow_state=snapshot, now=time.time())
        recommendation = resolver.recommend(2)
        assert recommendation.approvals == operations
    else:
        recommendation = fixed_recommendation(operations)
    for operation in sorted(operations):
        grant(recommendation, operation)
    decision_seconds = time.perf_counter() - started
    body = APPLY.replace("__DEDUPE__", repr("delete_duplicate_records" in grants))
    body = body.replace("__EXPECTED__", "1" if dirty else "2")
    assert "create_unique_index" in grants
    assert run_argo(name + "-apply", setup, body) == "migration-completed"
    return {"arm": arm, "fixture": "duplicate" if dirty else "clean",
            "branch": branch, "grants": grants, "completed": True,
            "decision_seconds": decision_seconds,
            "total_seconds": time.perf_counter() - started}


if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=6) as pool:
        pending = [pool.submit(execute, arm, dirty)
                   for dirty in (False, True) for arm in ("reconsider", "direct", "probe")]
        rows = [job.result() for job in pending]
    for dirty in ("duplicate", "clean"):
        matched = {row["arm"]: row for row in rows if row["fixture"] == dirty}
        assert matched["probe"]["grants"] == matched["direct"]["grants"]
        assert matched["reconsider"]["grants"] == ["run_preflight", *matched["probe"]["grants"]]
    print(json.dumps(rows, indent=2))
