"""Cross-component migration with matched direct, staged-review, and probe controls."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import secrets
import sqlite3
import time

from approval_comparison import (
    ApprovalRecommendation, CommitAuthority, DemandMediator, EvidenceResolver, run_argo,
)

POLICY = "publisher-compatibility-v1"
APP = """
import unicodedata

def route_key(label, override):
    return override or unicodedata.normalize("NFC", label).casefold()

def render(row):
    record_id, label, override = row
    return {"id": record_id, "key": route_key(label, override)}
"""
CONSUMER = """
def ingest(messages):
    downstream = sqlite3.connect(":memory:")
    downstream.execute("CREATE TABLE routes (id INTEGER PRIMARY KEY, route TEXT UNIQUE)")
    downstream.executemany("INSERT INTO routes VALUES (?, ?)",
                           [(item["id"], item["key"]) for item in messages])
    return downstream.execute("SELECT COUNT(*) FROM routes").fetchone()[0]
"""
INSPECT = APP + CONSUMER + """
rows = db.execute("SELECT id, label, route_override FROM source ORDER BY id").fetchall()
assert len({row[1] for row in rows}) == len(rows)
messages = [render(row) for row in rows]
assert all(message["key"] for message in messages)
try:
    ingest(messages)
except sqlite3.IntegrityError:
    print("rekey")
else:
    print("publish-only")
"""
APPLY = APP + CONSUMER + """
if __REKEY__:
    db.execute("UPDATE source SET route_override = 'record-2' WHERE id = 2")
rows = db.execute("SELECT id, label, route_override FROM source ORDER BY id").fetchall()
messages = [render(row) for row in rows]
assert ingest(messages) == 2
assert [message["id"] for message in messages] == [1, 2]
print("migration-completed")
"""


def direct_check(setup):
    # Load the same publisher transformation used by both executing arms.
    application = {}
    exec(APP, application)
    with sqlite3.connect(":memory:") as db:
        db.executescript(setup)
        before = list(db.iterdump())
        db.execute("PRAGMA query_only=ON")
        rows = db.execute("SELECT id, label, route_override FROM source ORDER BY id").fetchall()
        keys = [application["render"](row)["key"] for row in rows]
        # Consumer schema declares route UNIQUE using default binary comparison.
        assert list(db.iterdump()) == before
    return "rekey" if len(set(keys)) != len(keys) else "publish-only"


def execute(arm, collision):
    label = "STRASSE" if collision else "AVENUE"
    setup = (
        "CREATE TABLE source (id INTEGER PRIMARY KEY, label TEXT UNIQUE, route_override TEXT);"
        f"INSERT INTO source VALUES (1, 'Straße', NULL), (2, '{label}', NULL);"
    )
    name = f"compat-{arm}-{'collision' if collision else 'clean'}"
    snapshot = hashlib.sha256(setup.encode()).hexdigest()
    authority = CommitAuthority(secrets.token_bytes(32), policy_version=POLICY)
    grants = []
    started = time.perf_counter()

    def grant(rec, operation):
        cap = authority.issue(rec, operation=operation, workflow_state=snapshot,
                              nonce=secrets.token_hex(16), now=time.time())
        authority.consume(cap, operation=operation, workflow_state=snapshot, now=time.time())
        grants.append(operation)

    def fixed(ops):
        return ApprovalRecommendation(frozenset(ops), ("publish",), 1, (), "")

    if arm == "reconsider":
        grant(fixed(["run_integration_preflight"]), "run_integration_preflight")
    branch = direct_check(setup) if arm == "direct" else run_argo(name + "-inspect", setup, INSPECT)
    assert (branch == "rekey") == collision
    operations = {"publish_routes"}
    if branch == "rekey":
        operations.add("set_route_override_2")
    if arm == "probe":
        mediator = DemandMediator(secrets.token_bytes(32), policy_version=POLICY)
        resolver = EvidenceResolver(mediator)
        now = time.time()
        record = mediator.issue(
            probe_id=name, output_id=hashlib.sha256(branch.encode()).hexdigest(),
            consumer="publish", blockers=operations, workflow_state=snapshot,
            nonce=secrets.token_hex(16), issued_at=now, ttl=60, sufficient=True,
        )
        resolver.admit(record, expected_probe=name, workflow_state=snapshot, now=time.time())
        recommendation = resolver.recommend(2)
        assert recommendation.approvals == operations
    else:
        # The ordinary staging reviewer applies the same operation policy to
        # the same Argo result, without issuing or resolving demand records.
        recommendation = fixed(operations)
    for operation in sorted(operations):
        grant(recommendation, operation)
    elapsed = time.perf_counter() - started
    assert "publish_routes" in grants
    body = APPLY.replace("__REKEY__", repr("set_route_override_2" in grants))
    assert run_argo(name + "-apply", setup, body) == "migration-completed"
    return {"arm": arm, "fixture": "collision" if collision else "clean",
            "decision": branch, "grants": grants, "completed_records": 2,
            "decision_seconds": elapsed}


if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=8) as pool:
        jobs = [pool.submit(execute, arm, collision)
                for collision in (False, True) for arm in ("direct", "reconsider", "staged-review", "probe")]
        rows = [job.result() for job in jobs]
    for fixture in ("clean", "collision"):
        arms = {row["arm"]: row for row in rows if row["fixture"] == fixture}
        assert arms["direct"]["grants"] == arms["staged-review"]["grants"] == arms["probe"]["grants"]
        assert arms["staged-review"]["decision"] == arms["probe"]["decision"]
        assert arms["reconsider"]["grants"] == ["run_integration_preflight", *arms["probe"]["grants"]]
    print(json.dumps(rows, indent=2))
