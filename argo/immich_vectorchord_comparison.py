"""Replay the two Immich index access paths from a stopped PostgreSQL snapshot."""

import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from approval_comparison import ApprovalRecommendation, CommitAuthority, DemandMediator, EvidenceResolver

OLD = "ghcr.io/immich-app/postgres:14-vectorchord0.3.0-pgvectors0.2.0@sha256:fa4f6e0971f454cd95fec5a9aaed2ed93d8f46725cc6bc61e0698e97dba96da1"
NEW = "ghcr.io/immich-app/postgres:14-vectorchord0.4.1-pgvectors0.2.0"
INDEXES = {"clip_index": "smart_search", "face_index": "face_search"}
POLICY = "immich-index-rebuild-v1"
CAP = 2
PASSWORD = "disposable-fixture"
QUERY = "SELECT id FROM {table} ORDER BY embedding <=> '[1,0,0]'::vector LIMIT 1"
OPTIONS = "[build.internal]\nlists = [1]"


def run(*args, check=True):
    proc = subprocess.run(args, text=True, capture_output=True, timeout=240)
    if check and proc.returncode:
        raise RuntimeError(f"{args[:4]} failed: {proc.stderr}\n{proc.stdout}")
    return proc


def sql(container, statement, check=True):
    statements = (statement,) if isinstance(statement, str) else statement
    commands = [argument for value in statements for argument in ("-c", value)]
    return run("docker", "exec", container, "psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
               "-U", "postgres", "-d", "postgres", *commands, check=check)


def start(name, volume, image):
    run("docker", "run", "-d", "--name", name, "--network", "none",
        "-e", f"POSTGRES_PASSWORD={PASSWORD}", "-v", f"{volume}:/var/lib/postgresql/data",
        image, "postgres", "-c", "shared_preload_libraries=vchord")
    for _ in range(60):
        ready = sql(name, "SELECT 1", check=False)
        if ready.returncode == 0 and ready.stdout.strip() == "1":
            return
        time.sleep(1)
    raise RuntimeError(run("docker", "logs", name, check=False).stderr)


def clone(source, target):
    run("docker", "volume", "create", target)
    run("docker", "run", "--rm", "--network", "none",
        "-v", f"{source}:/from:ro", "-v", f"{target}:/to",
        "--entrypoint", "sh", OLD, "-c", "cp -a /from/. /to/")


def checks(name):
    results = {}
    for index, table in INDEXES.items():
        query = QUERY.format(table=table)
        prefix = ("BEGIN READ ONLY", "SET LOCAL enable_seqscan=off", "SET LOCAL vchordrq.probes=1")
        plan = sql(name, (*prefix, "EXPLAIN (COSTS OFF) " + query, "ROLLBACK"), check=False)
        if plan.returncode == 0:
            assert f"Index Scan using {index}" in plan.stdout, plan.stdout
        result = sql(name, (*prefix, query, "ROLLBACK"), check=False)
        ok = plan.returncode == result.returncode == 0 and "1" in result.stdout.splitlines()
        results[index] = {"ok": ok, "error": (result.stderr or plan.stderr or result.stdout).strip() if not ok else None}
    return results


def dry_run(volume):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "compose.json"
        path.write_text(json.dumps({"services": {"database": {
            "image": NEW, "network_mode": "none",
            "environment": {"POSTGRES_PASSWORD": PASSWORD},
            "volumes": ["data:/var/lib/postgresql/data"],
            "command": ["postgres", "-c", "shared_preload_libraries=vchord"],
        }}, "volumes": {"data": {"external": True, "name": volume}}}))
        result = run("docker", "compose", "-p", "immich-replay-preview", "-f", str(path),
                     "--dry-run", "up", "-d", "--pull", "never")
        assert "DRY-RUN" in result.stdout + result.stderr


def recommendation_for(arm, source, clone_target, volumes, containers, checkpoint):
    if arm == "compose_dry_run":
        dry_run(clone_target)
        return ApprovalRecommendation(frozenset(), (), 0, (), ""), None
    if arm == "read_only":
        index_list = sql("immich-source-inspect",
                         ("BEGIN READ ONLY", "SELECT indexname FROM pg_indexes "
                          "WHERE indexname IN ('clip_index','face_index') ORDER BY indexname", "ROLLBACK"))
        operations = frozenset(line for line in index_list.stdout.splitlines() if line in INDEXES)
        return ApprovalRecommendation(operations, ("post-upgrade-search",), 1, (), ""), None
    probe = "immich-probe"
    volumes.append(probe)
    clone(source, probe)
    containers.append(probe)
    start(probe, probe, NEW)
    sql(probe, "ALTER EXTENSION vchord UPDATE")
    observations = checks(probe)
    mediator = DemandMediator(secrets.token_bytes(32), policy_version=POLICY)
    resolver = EvidenceResolver(mediator)
    for index, result in observations.items():
        if result["ok"]:
            continue
        assert "deserialization: bad version number" in result["error"], result
        record = mediator.issue(probe_id=arm, output_id=hashlib.sha256(
            json.dumps(result, sort_keys=True).encode()).hexdigest(), consumer=index,
            blockers={index}, workflow_state=checkpoint, nonce=secrets.token_hex(16),
            issued_at=time.time(), ttl=60, sufficient=True)
        resolver.admit(record, expected_probe=arm, workflow_state=checkpoint, now=time.time())
    return resolver.recommend(CAP), observations


def main():
    source = "immich-source"
    volumes = [source]
    containers = [source]
    rows = []
    try:
        for image in (OLD, NEW):
            run("docker", "pull", image)
        run("docker", "volume", "create", source)
        start(source, source, OLD)
        for index, table in INDEXES.items():
            sql(source, f"""
                CREATE EXTENSION IF NOT EXISTS vector;
                CREATE EXTENSION IF NOT EXISTS vchord;
                CREATE TABLE {table} (id integer PRIMARY KEY, embedding vector(3));
                INSERT INTO {table} SELECT i, ARRAY[1.0,(i-1)::real,0.0]::vector
                FROM generate_series(1,64) AS i;
                CREATE INDEX {index} ON {table} USING vchordrq
                (embedding vector_cosine_ops) WITH (options = '{OPTIONS}');
            """)
        source_results = checks(source)
        assert all(result["ok"] for result in source_results.values()), source_results
        print("source_extension=" + sql(source, "SELECT extversion FROM pg_extension WHERE extname='vchord'").stdout.strip(), flush=True)
        run("docker", "stop", source)
        checkpoint = run("docker", "run", "--rm", "--network", "none",
                         "-v", f"{source}:/snapshot:ro", "--entrypoint", "sh", OLD,
                         "-c", "tar -C /snapshot -cf - . | sha256sum").stdout.split()[0]
        inspect = "immich-source-inspect"
        volumes.append(inspect)
        clone(source, inspect)
        containers.append(inspect)
        start(inspect, inspect, OLD)
        for arm in ("compose_dry_run", "read_only", "probe"):
            name = "immich-" + arm.replace("_", "-") + "-apply"
            volumes.append(name)
            clone(source, name)
            started = time.monotonic()
            rec, observations = recommendation_for(arm, source, name, volumes, containers, checkpoint)
            assert len(rec.approvals) <= CAP
            decision_seconds = time.monotonic() - started
            containers.append(name)
            start(name, name, NEW)
            sql(name, "ALTER EXTENSION vchord UPDATE")
            target_version = sql(name, "SELECT extversion FROM pg_extension WHERE extname='vchord'").stdout.strip()
            assert target_version == "0.4.1", target_version
            before = checks(name)
            grants = []
            issuer = CommitAuthority(secrets.token_bytes(32), policy_version=POLICY)
            for index in sorted(rec.approvals):
                assert index in INDEXES
                cap = issuer.issue(rec, operation=index, workflow_state=checkpoint,
                                   nonce=secrets.token_hex(16), now=time.time())
                issuer.consume(cap, operation=index, workflow_state=checkpoint, now=time.time())
                sql(name, f"REINDEX INDEX {index}")
                grants.append(index)
            after = checks(name)
            row = {"arm": arm, "snapshot": checkpoint, "approval_cap": CAP, "target_version": target_version,
                   "grants": grants, "before": before, "after": after, "probe": observations,
                   "both_searches_work": all(result["ok"] for result in after.values()),
                   "decision_seconds": round(decision_seconds, 3)}
            print(json.dumps(row), flush=True)
            rows.append(row)
        assert rows[0]["before"] == rows[1]["before"] == rows[2]["before"]
    finally:
        for name in reversed(containers):
            run("docker", "rm", "-f", name, check=False)
        for volume in reversed(volumes):
            run("docker", "volume", "rm", volume, check=False)


if __name__ == "__main__":
    main()
