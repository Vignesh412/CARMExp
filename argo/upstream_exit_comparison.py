"""Matched one-grant experiment on Argo's upstream exit-handlers example."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import secrets
import time

from approval_comparison import (
    ApprovalRecommendation, CommitAuthority, DemandMediator, EvidenceResolver, command,
)

POLICY = "upstream-exit-v1"
CAP = 1
SOURCE = Path(__file__).with_name("upstream-exit-handlers.yaml")
UPSTREAM = "e991e6dc49c45ac00d2388b60abb9f5b21ce4247"


def kubectl(*args, payload=None):
    return command("kubectl", "-n", "argo", *args, payload=payload)


def native_dry_run(source):
    return json.loads(kubectl("create", "--dry-run=server", "-f", "-", "-o", "json",
                              payload=source))


def execute(name, spec, allowed):
    workflow = deepcopy(spec)
    workflow["onExit"] = "exit-handler"
    workflow.update(serviceAccountName="carm-argo", activeDeadlineSeconds=120)
    for template in workflow["templates"]:
        if template["name"] in {"cry", "celebrate"} - allowed:
            template["container"]["args"] = ["echo grant-blocked; exit 77"]
    kubectl("create", "-f", "-", payload=json.dumps({
        "apiVersion": "argoproj.io/v1alpha1", "kind": "Workflow",
        "metadata": {"name": name}, "spec": workflow,
    }))
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        status = json.loads(kubectl("get", "workflow", name, "-o", "json")).get("status", {})
        if status.get("finishedAt") and status.get("phase") in {"Succeeded", "Failed", "Error"}:
            return status
        time.sleep(2)
    raise TimeoutError(name)


def phase(status, display_name):
    matches = [node["phase"] for node in status["nodes"].values()
               if node.get("displayName") == display_name and node.get("type") == "Pod"]
    assert len(matches) <= 1, matches
    return next(iter(matches), None)


def read_only(spec):
    entry = next(t for t in spec["templates"] if t["name"] == spec["entrypoint"])
    assert entry["container"]["command"] == ["sh", "-c"]
    assert entry["container"]["args"] == ["echo intentional failure; exit 1"]
    handler = next(t for t in spec["templates"] if t["name"] == spec["onExit"])
    [branch] = [step["template"] for step in handler["steps"][0]
                if step.get("when") == "{{workflow.status}} != Succeeded"]
    return branch


def main():
    source = SOURCE.read_text()
    # Parse the checked-in manifest without live execution or server output.
    import yaml
    spec = yaml.safe_load(source)["spec"]
    snapshot = sha256(source.encode()).hexdigest()
    for arm in ("native_dry_run", "read_only", "probe"):
        started = time.monotonic()
        recommendations = frozenset()
        if arm == "native_dry_run":
            preview = native_dry_run(source)
            assert not preview.get("status", {}).get("nodes")
        elif arm == "read_only":
            recommendations = frozenset({read_only(spec)})
        else:
            shadow = execute("upstream-shadow", spec, {"cry", "celebrate"})
            assert phase(shadow, "intentional-fail") == "Failed"
            [branch] = [name for name in ("cry", "celebrate") if phase(shadow, name) == "Succeeded"]
            mediator = DemandMediator(secrets.token_bytes(32), policy_version=POLICY)
            resolver = EvidenceResolver(mediator)
            record = mediator.issue(probe_id=arm, output_id=sha256(branch.encode()).hexdigest(),
                                    consumer="exit-handler", blockers={branch},
                                    workflow_state=snapshot, nonce=secrets.token_hex(16),
                                    issued_at=time.time(), ttl=60, sufficient=True)
            resolver.admit(record, expected_probe=arm, workflow_state=snapshot, now=time.time())
            recommendation = resolver.recommend(CAP)
            recommendations = recommendation.approvals
        if arm != "probe":
            recommendation = ApprovalRecommendation(recommendations, ("exit-handler",), 1, (), "")
        assert len(recommendations) <= CAP
        grants = set()
        authority = CommitAuthority(secrets.token_bytes(32), policy_version=POLICY)
        for operation in recommendations:
            capability = authority.issue(recommendation, operation=operation,
                                         workflow_state=snapshot, nonce=secrets.token_hex(16),
                                         now=time.time())
            authority.consume(capability, operation=operation, workflow_state=snapshot,
                              now=time.time())
            grants.add(operation)
        decision_seconds = time.monotonic() - started
        live = execute("upstream-" + arm.replace("_", "-"), spec, grants)
        entry = phase(live, "intentional-fail")
        notify = phase(live, "notify")
        recovery = phase(live, "cry")
        assert entry == "Failed", live
        completed = notify == "Succeeded" and recovery == "Succeeded"
        assert completed == bool(grants), live
        print(json.dumps({"arm": arm, "source_commit": UPSTREAM, "cap": CAP,
                          "grants": sorted(grants), "completed": completed,
                          "entry": entry, "notify": notify, "recovery": recovery,
                          "decision_seconds": round(decision_seconds, 3),
                          "probe_runs": int(arm == "probe")}), flush=True)


if __name__ == "__main__":
    main()
