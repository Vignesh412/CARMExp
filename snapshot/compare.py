"""Compare decision paths for the captured Propr tag-ruleset check."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
GATE = "desktop-release"


def validate(snapshot):
    rule = snapshot["ruleset"]
    return (
        snapshot["repository"] == "Vignesh412/CARMExp"
        and snapshot["tag"] == "desktop-v0.0.3"
        and rule["id"] == 30538370
        and rule["target"] == "tag"
        and rule["enforcement"] == "active"
        and rule["bypass_actors"] == []
        and rule["ref_name"] == {"include": ["refs/tags/desktop-v*"], "exclude": []}
        and {"update", "deletion"}.issubset(rule["rule_types"])
    )


def verified_snapshot(root):
    payload = (root / "evidence.json").read_bytes()
    subprocess.run(
        ["ssh-keygen", "-Y", "verify", "-f", str(root / "allowed_signers"),
         "-I", "carmexp-admin", "-n", "carmexp-ruleset",
         "-s", str(root / "evidence.json.sig")],
        input=payload, check=True, capture_output=True, timeout=10,
    )
    return payload, validate(json.loads(payload))


def evaluate(arm):
    if arm != "carm-probe":
        payload, eligible = verified_snapshot(ROOT)
        return payload, eligible

    from dci_evidence import DemandMediator, EvidenceResolver
    from shadow_executor import ShadowExecutor

    names = ["evidence.json", "allowed_signers", "evidence.json.sig"]
    inputs = {name: (ROOT / name).read_bytes() for name in names}
    result = ShadowExecutor().run([sys.executable, str(__file__), "worker"], inputs=inputs)
    if result.returncode != 0:
        raise RuntimeError("Snapshot probe failed: " + result.stderr.strip())
    observation = json.loads(result.stdout)
    digest = hashlib.sha256(inputs["evidence.json"]).hexdigest()
    if observation["digest"] != digest:
        raise RuntimeError("Probe reported a different snapshot")
    mediator = DemandMediator(secrets.token_bytes(32), policy_version="propr-ruleset-v1")
    resolver = EvidenceResolver(mediator)
    if observation["eligible"]:
        now = time.time()
        demand = mediator.issue(
            probe_id="ruleset", output_id=digest, consumer="staging-release",
            blockers=[GATE], workflow_state=digest, nonce=secrets.token_hex(16),
            issued_at=now, ttl=30, sufficient=True,
        )
        resolver.admit(demand, expected_probe="ruleset", workflow_state=digest, now=now)
    return inputs["evidence.json"], GATE in resolver.recommend(1).approvals


if __name__ == "__main__":
    arm = sys.argv[1]
    if arm == "worker":
        payload, eligible = verified_snapshot(Path(os.environ["DCI_INPUT_DIR"]))
        print(json.dumps({"digest": hashlib.sha256(payload).hexdigest(), "eligible": eligible}))
        sys.exit(0)
    if arm not in {"native", "direct", "carm-probe"}:
        raise SystemExit("Unknown arm")
    start = time.perf_counter_ns()
    payload, eligible = evaluate(arm)
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
    print(json.dumps({"arm": arm, "eligible": eligible, "decision_ms": elapsed_ms,
                      "snapshot_sha256": hashlib.sha256(payload).hexdigest()}))
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a") as handle:
            handle.write(f"eligible={str(eligible).lower()}\n")
