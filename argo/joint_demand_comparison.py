"""Controlled executable test of joint grant selection from identical staged traces."""

from concurrent.futures import ThreadPoolExecutor
import json
from itertools import combinations
import secrets
import time

from approval_comparison import CommitAuthority, DemandMediator, EvidenceResolver, run_argo

OPERATIONS = ("a", "b", "c", "d")
BUDGET = 2
WEIGHTS = {"reports": 5, "search": 4, "alerts": 4}
SETUP = "CREATE TABLE grants (name TEXT PRIMARY KEY);"
POLICY = "argo-joint-demand-fixture-v1"
# The worker actually executes authorization predicates over its staged grants.
# The review policies receive only the observed outputs from the probe pools.
WORKER = """
import json
db.executemany("INSERT INTO grants VALUES (?)", [(name,) for name in __APPROVED__])
queries = {
    "reports": "('a' IN (SELECT name FROM grants)) AND "
               "('b' IN (SELECT name FROM grants) OR 'd' IN (SELECT name FROM grants))",
    "search": "'c' IN (SELECT name FROM grants)",
    "alerts": "('c' IN (SELECT name FROM grants)) AND ('d' IN (SELECT name FROM grants))",
}
db.execute("CREATE TABLE completed (name TEXT PRIMARY KEY)")
for name, predicate in queries.items():
    db.execute("INSERT INTO completed SELECT ? WHERE " + predicate, (name,))
outcomes = [row[0] for row in db.execute("SELECT name FROM completed ORDER BY name")]
print("joint-result:" + json.dumps(outcomes))
"""


def invoke(name, pool):
    body = WORKER.replace("__APPROVED__", repr(tuple(sorted(pool))))
    result = run_argo(name, SETUP, body)
    return frozenset(json.loads(result.removeprefix("joint-result:")))


def observed_requirements(observations):
    result = {}
    for task in WEIGHTS:
        supports = [pool for pool, completed in observations.items() if task in completed]
        result[task] = [pool for pool in supports if not any(other < pool for other in supports)]
    return result


def predicted(requirements, granted):
    return {task for task, alternatives in requirements.items()
            if any(required <= granted for required in alternatives)}


def utility(tasks):
    return sum(WEIGHTS[task] for task in tasks)


def staged_review(requirements):
    # A staged reviewer prioritizes the highest-value unfinished outcome.
    # For that outcome, prefer an alternative that preserves the greatest
    # total observed completion, then spend as few new grants as possible.
    chosen = frozenset()
    for task in sorted(WEIGHTS, key=lambda task: (-WEIGHTS[task], task)):
        if task in predicted(requirements, chosen):
            continue
        options = [chosen | support for support in requirements[task]
                   if len(chosen | support) <= BUDGET]
        if options:
            chosen = min(options, key=lambda grants: (
                -utility(predicted(requirements, grants)), len(grants), tuple(sorted(grants))
            ))
    return chosen


def resolve(requirements):
    state = "immutable-disposable-fixture"
    mediator = DemandMediator(secrets.token_bytes(32), policy_version=POLICY)
    resolver = EvidenceResolver(mediator)
    now = time.time()
    for task, alternatives in requirements.items():
        for blockers in alternatives:
            record = mediator.issue(
                probe_id="argo-joint", output_id="matched-staged-observations", consumer=task,
                blockers=blockers, workflow_state=state, nonce=secrets.token_hex(16),
                issued_at=now, ttl=60, weight=WEIGHTS[task], sufficient=True,
            )
            resolver.admit(record, expected_probe="argo-joint", workflow_state=state, now=now)
    recommendation = resolver.recommend(BUDGET)
    authority = CommitAuthority(secrets.token_bytes(32), policy_version=POLICY)
    for operation in recommendation.approvals:
        cap = authority.issue(recommendation, operation=operation, workflow_state=state,
                              nonce=secrets.token_hex(16), now=now)
        authority.consume(cap, operation=operation, workflow_state=state, now=now)
    return recommendation.approvals


def main():
    universe = [frozenset(pool) for size in range(BUDGET + 1)
                for pool in combinations(OPERATIONS, size)]
    # Force a prospective probe budget smaller than exhaustive enumeration.
    probe_pools = [frozenset(pool) for pool in ("ab", "ad", "c", "cd")]
    with ThreadPoolExecutor(max_workers=8) as executor:
        jobs = {pool: executor.submit(invoke, f"joint-trace-{''.join(sorted(pool)) or 'none'}", pool)
                for pool in universe}
        actual = {pool: job.result() for pool, job in jobs.items()}
        passive_observations = {frozenset(): actual[frozenset()]}
        observations = {**passive_observations, **{pool: actual[pool] for pool in probe_pools}}
        passive_evidence = observed_requirements(passive_observations)
        evidence = observed_requirements(observations)

        def exact(requirements):
            return min(universe, key=lambda pool: (
                -utility(predicted(requirements, pool)), len(pool), tuple(sorted(pool))
            ))

        oracle = min(universe, key=lambda pool: (-utility(actual[pool]), len(pool), tuple(sorted(pool))))
        choices = {
            "passive-greedy": staged_review(passive_evidence),
            "passive-exact": exact(passive_evidence),
            "staged-review": staged_review(evidence),
            "joint-resolver": resolve(evidence),
            "observed-exact": exact(evidence),
            "full-oracle": oracle,
        }
        assert choices["joint-resolver"] == choices["observed-exact"]
        results = {name: executor.submit(invoke, "joint-final-" + name, choice)
                   for name, choice in choices.items()}
        rows = []
        for name, job in results.items():
            completed = job.result()
            assert completed == actual[choices[name]]
            rows.append({"method": name, "approvals": sorted(choices[name]),
                         "completed": sorted(completed), "utility": utility(completed)})
    print(json.dumps({
        "approval_budget": BUDGET,
        "shared_probe_pools": ["".join(sorted(pool)) for pool in probe_pools],
        "observations": {"".join(sorted(pool)) or "none": sorted(found) for pool, found in observations.items()},
        "observed_blockers": {task: [sorted(pool) for pool in alternatives]
                              for task, alternatives in evidence.items()},
        "rows": rows,
    }, indent=2))


if __name__ == "__main__":
    main()
