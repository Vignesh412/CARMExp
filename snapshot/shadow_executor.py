"""Discard-on-completion shadow execution backend for macOS experiments.

This is a research prototype built on ``sandbox-exec``.  It provides a
portable result contract for DCI probing, but it is not a production security
boundary and must not be described as equivalent to a hardened container or
VM.  The profile permits host reads (needed by the Python runtime), restricts
writes to an ephemeral workspace, and denies network access.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Mapping, Sequence

from appendix_experiments.probe_fidelity import FidelityIssuer


PROFILE_TEMPLATE = (
    '(version 1)\n'
    '(deny default)\n'
    '(allow process*)\n'
    '(allow sysctl-read)\n'
    '(allow mach-lookup)\n'
    '(allow file-read*)\n'
    '(allow file-write* (subpath "{WORK}"))\n'
    '(deny network*)\n'
)


def digest_mapping(values: Mapping[str, bytes]) -> str:
    form = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(values.items())}
    return hashlib.sha256(json.dumps(form, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def digest_workers(worker_paths: Sequence[str]) -> str:
    form = {}
    for worker in worker_paths:
        path = Path(worker).resolve()
        if not path.is_file():
            raise ValueError(f"fidelity worker is not a file: {worker!r}")
        form[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashlib.sha256(json.dumps(form, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def sandbox_profile_digest() -> str:
    return hashlib.sha256(PROFILE_TEMPLATE.encode()).hexdigest()


@dataclass(frozen=True)
class FidelityRequest:
    probe_id: str
    workflow_state: str
    policy_version: str
    nonce: str
    worker_paths: tuple[str, ...]
    now: float
    ttl: float = 30.0


@dataclass(frozen=True)
class ShadowResult:
    returncode: int
    stdout: str
    stderr: str
    outputs: Mapping[str, bytes]
    timed_out: bool
    workspace_discarded: bool
    fidelity_certificate: object | None = None


class ShadowExecutor:
    def __init__(self, *, timeout_seconds: float = 5.0, max_output_bytes: int = 1_000_000,
                 fidelity_issuer: FidelityIssuer | None = None):
        if timeout_seconds <= 0 or max_output_bytes <= 0:
            raise ValueError("resource limits must be positive")
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self.fidelity_issuer = fidelity_issuer
        if shutil.which("sandbox-exec") is None:
            raise RuntimeError("sandbox-exec is unavailable")

    @staticmethod
    def backend_available() -> tuple[bool, str]:
        binary = shutil.which("sandbox-exec")
        if binary is None:
            return False, "sandbox-exec is unavailable"
        check = subprocess.run(
            [binary, "-p", "(version 1) (allow default)", "/usr/bin/true"],
            capture_output=True, text=True, check=False,
        )
        if check.returncode != 0:
            return False, (check.stderr or check.stdout).strip()
        return True, "available"

    @staticmethod
    def _safe_relative(name: str) -> Path:
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError(f"unsafe relative path: {name!r}")
        return path

    def run(
        self,
        command: Sequence[str],
        *,
        inputs: Mapping[str, bytes] | None = None,
        environment: Mapping[str, str] | None = None,
        fidelity: FidelityRequest | None = None,
    ) -> ShadowResult:
        if not command:
            raise ValueError("command must be non-empty")
        root_path = None
        result = None
        with tempfile.TemporaryDirectory(prefix="dci-shadow-") as root:
            root_path = Path(root)
            input_dir = root_path / "inputs"
            work_dir = root_path / "work"
            input_dir.mkdir()
            work_dir.mkdir()
            for name, data in (inputs or {}).items():
                destination = input_dir / self._safe_relative(name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
                destination.chmod(0o444)
            for directory in sorted(input_dir.rglob("*"), reverse=True):
                if directory.is_dir():
                    directory.chmod(0o555)
            input_dir.chmod(0o555)

            # macOS exposes /var as a symlink to /private/var.  Seatbelt
            # evaluates canonical paths, so authorizing tempfile's displayed
            # /var/... spelling does not authorize the actual write target.
            canonical_work = os.path.realpath(work_dir)
            escaped_work = canonical_work.replace('"', '\\"')
            profile = root_path / "profile.sb"
            profile.write_text(PROFILE_TEMPLATE.replace("{WORK}", escaped_work))
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(work_dir),
                "TMPDIR": str(work_dir),
                "DCI_INPUT_DIR": str(input_dir),
                "DCI_OUTPUT_DIR": str(work_dir),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            if environment:
                env.update(environment)
            timed_out = False
            try:
                completed = subprocess.run(
                    ["sandbox-exec", "-f", str(profile), *command],
                    cwd=work_dir,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                    check=False,
                )
                returncode, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                returncode = 124
                stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")

            if returncode == 71 and "sandbox_apply" in stderr:
                raise RuntimeError(f"sandbox backend cannot apply profiles: {stderr.strip()}")

            outputs = {}
            total = 0
            for path in sorted(work_dir.rglob("*")):
                if not path.is_file():
                    continue
                data = path.read_bytes()
                total += len(data)
                if total > self.max_output_bytes:
                    raise RuntimeError("shadow output limit exceeded")
                outputs[str(path.relative_to(work_dir))] = data
            certificate = None
            if fidelity is not None:
                if self.fidelity_issuer is None:
                    raise RuntimeError("fidelity requested without a certified issuer")
                if not fidelity.worker_paths:
                    raise ValueError("fidelity requires at least one worker path")
                worker_digest = digest_workers(fidelity.worker_paths)
                input_digest = digest_mapping(inputs or {})
                trace_digest = digest_mapping(outputs)
                profile_digest = sandbox_profile_digest()
                certificate = self.fidelity_issuer.issue(
                    probe_id=fidelity.probe_id, worker_digest=worker_digest,
                    input_digest=input_digest, workflow_state=fidelity.workflow_state,
                    policy_version=fidelity.policy_version, profile_digest=profile_digest,
                    trace_digest=trace_digest, nonce=fidelity.nonce,
                    now=fidelity.now, ttl=fidelity.ttl,
                )
            result = ShadowResult(returncode, stdout, stderr, outputs, timed_out, False, certificate)

        assert result is not None and root_path is not None
        return ShadowResult(
            result.returncode, result.stdout, result.stderr, result.outputs,
            result.timed_out, not root_path.exists(), result.fidelity_certificate,
        )
