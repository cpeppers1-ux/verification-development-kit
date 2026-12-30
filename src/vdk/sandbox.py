"""Optional, explicitly lab-only Linux code/tool sandbox for the VDK.

Not a hostile multi-tenant security boundary. The agent receives no authority;
the trusted host owns the entire existing verification/acceptance workflow.
"""
from contextlib import ExitStack
from dataclasses import dataclass
import ctypes
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import selectors
import signal
import subprocess
import sys
import tempfile
import threading
import time

from .authority import Proposal, Receipt, TrustedWorkflow, canonical

_FRAME = 4096
_CALLS = 32
_INPUT = 32768
_SOURCE = 65536
_TMP = 8 * 1024 * 1024
_TOOLS = ("timeout", "prlimit", "unshare", "bwrap", "python3")
_STRICT_SLOT = threading.Lock()


class SandboxBusyError(RuntimeError):
    """The interpreter's strict execution slot is busy or quarantined."""


class SandboxCleanupError(RuntimeError):
    """Supervisor cleanup could not be confirmed; strict slot quarantined."""



def _process_filter(file):
    """Generate a narrow process-creation deny filter using host libseccomp."""
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_export_bpf.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError("Failed to initialize process filter")
    try:
        for name in ("clone", "clone3", "fork", "vfork", "unshare", "setns"):
            nr = lib.seccomp_syscall_resolve_name(name.encode())
            if nr < 0 or lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, nr, 0) != 0:
                raise RuntimeError("Cannot restrict process syscall: " + name)
        if lib.seccomp_export_bpf(ctx, file.fileno()) != 0:
            raise RuntimeError("Cannot export process filter")
        file.seek(0)
    finally:
        lib.seccomp_release(ctx)


def _pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = item
    return value


def _constant(value):
    raise ValueError("nonfinite JSON")


def _parse(data):
    value = json.loads(data, object_pairs_hook=_pairs, parse_constant=_constant)
    # Also reject exponent overflow such as 1e400.
    canonical(value)
    return value


@dataclass(frozen=True)
class SandboxResult:
    session_id: str
    status: str
    reason: str
    source_sha256: str
    transcript_sha256: str
    calls: int
    payload_json: bytes | None
    elapsed_seconds: float
    profile: str = "lab-multiprocess"


class SandboxRunner:
    """Run small Python workers using two bounded inert JSON tools.

    Each request is one UTF-8 JSON line on stdout; response is one JSON line
    on stdin. Stderr is discarded. All protocol faults invalidate the run.
    Runner configuration and worker source are provided by the trusted host.
    """
    def __init__(self, *, lab: bool = False, wall_seconds: float = 3.0, single_process: bool = False):
        if lab is not True:
            raise PermissionError("VDK Sandbox requires explicit lab opt-in; production unsupported")
        if not sys.platform.startswith("linux"):
            raise RuntimeError("Linux namespace runtime required")
        if not math.isfinite(wall_seconds) or not 0.2 <= wall_seconds <= 30:
            raise ValueError("wall_seconds must be 0.2–30")
        for name in _TOOLS:
            if not os.access("/usr/bin/" + name, os.X_OK):
                raise RuntimeError("Required runtime tool unavailable: " + name)
        if type(single_process) is not bool:
            raise ValueError("single_process must be boolean")
        self.wall_seconds = wall_seconds
        self.single_process = single_process

    def run(self, worker_source: bytes, inputs: dict) -> SandboxResult:
        if not self.single_process:
            return self._run(worker_source, inputs)
        if not _STRICT_SLOT.acquire(blocking=False):
            raise SandboxBusyError("Strict execution slot busy or quarantined")
        release = True
        try:
            return self._run(worker_source, inputs)
        except SandboxCleanupError:
            release = False
            raise
        except (KeyboardInterrupt, SystemExit):
            # The trusted supervisor may have been interrupted during cleanup.
            release = False
            raise
        finally:
            if release:
                _STRICT_SLOT.release()

    def _run(self, worker_source: bytes, inputs: dict) -> SandboxResult:
        if not isinstance(worker_source, bytes) or not 0 < len(worker_source) <= _SOURCE:
            raise ValueError("Expected bounded Python source bytes")
        if not isinstance(inputs, dict) or len(inputs) > 32:
            raise ValueError("Expected bounded named input mapping")
        if any(not isinstance(k, str) or not k or len(k) > 100 for k in inputs):
            raise ValueError("Invalid input name")
        # Snapshot all caller data before the worker starts. Each reply must fit.
        input_data = {k: canonical({"ok": True, "value": v}) + b"\n" for k, v in inputs.items()}
        if sum(map(len, input_data.values())) > _INPUT or any(len(v) > _FRAME for v in input_data.values()):
            raise ValueError("Input exceeds broker envelope")
        session_id = secrets.token_hex(16)
        source_hash = hashlib.sha256(worker_source).hexdigest()
        transcript = hashlib.sha256()
        calls, staged, reason = 0, None, "worker failed"
        begin = time.monotonic()
        deadline = begin + self.wall_seconds
        proc = None
        with ExitStack() as stack:
            tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="vdk-sandbox-"))
            filter_fd = None
            if self.single_process:
                filter_file = stack.enter_context(tempfile.TemporaryFile())
                _process_filter(filter_file)  # Failure is fatal, before worker launch.
                filter_fd = filter_file.fileno()
            worker = Path(tmp) / "worker.py"
            worker.write_bytes(worker_source)
            worker.chmod(0o444)
            args = ["/usr/bin/timeout", "--signal=KILL", str(self.wall_seconds),
                    "/usr/bin/prlimit", "--as=201326592", "--cpu=3", "--fsize=8388608",
                    "--nofile=64", "--core=0", "--",
                    "/usr/bin/unshare", "-Urn", "/usr/bin/bwrap",
                    "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
                    "--new-session", "--die-with-parent", "--cap-drop", "ALL", "--disable-userns"]
            if filter_fd is not None:
                args += ["--seccomp", str(filter_fd)]
            for mount in ("/usr", "/bin", "/lib", "/lib64"):
                if os.path.exists(mount):
                    args += ["--ro-bind", mount, mount]
            args += ["--proc", "/proc", "--dev", "/dev", "--remount-ro", "/dev",
                     "--remount-ro", "/proc", "--size", str(_TMP), "--tmpfs", "/tmp",
                     "--dir", "/agent", "--ro-bind", str(worker), "/agent/worker.py",
                     "--remount-ro", "/", "--chdir", "/tmp", "--clearenv",
                     "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp",
                     "--", "/usr/bin/python3", "-I", "/agent/worker.py"]
            try:
                proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, start_new_session=True,
                                        env={"PATH": "/usr/bin:/bin"}, close_fds=True,
                                        pass_fds=() if filter_fd is None else (filter_fd,))
                os.set_blocking(proc.stdout.fileno(), False)
                os.set_blocking(proc.stdin.fileno(), False)
                buffer = b""
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not sel.select(remaining):
                            raise TimeoutError("worker deadline")
                        block = os.read(proc.stdout.fileno(), _FRAME)
                        if not block:
                            if buffer:
                                raise ValueError("incomplete frame")
                            break
                        buffer += block
                        while b"\n" in buffer:
                            line, buffer = buffer.split(b"\n", 1)
                            if len(line) >= _FRAME:
                                raise ValueError("oversized frame")
                            calls += 1
                            if calls > _CALLS:
                                raise ValueError("tool call limit")
                            if time.monotonic() >= deadline:
                                raise TimeoutError("worker deadline")
                            transcript.update(b"Q" + line + b"\n")
                            q = _parse(line.decode("utf-8", errors="strict"))
                            if not isinstance(q, dict):
                                raise ValueError("invalid request")
                            if set(q) == {"tool", "name"} and q["tool"] == "read_input":
                                if not isinstance(q["name"], str) or q["name"] not in input_data:
                                    raise ValueError("unknown input")
                                response = input_data[q["name"]]
                            elif set(q) == {"tool", "payload"} and q["tool"] == "submit_candidate":
                                if staged is not None or not isinstance(q["payload"], dict):
                                    raise ValueError("invalid or duplicate submission")
                                staged = canonical(q["payload"])
                                response = b'{"ok":true,"status":"staged_not_verified"}\n'
                            else:
                                raise ValueError("unknown tool or invalid arguments")
                            transcript.update(b"R" + response)
                            if os.write(proc.stdin.fileno(), response) != len(response):
                                raise ValueError("response backpressure")
                        if len(buffer) >= _FRAME:
                            raise ValueError("oversized frame")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("worker deadline")
                rc = proc.wait(timeout=remaining)
                if time.monotonic() >= deadline:
                    raise TimeoutError("worker deadline")
                if rc != 0:
                    raise ValueError("nonzero worker exit: " + str(rc))
                if staged is None:
                    raise ValueError("no candidate submitted")
                reason = "clean exit"
            except (OSError, ValueError, RecursionError, TimeoutError, subprocess.TimeoutExpired) as exc:
                reason = type(exc).__name__ + ": " + str(exc)[:200]
            finally:
                if proc is not None:
                    if proc.poll() is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        except OSError as exc:
                            raise SandboxCleanupError("Cannot terminate supervisor") from exc
                        try:
                            proc.wait(timeout=1)
                        except (OSError, subprocess.TimeoutExpired) as exc:
                            raise SandboxCleanupError("Supervisor termination unconfirmed") from exc
                    proc.stdin.close()
                    proc.stdout.close()
        ok = reason == "clean exit"
        return SandboxResult(session_id, "staged" if ok else "rejected", reason,
                             source_hash, transcript.hexdigest(), calls,
                             staged if ok else None, time.monotonic() - begin,
                             "lab-single-process" if self.single_process else "lab-multiprocess")


@dataclass(frozen=True)
class VerifiedSession:
    """Opaque one-use handle and immutable receipt bytes retained by the host."""
    session_id: str
    source_sha256: str
    transcript_sha256: str
    receipt_body_json: bytes
    receipt_signature: str
    profile: str = "lab-multiprocess"


class SandboxWorkflow:
    """Compose a sandbox runner with the existing trusted VDK workflow.

    Host-only object. No worker receives a reference to this object. Pending
    sessions are intentionally ephemeral and bounded, not a durable queue.
    """
    def __init__(self, runner: SandboxRunner, workflow: TrustedWorkflow):
        self._runner, self._workflow = runner, workflow
        self._pending = {}
        self._lock = threading.Lock()

    def run_and_verify(self, worker_source: bytes, inputs: dict, *, revision: str,
                       expected_version: str) -> tuple[SandboxResult, VerifiedSession | None]:
        result = self._runner.run(worker_source, inputs)
        if result.status != "staged" or result.payload_json is None:
            return result, None
        c = self._workflow.contract
        proposal = Proposal(tenant_id=c.tenant_id, workflow=c.workflow, action=c.action,
                            record_id=c.record_id, revision=revision, expected_version=expected_version,
                            payload=_parse(result.payload_json))
        receipt = self._workflow.verify(proposal)
        if not receipt.body.get("allowed"):
            return result, None
        token = VerifiedSession(result.session_id, result.source_sha256, result.transcript_sha256,
                                canonical(receipt.body), receipt.signature, result.profile)
        with self._lock:
            if len(self._pending) >= 32:
                raise RuntimeError("Pending session limit; discard or accept an existing session")
            self._pending[token.session_id] = (token, canonical(proposal.model_dump(mode="json")))
        return result, token

    def discard(self, token: VerifiedSession) -> None:
        self._take(token)

    def _take(self, token: VerifiedSession):
        with self._lock:
            stored = self._pending.get(token.session_id)
            if stored is None or stored[0] != token:
                raise PermissionError("Unknown, altered or consumed sandbox session")
            del self._pending[token.session_id]
            return stored

    def accept_and_execute(self, token: VerifiedSession, commit_fn):
        exact, proposal_json = self._take(token)
        proposal = Proposal.model_validate_json(proposal_json)
        receipt = Receipt(_parse(exact.receipt_body_json), exact.receipt_signature)
        return self._workflow.accept_and_execute(proposal, receipt, commit_fn)
