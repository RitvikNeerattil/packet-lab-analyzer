"""Each probe runs in its own interpreter, because lock_down() cannot be undone."""

import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.linux,
    pytest.mark.skipif(sys.platform != "linux", reason="uses Linux kernel features"),
]

SETUP = """
import ctypes, errno, mmap, multiprocessing, os, signal, socket, subprocess, sys, threading
from packetlab_engine.sandbox import lock_down
early = open(sys.argv[1], "rb")
target = sys.argv[2]
{before}
{lock}
libc = ctypes.CDLL(None, use_errno=True)
def raw(result):
    if result == -1:
        raise OSError(ctypes.get_errno(), "raw call")
try:
    {action}
except PermissionError:
    print("denied")
else:
    print("allowed")
"""


LOCK = "lock_down(cpu_seconds=5, address_space_bytes=1 << 30)"


def probe(tmp_path: Path, action: str, before: str = "", lock: str = LOCK) -> str:
    source = tmp_path / "readable.bin"
    source.write_bytes(b"capture bytes")
    done = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-c",
            SETUP.format(action=action, before=before, lock=lock),
            str(source),
            str(tmp_path / "new"),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    if lock:
        assert not (tmp_path / "new").exists()
    return done.stdout.strip()


@pytest.mark.parametrize(
    "action",
    [
        "assert early.read() == b'capture bytes'",
        "open(sys.argv[1], 'rb').read()",
        "bytearray(50_000_000)",
        "import json, decimal, ipaddress; json.dumps({'a': 1})",
        "os.urandom(16)",
    ],
)
def test_work_a_parser_needs_still_works(tmp_path: Path, action: str) -> None:
    assert probe(tmp_path, action) == "allowed"


@pytest.mark.parametrize(
    "action",
    [
        "socket.socket(socket.AF_UNIX)",
        "socket.socket(socket.AF_INET)",
        "socket.socketpair()",
        "os.fork()",
        "os.execv(sys.executable, [sys.executable, '-c', ''])",
        "os.posix_spawn(sys.executable, [sys.executable, '-c', ''], {})",
        "os.kill(os.getppid(), signal.SIGTERM)",
        "os.kill(-1, 0)",
        "open(target, 'wb')",
        "open(sys.argv[1], 'ab')",
        "open(sys.argv[1], 'r+b')",
        "os.open(target, os.O_CREAT | os.O_RDONLY)",
        "os.open(os.path.dirname(target), os.O_TMPFILE | os.O_RDWR)",
        "os.mkdir(target)",
        "os.symlink('x', target)",
        "os.link(sys.argv[1], target)",
        "os.rename(sys.argv[1], target)",
        "os.unlink(sys.argv[1])",
        "os.mkfifo(target)",
        "os.chmod(sys.argv[1], 0o777)",
        "os.utime(sys.argv[1])",
        "os.memfd_create('x')",
        "os.pidfd_open(os.getppid())",
        "os.unshare(os.CLONE_NEWUSER)",
        "raw(libc.ptrace(16, os.getppid(), 0, 0))",
        "raw(libc.shmget(0, 4096, 0o1600))",
        "raw(libc.semget(0, 1, 0o1600))",
        "raw(libc.msgget(0, 0o1600))",
        "raw(libc.mq_open(b'/x', os.O_CREAT | os.O_RDWR, 0o600, None))",
        "raw(libc.process_vm_readv(os.getppid(), None, 0, None, 0, 0))",
        "raw(libc.prctl(4, 1, 0, 0, 0))",
        "raw(libc.syscall(425, 1, None))",
    ],
)
def test_everything_else_is_denied(tmp_path: Path, action: str) -> None:
    assert probe(tmp_path, action) == "denied"


def test_threads_cannot_start(tmp_path: Path) -> None:
    script = "\n    ".join(
        ["try:", "    threading.Thread(target=print).start()", "except RuntimeError:"]
    )
    assert probe(tmp_path, script + "\n        raise PermissionError") == "denied"


def test_refuses_to_lock_down_while_threads_run(tmp_path: Path) -> None:
    before = "threading.Thread(target=threading.Event().wait, daemon=True).start()"
    with pytest.raises(AssertionError, match="SandboxError"):
        probe(tmp_path, "pass", before)


def test_memory_limit_is_enforced(tmp_path: Path) -> None:
    script = "\n    ".join(["try:", "    bytearray(2 << 30)", "except MemoryError:"])
    assert probe(tmp_path, script + "\n        raise PermissionError") == "denied"


@pytest.mark.parametrize(
    "action",
    [
        "socket.socket(socket.AF_UNIX)",
        "socket.socketpair()",
        "os.kill(os.getppid(), 0)",
        "os.posix_spawn(sys.executable, [sys.executable, '-c', ''], {})",
        "open(target, 'wb')",
        "open(sys.argv[1], 'r+b')",
        "os.mkdir(target)",
        "os.rename(sys.argv[1], target)",
        "os.memfd_create('x')",
        "os.pidfd_open(os.getppid())",
        "raw(libc.prctl(4, 1, 0, 0, 0))",
    ],
)
def test_control_same_actions_work_without_the_sandbox(tmp_path: Path, action: str) -> None:
    """Shows that a denial above comes from the sandbox and not from the test setup."""
    assert probe(tmp_path, action, lock="") == "allowed"
