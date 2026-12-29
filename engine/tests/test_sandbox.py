"""Each probe runs in its own interpreter, because lock_down() cannot be undone."""

import errno
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

if sys.platform != "linux":
    pytest.skip("uses Linux kernel features", allow_module_level=True)

from packetlab_engine import sandbox

pytestmark = pytest.mark.linux

SETUP = """
import ctypes, errno, fcntl, mmap, multiprocessing, os, signal, socket, subprocess, sys, threading
from packetlab_engine.sandbox import lock_down
early = open(sys.argv[1], "rb")
target = sys.argv[2]
parent = os.getppid()  # looked up here because the sandbox refuses the call
assert parent > 0
{before}
{lock}
libc = ctypes.CDLL(None, use_errno=True)
QUEUE = b"/packetlab-test-%d" % os.getpid()
def raw(result):
    if result == -1:
        raise OSError(ctypes.get_errno(), "raw call")
    return result
try:
    {action}
except PermissionError as exc:
    print("denied" if exc.errno == errno.EPERM else errno.errorcode[exc.errno])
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
        "os.close(os.dup(early.fileno()))",
        "assert os.get_inheritable(early.fileno()) is False",
    ],
)
def test_work_a_parser_needs_still_works(tmp_path: Path, action: str) -> None:
    assert probe(tmp_path, action) == "allowed"


# Each of these works without the sandbox, which the second test shows.
PAIRED = [
    "socket.socket(socket.AF_UNIX)",
    "socket.socket(socket.AF_INET)",
    "socket.socketpair()",
    "os.fork() or os._exit(0)",
    "os.posix_spawn(sys.executable, [sys.executable, '-c', ''], {})",
    "os.kill(parent, 0)",
    "os.kill(-1, 0)",
    "os.kill(child.pid, signal.SIGTERM)",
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
    "os.pidfd_open(parent)",
    # raw() judges the creation. The outer call only cleans up.
    "libc.shmctl(raw(libc.shmget(0, 4096, 0o1600)), 0, None)",
    "libc.semctl(raw(libc.semget(0, 1, 0o1600)), 0, 0)",
    "libc.msgctl(raw(libc.msgget(0, 0o1600)), 0, None)",
    "raw(libc.mq_open(QUEUE, os.O_CREAT | os.O_RDWR, 0o600, None)); libc.mq_unlink(QUEUE)",
    "raw(libc.prctl(4, 1, 0, 0, 0))",
    "fcntl.fcntl(early, fcntl.F_SETOWN, parent)",
    "fcntl.fcntl(early, fcntl.F_SETFL, os.O_NONBLOCK)",
]
# The host's own policy may refuse these too, so a refusal is only an observation.
UNPAIRED = [
    "os.execv(sys.executable, [sys.executable, '-c', ''])",
    "os.unshare(os.CLONE_NEWUSER)",
    "raw(libc.ptrace(16, parent, 0, 0))",
    "raw(libc.process_vm_readv(parent, None, 0, None, 0, 0))",
    "raw(libc.syscall(425, 1, None))",
]
# Waits for input, so it lives until it is signalled or the probe exits.
CHILD = (
    "child = subprocess.Popen(['cat'], stdin=subprocess.PIPE,"
    " stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)"
)


@pytest.mark.parametrize("action", PAIRED + UNPAIRED)
def test_everything_else_is_denied(tmp_path: Path, action: str) -> None:
    assert probe(tmp_path, action, CHILD if "child" in action else "") == "denied"


@pytest.mark.parametrize("action", PAIRED)
def test_the_same_actions_work_without_the_sandbox(tmp_path: Path, action: str) -> None:
    before = CHILD if "child" in action else ""
    assert probe(tmp_path, action, before, lock="") == "allowed"


def test_the_signal_control_really_delivers(tmp_path: Path) -> None:
    """Apart from the probe: wait() is refused in the sandbox too and would hide a delivery."""
    action = "os.kill(child.pid, signal.SIGTERM); assert child.wait(5) == -signal.SIGTERM"
    assert probe(tmp_path, action, CHILD, lock="") == "allowed"


def status_of(output: str) -> dict[str, str]:
    return {k: v.strip() for k, _, v in (line.partition(":\t") for line in output.splitlines())}


def test_limits_and_flags_are_really_set(tmp_path: Path) -> None:
    action = "print(open('/proc/self/limits').read(), open('/proc/self/status').read(), sep='\\n')"
    output = probe(tmp_path, action, lock="lock_down(cpu_seconds=7, address_space_bytes=1 << 29)")
    seen = {line[:25].strip(): line[25:].split()[:2] for line in output.splitlines()}
    assert seen["Max cpu time"] == ["7", "7"]
    assert seen["Max address space"] == [str(1 << 29)] * 2
    for name in ("Max file size", "Max core file size", "Max locked memory", "Max msgqueue size"):
        assert seen[name] == ["0", "0"], name
    assert seen["Max open files"] == ["32", "32"]
    locked, free = status_of(output), status_of(probe(tmp_path, action, lock=""))
    assert locked["NoNewPrivs"] == "1"
    assert locked["Seccomp"] == "2"
    # A runner may already have a filter of its own, so count them.
    assert int(locked["Seccomp_filters"]) == int(free["Seccomp_filters"]) + 1


def test_its_proc_files_belong_to_root(tmp_path: Path) -> None:
    """The visible effect of being non-dumpable: the same uid cannot open them."""
    action = "print(os.stat('/proc/self/mem').st_uid)"
    if os.getuid() == 0:
        pytest.skip("root owns the file either way")
    assert probe(tmp_path, action).splitlines()[0] == "0"
    assert probe(tmp_path, action, lock="").splitlines()[0] == str(os.getuid())


def verdict(program: bytes, arch: int, number: int, arguments: tuple[int, ...] = ()) -> int:
    """Interpret the filter for one call, as the kernel would."""
    words = list(arguments) + [0] * (6 - len(arguments))
    data = struct.pack("<iIQ6Q", number, arch, 0, *words)
    code = list(struct.iter_unpack("=HBBI", program))
    at = accumulator = 0
    while True:
        operation, if_true, if_false, value = code[at]
        at += 1
        if operation == 0x20:  # load a 32-bit word
            (accumulator,) = struct.unpack_from("<I", data, value)
        elif operation == 0x15:  # jump if equal
            at += if_true if accumulator == value else if_false
        elif operation == 0x45:  # jump if any bit is set
            at += if_true if accumulator & value else if_false
        else:
            assert operation == 0x06  # return
            return int(value)


@pytest.mark.parametrize("name", sorted(sandbox.ARCHES))
def test_filter_program(name: str) -> None:
    arch = sandbox.ARCHES[name]
    program = sandbox.build_filter(arch)
    deny = sandbox.RET_ERRNO | errno.EPERM
    special = {arch.fcntl, *(number for number, _ in arch.open_calls.values())}
    for number in range(600):
        for other in sandbox.ARCHES.values():
            if other is not arch:
                assert verdict(program, other.audit_id, number) == sandbox.RET_KILL_PROCESS
        if number not in special:
            allowed = number in arch.allowed.values()
            expected = sandbox.RET_ALLOW if allowed else deny
            assert verdict(program, arch.audit_id, number) == expected
        # The x32 interface sets this bit and shares the audit id of x86_64.
        assert verdict(program, arch.audit_id, number | 0x40000000) == deny
    for command in range(1100):
        expected = sandbox.RET_ALLOW if command in sandbox.FCNTL_COMMANDS else deny
        assert verdict(program, arch.audit_id, arch.fcntl, (3, command)) == expected
    for number, index in arch.open_calls.values():
        for flags in (os.O_RDONLY, os.O_CLOEXEC, os.O_DIRECTORY):
            call = (0,) * index + (flags,)
            assert verdict(program, arch.audit_id, number, call) == sandbox.RET_ALLOW
        for flags in (os.O_WRONLY, os.O_RDWR, os.O_CREAT, os.O_TRUNC, os.O_APPEND):
            call = (0,) * index + (flags,)
            assert verdict(program, arch.audit_id, number, call) == deny


KILL, DENY, ALLOW = 0x80000000, 0x00050001, 0x7FFF0000


@pytest.mark.parametrize(
    ("name", "arch", "number", "arguments", "expected"),
    [
        ("x86_64", 0xC000003E, 0, (3,), ALLOW),  # read
        ("x86_64", 0xC000003E, 41, (2, 1), DENY),  # socket
        ("x86_64", 0xC000003E, 62, (1, 0), DENY),  # kill
        ("x86_64", 0xC000003E, 257, (0, 0, 0o2000000), ALLOW),  # openat, O_CLOEXEC
        ("x86_64", 0xC000003E, 257, (0, 0, 0o101), DENY),  # openat, O_CREAT | O_WRONLY
        ("x86_64", 0xC000003E, 72, (3, 3), ALLOW),  # fcntl, F_GETFL
        ("x86_64", 0xC000003E, 72, (3, 8), DENY),  # fcntl, F_SETOWN
        ("x86_64", 0xC000003E, 72, (3, 1 << 32 | 8), DENY),  # the kernel drops the high half
        ("x86_64", 0xC000003E, 72, (3, 1 << 32 | 3), ALLOW),
        ("x86_64", 0x40000003, 3, (), KILL),  # i386
        ("aarch64", 0xC00000B7, 63, (3,), ALLOW),  # read
        ("aarch64", 0xC00000B7, 198, (2, 1), DENY),  # socket
        ("aarch64", 0xC00000B7, 129, (1, 0), DENY),  # kill
        ("aarch64", 0xC00000B7, 56, (0, 0, 0o101), DENY),  # openat, O_CREAT | O_WRONLY
        ("aarch64", 0xC00000B7, 25, (3, 1030), ALLOW),  # fcntl, F_DUPFD_CLOEXEC
        ("aarch64", 0xC00000B7, 25, (3, 1 << 32 | 8), DENY),  # fcntl, F_SETOWN
        ("aarch64", 0x40000028, 3, (), KILL),  # 32-bit arm
    ],
)
def test_filter_against_numbers_from_the_kernel_headers(
    name: str, arch: int, number: int, arguments: tuple[int, ...], expected: int
) -> None:
    """Written out by hand, so a wrong constant in the module cannot hide."""
    program = sandbox.build_filter(sandbox.ARCHES[name])
    assert verdict(program, arch, number, arguments) == expected


def test_a_filter_the_kernel_refuses_stops_the_job(tmp_path: Path) -> None:
    before = "from packetlab_engine import sandbox; sandbox.build_filter = lambda arch: b''"
    with pytest.raises(AssertionError, match=r"SandboxError: prctl\(22\) failed"):
        probe(tmp_path, "print('still running')", before)


def test_unknown_machine_and_refused_calls_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("platform.machine", lambda: "riscv64")
    with pytest.raises(sandbox.SandboxError, match="riscv64"):
        sandbox.install_filter()
    with pytest.raises(sandbox.SandboxError, match="failed"):
        sandbox._prctl(sandbox.PR_SET_DUMPABLE, 99)


def test_threads_cannot_start(tmp_path: Path) -> None:
    script = "\n    ".join(
        ["try:", "    threading.Thread(target=print).start()", "except RuntimeError:"]
    )
    assert probe(tmp_path, script + "\n        raise PermissionError(errno.EPERM, '')") == "denied"


def test_refuses_to_lock_down_while_threads_run(tmp_path: Path) -> None:
    before = "threading.Thread(target=threading.Event().wait, daemon=True).start()"
    with pytest.raises(AssertionError, match="SandboxError"):
        probe(tmp_path, "pass", before)


def test_memory_limit_is_enforced(tmp_path: Path) -> None:
    script = "\n    ".join(["try:", "    bytearray(2 << 30)", "except MemoryError:"])
    assert probe(tmp_path, script + "\n        raise PermissionError(errno.EPERM, '')") == "denied"
