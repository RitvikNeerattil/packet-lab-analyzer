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

import packetlab_testgen.scenarios  # noqa: F401  (registers the catalogue)
from packetlab_engine import sandbox
from packetlab_testgen.registry import SCENARIOS, generate, instance_seed

pytestmark = pytest.mark.linux

SETUP = """
import ctypes, errno, fcntl, json, mmap, os, signal, socket, subprocess, sys, threading, time
from packetlab_engine.sandbox import lock_down
early = open(sys.argv[1], "rb")
target = sys.argv[2]
parent = os.getppid()  # looked up here because the sandbox refuses the call
assert parent > 0
libc = ctypes.CDLL(None, use_errno=True)
{before}
{lock}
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
        "bytearray(50_000_000)",
        "json.dumps({'a': 1.5})",
        "os.urandom(16)",
        "os.lseek(early.fileno(), 0, os.SEEK_CUR); os.fstat(early.fileno())",
        "time.monotonic()",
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
    "open(sys.argv[1], 'rb')",
    "open(target, 'wb')",
    "open(sys.argv[1], 'ab')",
    "open(sys.argv[1], 'r+b')",
    "os.open(target, os.O_CREAT | os.O_RDONLY)",
    "os.open(os.path.dirname(target), os.O_TMPFILE | os.O_RDWR)",
    "os.stat(sys.argv[1])",
    "os.listdir('/')",
    "os.readlink('/proc/self/exe')",
    "os.getcwd()",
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
    "os.dup(early.fileno())",
    "time.sleep(0.001)",
    "mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_EXEC)",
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
    # Opened before the lock and read after it: the kernel writes the text on reading.
    before = "files = [open('/proc/self/limits'), open('/proc/self/status')]"
    action = "print(*(f.read() for f in files), sep='\\n')"
    lock = "lock_down(cpu_seconds=7, address_space_bytes=1 << 29)"
    output = probe(tmp_path, action, before, lock)
    seen = {line[:25].strip(): line[25:].split()[:2] for line in output.splitlines()}
    assert seen["Max cpu time"] == ["7", "7"]
    assert seen["Max address space"] == [str(1 << 29)] * 2
    assert seen["Max open files"] == ["32", "32"]
    for name in ("file size", "core file size", "locked memory", "msgqueue size", "processes"):
        assert seen[f"Max {name}"] == ["0", "0"], name
    locked, free = status_of(output), status_of(probe(tmp_path, action, before, lock=""))
    assert locked["NoNewPrivs"] == "1"
    assert locked["Seccomp"] == "2"
    # A runner may already have a filter of its own, so count them.
    assert int(locked["Seccomp_filters"]) == int(free["Seccomp_filters"]) + 1


@pytest.mark.parametrize("limits", ["0, 1 << 30", "-1, 1 << 30", "5, 0", "5, -1"])
def test_a_limit_that_means_no_limit_is_refused(tmp_path: Path, limits: str) -> None:
    with pytest.raises(AssertionError, match="SandboxError: limits must be positive"):
        probe(tmp_path, "pass", lock=f"lock_down({limits})")


@pytest.mark.parametrize("locked", [True, False])
def test_the_same_user_cannot_look_into_it(locked: bool) -> None:
    if os.getuid() == 0:
        pytest.skip("root may look anyway")
    code = "import sys\nfrom packetlab_engine.sandbox import lock_down\n"
    code += f"{LOCK if locked else ''}\nprint('ready', flush=True)\nsys.stdin.read()\n"
    with subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as child:
        assert child.stdout
        assert child.stdout.readline() == "ready\n"
        try:
            for name in ("environ", "mem"):
                path = Path(f"/proc/{child.pid}/{name}")
                if locked:
                    with pytest.raises(PermissionError):
                        path.open("rb")
                else:
                    path.open("rb").close()
        finally:
            child.kill()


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
    for number in range(600):
        for other in sandbox.ARCHES.values():
            if other is not arch:
                assert verdict(program, other.audit_id, number) == sandbox.RET_KILL_PROCESS
        allowed = {*arch.allowed.values(), *arch.memory_calls.values()}
        expected = sandbox.RET_ALLOW if number in allowed else deny
        assert verdict(program, arch.audit_id, number) == expected
        # The x32 interface sets this bit and shares the audit id of x86_64.
        assert verdict(program, arch.audit_id, number | 0x40000000) == deny
    for number in arch.memory_calls.values():
        for protection in range(8):
            expected = deny if protection & 4 else sandbox.RET_ALLOW
            assert verdict(program, arch.audit_id, number, (0, 4096, protection)) == expected


KILL, DENY, ALLOW = 0x80000000, 0x00050001, 0x7FFF0000


@pytest.mark.parametrize(
    ("name", "arch", "number", "arguments", "expected"),
    [
        ("x86_64", 0xC000003E, 0, (3,), ALLOW),  # read
        ("x86_64", 0xC000003E, 41, (2, 1), DENY),  # socket
        ("x86_64", 0xC000003E, 62, (1, 0), DENY),  # kill
        ("x86_64", 0xC000003E, 257, (0, 0, 0), DENY),  # openat, O_RDONLY
        ("x86_64", 0xC000003E, 72, (3, 3), DENY),  # fcntl, F_GETFL
        ("x86_64", 0xC000003E, 9, (0, 4096, 3), ALLOW),  # mmap, read and write
        ("x86_64", 0xC000003E, 9, (0, 4096, 5), DENY),  # mmap, read and execute
        ("x86_64", 0xC000003E, 10, (0, 4096, 1), ALLOW),  # mprotect, read
        ("x86_64", 0xC000003E, 10, (0, 4096, 1 << 32 | 4), DENY),  # mprotect, execute
        ("x86_64", 0x40000003, 3, (), KILL),  # i386
        ("aarch64", 0xC00000B7, 63, (3,), ALLOW),  # read
        ("aarch64", 0xC00000B7, 198, (2, 1), DENY),  # socket
        ("aarch64", 0xC00000B7, 129, (1, 0), DENY),  # kill
        ("aarch64", 0xC00000B7, 56, (0, 0, 0), DENY),  # openat, O_RDONLY
        ("aarch64", 0xC00000B7, 222, (0, 4096, 3), ALLOW),  # mmap, read and write
        ("aarch64", 0xC00000B7, 226, (0, 4096, 5), DENY),  # mprotect, read and execute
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


def test_the_engine_gives_the_same_results_inside(tmp_path: Path) -> None:
    """Every scenario in one locked process. A missing import or system call would show."""
    script = """
import hashlib, io, json, sys
from pathlib import Path
from packetlab_engine import job  # the imports of the real job, and nothing else
from packetlab_engine.sandbox import lock_down
# In memory, because a job may hold only 32 descriptors.
captures = [io.BytesIO(path.read_bytes()) for path in sorted(Path(sys.argv[1]).iterdir())]
if sys.argv[2] == "locked":
    lock_down(50, 1 << 30)
for stream in captures:
    try:
        text = json.dumps(job.analyze(stream).to_dict())
    except job.CaptureError as exc:
        text = exc.code
    print(hashlib.sha256(text.encode()).hexdigest())
"""
    for name, item in SCENARIOS.items():
        capture = generate(item, instance_seed("dev", name, 0))
        capture.write_pcap(tmp_path / f"{name}.pcap", nano=item.nano)
        capture.write_pcapng(tmp_path / f"{name}.pcapng")
    (tmp_path / "broken").write_bytes(b"not a capture at all, sorry")
    runs = [
        subprocess.run(  # noqa: S603
            [sys.executable, "-I", "-c", script, str(tmp_path), mode],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        for mode in ("locked", "free")
    ]
    assert [run.stderr for run in runs if run.returncode] == []
    locked, free = (run.stdout.splitlines() for run in runs)
    assert len(locked) == 2 * len(SCENARIOS) + 1
    assert len(set(locked)) > len(SCENARIOS) / 2
    assert locked == free
