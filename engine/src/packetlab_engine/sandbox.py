"""Self-imposed restrictions for a parser job. Linux only.

A job calls lock_down() after its imports and before it reads one byte of a capture.
From then on the kernel refuses everything outside a short allowlist. The job can compute,
use memory, and read and write the descriptors it already holds. It cannot open, look up or
list a file, open a socket, start a process or thread, signal anything, or map executable
memory. The restrictions cannot be undone by the process.

What this cannot do: close descriptors or clear memory that the process had before, or limit
the time a job spends waiting. The supervisor starts each job with two descriptors and an
empty environment, and kills it when its time is up. This is a second wall: the container
already has no network, no secrets and a read-only root.
"""

import ctypes
import errno
import os
import platform
import resource
import struct
import threading
from dataclasses import dataclass

PR_SET_DUMPABLE = 4
PR_SET_SECCOMP = 22
PR_SET_NO_NEW_PRIVS = 38
SECCOMP_MODE_FILTER = 2

RET_KILL_PROCESS = 0x80000000
RET_ERRNO = 0x00050000
RET_ALLOW = 0x7FFF0000

# Classic BPF opcodes, and offsets into struct seccomp_data.
LOAD_WORD = 0x20
JUMP_EQUAL = 0x15
JUMP_ANY_BIT = 0x45
RETURN = 0x06
OFFSET_NUMBER = 0
OFFSET_ARCH = 4
OFFSET_ARGS = 16

PROT_EXEC = 4


class SandboxError(RuntimeError):
    """The restrictions could not be applied. The job must not continue."""


@dataclass(frozen=True, slots=True)
class Arch:
    audit_id: int
    allowed: dict[str, int]
    memory_calls: dict[str, int]
    """Allowed without PROT_EXEC in their third argument."""


X86_64 = Arch(
    audit_id=0xC000003E,
    allowed={
        "read": 0,
        "write": 1,
        "close": 3,
        "fstat": 5,
        "lseek": 8,
        "munmap": 11,
        "brk": 12,
        "rt_sigaction": 13,
        "rt_sigprocmask": 14,
        "rt_sigreturn": 15,
        "mremap": 25,
        "madvise": 28,
        "exit": 60,
        "futex": 202,
        "restart_syscall": 219,
        "clock_gettime": 228,
        "exit_group": 231,
        "getrandom": 318,
    },
    memory_calls={"mmap": 9, "mprotect": 10},
)

AARCH64 = Arch(
    audit_id=0xC00000B7,
    allowed={
        "close": 57,
        "lseek": 62,
        "read": 63,
        "write": 64,
        "fstat": 80,
        "exit": 93,
        "exit_group": 94,
        "futex": 98,
        "clock_gettime": 113,
        "restart_syscall": 128,
        "rt_sigaction": 134,
        "rt_sigprocmask": 135,
        "rt_sigreturn": 139,
        "brk": 214,
        "munmap": 215,
        "mremap": 216,
        "madvise": 233,
        "getrandom": 278,
    },
    memory_calls={"mmap": 222, "mprotect": 226},
)

ARCHES = {"x86_64": X86_64, "aarch64": AARCH64}


def build_filter(arch: Arch) -> bytes:
    """Compile the allowlist to classic BPF.

    A call that is not listed fails with EPERM. A call made through another
    architecture's interface kills the process, because its numbers mean other things.
    """
    deny = RET_ERRNO | errno.EPERM

    def op(code: int, k: int, if_true: int = 0, if_false: int = 0) -> bytes:
        return struct.pack("=HBBI", code, if_true, if_false, k)

    program = [
        op(LOAD_WORD, OFFSET_ARCH),
        op(JUMP_EQUAL, arch.audit_id, 1, 0),
        op(RETURN, RET_KILL_PROCESS),
        op(LOAD_WORD, OFFSET_NUMBER),
    ]
    for number in arch.allowed.values():
        program += [op(JUMP_EQUAL, number, 0, 1), op(RETURN, RET_ALLOW)]
    for number in arch.memory_calls.values():
        program += [
            op(JUMP_EQUAL, number, 0, 4),
            op(LOAD_WORD, OFFSET_ARGS + 8 * 2),  # low half, little endian
            op(JUMP_ANY_BIT, PROT_EXEC, 0, 1),
            op(RETURN, deny),
            op(RETURN, RET_ALLOW),
        ]
    program.append(op(RETURN, deny))
    return b"".join(program)


class _Program(ctypes.Structure):
    _fields_ = (("length", ctypes.c_ushort), ("filter", ctypes.c_char_p))


def _prctl(option: int, arg2: int, arg3: object = 0) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    third = ctypes.c_ulong(arg3) if isinstance(arg3, int) else arg3
    zero = ctypes.c_ulong(0)
    if libc.prctl(option, ctypes.c_ulong(arg2), third, zero, zero) != 0:
        code = ctypes.get_errno()
        raise SandboxError(f"prctl({option}) failed: {os.strerror(code)}")


def make_undumpable() -> None:
    """Keep same-uid processes from attaching, or reading /proc files such as mem and fd."""
    _prctl(PR_SET_DUMPABLE, 0)


def apply_rlimits(cpu_seconds: int, address_space_bytes: int) -> None:
    """Set hard limits, so the process cannot raise them again."""
    if cpu_seconds <= 0 or address_space_bytes <= 0:  # -1 would mean "no limit"
        raise SandboxError("limits must be positive")
    # At the hard CPU limit the kernel sends SIGKILL, which looks like running out of memory.
    # One second earlier the soft limit sends SIGXCPU, which says what happened.
    for kind, value in (
        (resource.RLIMIT_CPU, cpu_seconds),
        (resource.RLIMIT_AS, address_space_bytes),
        (resource.RLIMIT_FSIZE, 0),
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_NOFILE, 32),
        (resource.RLIMIT_NPROC, 0),
        (resource.RLIMIT_MEMLOCK, 0),
        (resource.RLIMIT_MSGQUEUE, 0),
    ):
        try:
            hard = value + 1 if kind == resource.RLIMIT_CPU else value
            resource.setrlimit(kind, (value, hard))
        except (OSError, ValueError) as exc:
            raise SandboxError(f"setrlimit({kind}) failed") from exc


def install_filter() -> None:
    """Install the seccomp filter for good. Raises SandboxError if that fails."""
    arch = ARCHES.get(platform.machine())
    if arch is None:
        raise SandboxError(f"no syscall allowlist for {platform.machine()}")
    try:
        threads = len(os.listdir("/proc/self/task"))  # noqa: PTH208
    except OSError as exc:
        raise SandboxError("cannot count the threads") from exc
    if threading.active_count() != 1 or threads != 1:
        raise SandboxError("the filter covers one thread, but others are running")
    code = build_filter(arch)
    program = _Program(len(code) // 8, code)
    _prctl(PR_SET_NO_NEW_PRIVS, 1)
    _prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(program))


def lock_down(cpu_seconds: int, address_space_bytes: int) -> None:
    make_undumpable()
    apply_rlimits(cpu_seconds, address_space_bytes)
    install_filter()
