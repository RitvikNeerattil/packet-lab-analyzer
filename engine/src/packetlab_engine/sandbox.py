"""Self-imposed restrictions for a parser job. Linux only.

A job calls lock_down() after its imports and before it reads one byte of a capture.
From then on the kernel refuses everything outside a short allowlist: no sockets, no new
processes, no signals to other processes, no System V or POSIX IPC objects, and no
opening files for writing. Reading files, handling its own signals and writing to
descriptors it already holds stay possible. The restrictions cannot be undone by the
process. This is a second wall: the container already has no network, no secrets and a
read-only root.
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

# Reading and copying descriptors and their flags, as the interpreter does. The other
# commands stay out: F_SETOWN, for one, directs signals at another process.
FCNTL_COMMANDS = (0, 1, 2, 3, 1030)  # DUPFD, GETFD, SETFD, GETFL, DUPFD_CLOEXEC

WRITE_FLAGS = 0o1 | 0o2 | 0o100 | 0o1000 | 0o2000  # WRONLY, RDWR, CREAT, TRUNC, APPEND


class SandboxError(RuntimeError):
    """The restrictions could not be applied. The job must not continue."""


@dataclass(frozen=True, slots=True)
class Arch:
    audit_id: int
    allowed: dict[str, int]
    open_calls: dict[str, tuple[int, int]]
    """Name to (number, index of the flags argument). Allowed read-only."""
    fcntl: int
    """Allowed for FCNTL_COMMANDS only."""


X86_64 = Arch(
    audit_id=0xC000003E,
    allowed={
        "read": 0,
        "write": 1,
        "close": 3,
        "stat": 4,
        "fstat": 5,
        "lstat": 6,
        "poll": 7,
        "lseek": 8,
        "mmap": 9,
        "mprotect": 10,
        "munmap": 11,
        "brk": 12,
        "rt_sigaction": 13,
        "rt_sigprocmask": 14,
        "rt_sigreturn": 15,
        "pread64": 17,
        "readv": 19,
        "writev": 20,
        "sched_yield": 24,
        "mremap": 25,
        "madvise": 28,
        "nanosleep": 35,
        "getpid": 39,
        "exit": 60,
        "getcwd": 79,
        "readlink": 89,
        "gettimeofday": 96,
        "getrusage": 98,
        "getuid": 102,
        "getgid": 104,
        "geteuid": 107,
        "getegid": 108,
        "sigaltstack": 131,
        "gettid": 186,
        "futex": 202,
        "getdents64": 217,  # imports list directories
        "restart_syscall": 219,
        "clock_gettime": 228,
        "clock_getres": 229,
        "clock_nanosleep": 230,
        "exit_group": 231,
        "newfstatat": 262,
        "readlinkat": 267,
        "ppoll": 271,
        "getrandom": 318,
        "statx": 332,
        "rseq": 334,
    },
    open_calls={"open": (2, 1), "openat": (257, 2)},
    fcntl=72,
)

AARCH64 = Arch(
    audit_id=0xC00000B7,
    allowed={
        "getcwd": 17,
        "close": 57,
        "getdents64": 61,
        "lseek": 62,
        "read": 63,
        "write": 64,
        "readv": 65,
        "writev": 66,
        "pread64": 67,
        "ppoll": 73,
        "readlinkat": 78,
        "newfstatat": 79,
        "fstat": 80,
        "exit": 93,
        "exit_group": 94,
        "futex": 98,
        "nanosleep": 101,
        "clock_gettime": 113,
        "clock_getres": 114,
        "clock_nanosleep": 115,
        "sched_yield": 124,
        "restart_syscall": 128,
        "sigaltstack": 132,
        "rt_sigaction": 134,
        "rt_sigprocmask": 135,
        "rt_sigreturn": 139,
        "getrusage": 165,
        "gettimeofday": 169,
        "getpid": 172,
        "getuid": 174,
        "geteuid": 175,
        "getgid": 176,
        "getegid": 177,
        "gettid": 178,
        "brk": 214,
        "munmap": 215,
        "mremap": 216,
        "mmap": 222,
        "mprotect": 226,
        "madvise": 233,
        "getrandom": 278,
        "statx": 291,
        "rseq": 293,
    },
    open_calls={"openat": (56, 2)},
    fcntl=25,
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
    for number, flags_index in arch.open_calls.values():
        program += [
            op(JUMP_EQUAL, number, 0, 4),
            op(LOAD_WORD, OFFSET_ARGS + 8 * flags_index),  # low half, little endian
            op(JUMP_ANY_BIT, WRITE_FLAGS, 0, 1),
            op(RETURN, deny),
            op(RETURN, RET_ALLOW),
        ]
    program += [
        op(JUMP_EQUAL, arch.fcntl, 0, 2 + 2 * len(FCNTL_COMMANDS)),
        op(LOAD_WORD, OFFSET_ARGS + 8),  # the kernel reads the command as 32 bits
    ]
    for command in FCNTL_COMMANDS:
        program += [op(JUMP_EQUAL, command, 0, 1), op(RETURN, RET_ALLOW)]
    program += [op(RETURN, deny), op(RETURN, deny)]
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
    for kind, value in (
        (resource.RLIMIT_CPU, cpu_seconds),
        (resource.RLIMIT_AS, address_space_bytes),
        (resource.RLIMIT_FSIZE, 0),
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_NOFILE, 32),
        (resource.RLIMIT_MEMLOCK, 0),
        (resource.RLIMIT_MSGQUEUE, 0),
    ):
        resource.setrlimit(kind, (value, value))


def install_filter() -> None:
    """Install the seccomp filter for good. Raises SandboxError if that fails."""
    arch = ARCHES.get(platform.machine())
    if arch is None:
        raise SandboxError(f"no syscall allowlist for {platform.machine()}")
    if threading.active_count() != 1 or len(os.listdir("/proc/self/task")) != 1:  # noqa: PTH208
        raise SandboxError("the filter covers one thread, but others are running")
    code = build_filter(arch)
    program = _Program(len(code) // 8, code)
    _prctl(PR_SET_NO_NEW_PRIVS, 1)
    _prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(program))


def lock_down(cpu_seconds: int, address_space_bytes: int) -> None:
    make_undumpable()
    apply_rlimits(cpu_seconds, address_space_bytes)
    install_filter()
