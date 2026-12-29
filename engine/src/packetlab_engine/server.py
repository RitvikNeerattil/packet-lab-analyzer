"""Parser supervisor: PID 1 of the parser container. Linux only.

    python -m packetlab_engine.server /run/parser/parser.sock

A client connects, sends one byte with one file descriptor attached, and reads JSON
lines. The lines of the job are relayed untouched, so the client must treat them as
hostile. The last line is always written by this process:

    {"event":"end","code":null}            the job ended by itself, without an error
    {"event":"end","code":"PARSE_TIMEOUT"}  anything else

A job could write an `end` line too, but not the last one. After every job all other
processes in the container are killed and reaped before the next one is accepted.
"""

import fcntl
import json
import os
import selectors
import signal
import socket
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from .sandbox import make_undumpable

CAPTURE_FD = 3
OUTPUT_FD = 4
CHUNK = 65_536
HANDSHAKE_SECONDS = 5.0
EXIT_GRACE_SECONDS = 1.0
SWEEP_SECONDS = 5.0


@dataclass(frozen=True, slots=True)
class Config:
    wall_seconds: float = 120
    cpu_seconds: int = 110
    memory_bytes: int = 1 << 30
    max_packets: int = 1_000_000
    max_capture_bytes: int = 52_428_800
    max_output_bytes: int = 8_388_608

    @classmethod
    def from_env(cls) -> Config:
        default = cls()

        def number(name: str, fallback: float) -> int:
            value = int(os.environ.get(name, "") or fallback)
            if value <= 0:
                raise ValueError(f"{name} must be positive")
            return value

        wall = number("PARSE_TIMEOUT_SECONDS", default.wall_seconds)
        return cls(
            wall_seconds=wall,
            cpu_seconds=number("PARSER_CPU_SECONDS", wall),
            memory_bytes=number("PARSER_MEMORY_BYTES", default.memory_bytes),
            max_packets=number("MAX_PACKETS", default.max_packets),
            max_capture_bytes=number("MAX_UPLOAD_BYTES", default.max_capture_bytes),
            max_output_bytes=number("PARSER_MAX_OUTPUT_BYTES", default.max_output_bytes),
        )


class CleanupError(RuntimeError):
    """A process of the last job may still be alive. This container must be replaced."""


def receive_capture(conn: socket.socket, max_bytes: int) -> int | None:
    """Return the one descriptor sent, if it is a regular file open for reading only."""
    conn.settimeout(HANDSHAKE_SECONDS)
    try:
        _, fds, flags, _ = socket.recv_fds(conn, 1, 1)
    except OSError:
        return None
    good = False
    try:
        for fd in fds:
            # recv_fds() accepts MSG_CMSG_CLOEXEC but ignores it. There are no threads,
            # so nothing can start a process before this line.
            os.set_inheritable(fd, False)
        if len(fds) == 1 and not flags & socket.MSG_CTRUNC:
            info = os.fstat(fds[0])
            mode = fcntl.fcntl(fds[0], fcntl.F_GETFL)
            good = (
                stat.S_ISREG(info.st_mode)
                and info.st_size <= max_bytes
                and mode & os.O_ACCMODE == os.O_RDONLY
                and not mode & os.O_PATH
            )
    finally:
        if not good:
            for fd in fds:
                os.close(fd)
    return fds[0] if good else None


def start_job(capture: int, output: int, config: Config) -> int:
    """Start a new program image that holds these two descriptors and no environment."""
    # Move both out of the way first: dup2 onto 3 must not overwrite the other one.
    high = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 10) for fd in (capture, output)]
    try:
        return os.posix_spawn(
            sys.executable,
            [
                sys.executable,
                "-I",
                "-m",
                "packetlab_engine.job",
                str(config.cpu_seconds),
                str(config.memory_bytes),
                str(config.max_packets),
            ],
            {},
            file_actions=[
                (os.POSIX_SPAWN_OPEN, 0, os.devnull, os.O_RDONLY, 0),
                (os.POSIX_SPAWN_OPEN, 1, os.devnull, os.O_WRONLY, 0),
                (os.POSIX_SPAWN_OPEN, 2, os.devnull, os.O_WRONLY, 0),
                (os.POSIX_SPAWN_DUP2, high[0], CAPTURE_FD),
                (os.POSIX_SPAWN_DUP2, high[1], OUTPUT_FD),
            ],
            setsid=True,
        )
    finally:
        for fd in high:
            os.close(fd)


def relay(conn: socket.socket, pipe: int, deadline: float, max_bytes: int) -> str | None:
    """Copy job output to the client until the job closes it. Return an error code."""
    total = 0
    with selectors.DefaultSelector() as ready:
        ready.register(pipe, selectors.EVENT_READ)
        ready.register(conn, selectors.EVENT_READ)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return "PARSE_TIMEOUT"
            for key, _ in ready.select(left):
                if key.fileobj is conn:
                    # The client has nothing more to say, so this is a hang-up.
                    raise ConnectionAbortedError
                data = os.read(pipe, CHUNK)
                if not data:
                    return None
                total += len(data)
                if total > max_bytes:
                    return "INTERNAL_ERROR"
                conn.settimeout(max(0.01, deadline - time.monotonic()))
                conn.sendall(data)


def exit_code(pid: int) -> str | None:
    """Wait briefly for the job and translate how it ended."""
    give_up = time.monotonic() + EXIT_GRACE_SECONDS
    while True:
        found, status = os.waitpid(pid, os.WNOHANG)
        if found:
            break
        if time.monotonic() > give_up:
            return "INTERNAL_ERROR"
        time.sleep(0.005)
    if os.WIFSIGNALED(status):
        # Nobody here sent a signal yet, so SIGKILL is the kernel: CPU or memory limit.
        return {signal.SIGXCPU: "PARSE_TIMEOUT", signal.SIGKILL: "PARSER_OOM"}.get(
            signal.Signals(os.WTERMSIG(status)), "INTERNAL_ERROR"
        )
    # Exit status 1 means that the job has already sent its own error line.
    return None if os.WEXITSTATUS(status) in {0, 1} else "INTERNAL_ERROR"


def sweep() -> None:
    """Kill and reap every other process in this PID namespace, or raise CleanupError."""
    if os.getpid() != 1:
        raise CleanupError("refusing to signal every process outside a PID namespace")
    give_up = time.monotonic() + SWEEP_SECONDS
    while True:
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError as exc:
            raise CleanupError("a process belongs to another user") from exc
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            others = [p.name for p in Path("/proc").iterdir() if p.name.isdigit()]
            if others == ["1"]:
                return
        if time.monotonic() > give_up:
            raise CleanupError("processes survived SIGKILL")
        time.sleep(0.005)


def handle(conn: socket.socket, config: Config) -> None:
    capture = receive_capture(conn, config.max_capture_bytes)
    if capture is None:
        return
    source, sink = os.pipe()
    try:
        deadline = time.monotonic() + config.wall_seconds
        try:
            pid = start_job(capture, sink, config)
        finally:
            os.close(capture)
            os.close(sink)
        try:
            code = relay(conn, source, deadline, config.max_output_bytes)
            code = code or exit_code(pid)
        finally:
            sweep()
        # A killed job can leave half a line behind. An empty line is harmless.
        conn.settimeout(HANDSHAKE_SECONDS)
        conn.sendall(b"\n" + json.dumps({"event": "end", "code": code}).encode() + b"\n")
    except OSError as exc:
        # The client went away, or the job could not start. Contains no capture data.
        print(f"job abandoned: {type(exc).__name__}", file=sys.stderr, flush=True)
    finally:
        os.close(source)


def serve(path: str, config: Config) -> None:
    make_undumpable()
    # Python handles SIGINT. Without a handler the kernel shields PID 1 from its container.
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    sweep()
    Path(path).unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        Path(path).chmod(0o660)
        server.listen(16)
        print("parser ready", file=sys.stderr, flush=True)
        while True:
            conn, _ = server.accept()
            with conn:
                handle(conn, config)


if __name__ == "__main__":
    serve(sys.argv[1], Config.from_env())
