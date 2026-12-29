"""Runs the real supervisor as PID 1 of a new PID namespace, as in its container."""

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from struct import pack

import pytest

pytestmark = [
    pytest.mark.linux,
    pytest.mark.skipif(sys.platform != "linux", reason="uses Linux kernel features"),
]

HEADER = pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
FRAME = bytes.fromhex(
    "00005e00530200005e0053010800450000280001000040060000c0000201c6336402"
    "c00101bb00000001000000005010100000000000"
)


def capture(packets: int) -> bytes:
    return HEADER + b"".join(
        pack("<IIII", i // 1000, i % 1000 * 1000, len(FRAME), len(FRAME)) + FRAME
        for i in range(packets)
    )


type Start = Callable[..., "Server"]


class Server:
    def __init__(self, folder: Path, job: str | None, patch: str, **env: int) -> None:
        self.folder = folder
        self.socket = folder / "parser.sock"
        code = "import sys\nfrom packetlab_engine import server\n"
        if job is not None:
            # Replace the job by a hostile one that already runs outside the filter.
            script = folder / "job.py"
            script.write_text(job)
            code += (
                "real = server.os.posix_spawn\n"
                "server.os.posix_spawn = lambda exe, argv, env, **kw: "
                f"real(exe, [exe, '-I', {str(script)!r}], env, **kw)\n"
            )
        code += patch + "server.serve(sys.argv[1], server.Config.from_env())\n"
        prefix = ["unshare", "--pid", "--fork", "--mount-proc", "--kill-child"]
        ids = [f"--reuid={os.getuid()}", f"--regid={os.getgid()}", "--clear-groups"]
        sudo, env_tool = shutil.which("sudo"), shutil.which("env")
        assert sudo
        assert env_tool
        self.process = subprocess.Popen(  # noqa: S603
            [sudo, "-n", *prefix, "setpriv", *ids, "--no-new-privs", env_tool]
            + [f"{k}={v}" for k, v in {"SECRET": 1, **env}.items()]
            + [sys.executable, "-c", code, str(self.socket)],
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.process.stderr
        first = self.process.stderr.readline()
        if first != "parser ready\n":
            pytest.fail(first + self.stop())

    def stop(self) -> str:
        """SIGKILL from outside: unshare ignores SIGTERM and so does a PID 1."""
        # The bracket keeps the pattern from matching the command that carries it.
        pattern = f"[/]{str(self.socket)[1:]}"
        subprocess.run(["sudo", "-n", "pkill", "-KILL", "-f", pattern], check=False)  # noqa: S603, S607
        return self.process.communicate(timeout=20)[1]

    def connect(self) -> socket.socket:
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(30)
        client.connect(str(self.socket))
        return client

    def send(self, data: bytes, flags: int = os.O_RDONLY) -> socket.socket:
        path = self.folder / "capture"
        path.write_bytes(data)
        client = self.connect()
        fd = os.open(path, flags)
        try:
            socket.send_fds(client, [b"\1"], [fd])
        finally:
            os.close(fd)
        return client

    def raw(self, data: bytes) -> bytes:
        with self.send(data) as client:
            return b"".join(iter(lambda: client.recv(65536), b""))

    def parse(self, data: bytes) -> list[dict[str, object]]:
        return [json.loads(line) for line in self.raw(data).splitlines() if line]


@pytest.fixture
def start(tmp_path: Path) -> Iterator[Start]:
    running: list[Server] = []

    def run(job: str | None = None, patch: str = "", **env: int) -> Server:
        running.append(Server(tmp_path, job, patch, **env))
        return running[-1]

    yield run
    for item in running:
        item.stop()


def end(code: str | None) -> dict[str, object]:
    return {"event": "end", "code": code}


def test_parses_captures_one_after_another(start: Start) -> None:
    server = start()
    for count in (25_000, 3):
        *progress, result, last = server.parse(capture(count))
        assert last == end(None)
        assert result["event"] == "result"
        body = result["result"]
        assert isinstance(body, dict)
        assert body["summary"]["packets_parsed"] == count
        assert progress[-1] == {"event": "progress", "packets": count, "percent": 100}
        assert len(progress) == (3 if count > 10_000 else 1)


def test_reports_engine_errors(start: Start) -> None:
    server = start()
    assert server.parse(b"not a capture at all, sorry") == [
        {"event": "error", "code": "INVALID_PCAP_FORMAT"},
        end(None),
    ]


def test_memory_limit(start: Start) -> None:
    # Room to start and import, but not for the state of 200,000 distinct flows.
    server = start(PARSER_MEMORY_BYTES=150_000_000)
    frames = []
    for i in range(200_000):
        source = bytes((198, 51, 100, i % 250)) + FRAME[30:34] + pack("!H", 1024 + i // 250)
        frame = FRAME[:26] + source + FRAME[36:]
        frames.append(pack("<IIII", i // 1000, 0, len(frame), len(frame)) + frame)
    lines = server.parse(HEADER + b"".join(frames))
    assert lines[-2:] == [{"event": "error", "code": "PARSER_OOM"}, end(None)]


def test_rejects_anything_but_one_read_only_file(start: Start) -> None:
    server = start(MAX_UPLOAD_BYTES=1000)
    for flags in (os.O_RDWR, os.O_WRONLY, os.O_PATH):
        with server.send(HEADER, flags) as client:
            assert client.recv(1) == b""
    with server.send(bytes(1001)) as client:
        assert client.recv(1) == b""
    source, sink = os.pipe()
    with server.connect() as client:
        socket.send_fds(client, [b"\1"], [source])
        assert client.recv(1) == b""
    with server.connect() as client:
        socket.send_fds(client, [b"\1"], [source, source])
        assert client.recv(1) == b""
    os.close(source)
    os.close(sink)
    with server.connect() as client:
        client.sendall(b"\1")
        assert client.recv(1) == b""
    server.connect().close()
    assert server.parse(HEADER)[-1] == end(None)


def test_job_starts_with_two_descriptors_and_no_environment(start: Start) -> None:
    server = start(
        "import json, os\n"
        "kinds = {}\n"
        "for n in os.listdir('/proc/self/fd'):\n"
        "    try:\n"
        "        kinds[int(n)] = os.readlink(f'/proc/self/fd/{n}')\n"
        "    except FileNotFoundError:\n"
        "        pass  # the listing itself\n"
        "env = {k: v for k, v in os.environ.items() if k != 'LC_CTYPE'}\n"
        "out = [sorted(kinds.items()), env, os.getsid(0) == os.getpid()]\n"
        "os.write(4, json.dumps(out).encode())\n"
    )
    first = json.loads(server.raw(HEADER).splitlines()[0])
    kinds, env, own_session = first
    kinds = dict(kinds)
    # The interpreter keeps the script it runs open. That is this test's stand-in job.
    own_script = [n for n, target in kinds.items() if target.endswith("/job.py")]
    assert len(own_script) <= 1
    extra = {n: t for n, t in kinds.items() if n > 4 and n not in own_script}
    assert not extra, "\n".join(map(str, extra.items()))
    assert [kinds[n] for n in range(3)] == [os.devnull] * 3
    assert kinds[3].endswith("/capture")
    assert kinds[4].startswith("pipe:")
    assert env == {}
    assert own_session


def test_wall_clock_limit(start: Start) -> None:
    server = start("import time\ntime.sleep(60)\n", PARSE_TIMEOUT_SECONDS=1)
    begin = time.monotonic()
    assert server.parse(HEADER) == [end("PARSE_TIMEOUT")]
    assert time.monotonic() - begin < 5


def test_cpu_limit(start: Start) -> None:
    server = start(PARSER_CPU_SECONDS=1)
    lines = server.parse(capture(400_000))
    assert lines[-1] == end("PARSE_TIMEOUT")
    assert all(line["event"] == "progress" for line in lines[:-1])


@pytest.mark.parametrize("fault", ["raise RuntimeError", "raise SystemExit(1)"])
def test_a_job_that_fails_before_it_can_report(start: Start, fault: str) -> None:
    assert start(fault).parse(HEADER) == [end("INTERNAL_ERROR")]


def test_a_real_job_that_cannot_start_is_an_error(start: Start) -> None:
    # Too little memory to set up the sandbox, let alone to run the engine.
    assert start(PARSER_MEMORY_BYTES=1000).parse(HEADER) == [end("INTERNAL_ERROR")]


@pytest.mark.parametrize(
    "fault",
    [
        "def refuse(*_): raise PermissionError\nbroken = (server.os, 'kill', refuse)\n",
        "def refuse(*_): raise OSError\nbroken = (server.Path, 'iterdir', refuse)\n",
    ],
)
def test_the_supervisor_quits_when_it_cannot_clean_up(start: Start, fault: str) -> None:
    server = start(
        patch=fault + "launch = server.launch\n"
        "def then_break(*args):\n"
        "    started = launch(*args)\n"
        "    setattr(*broken)\n"
        "    return started\n"
        "server.launch = then_break\n"
    )
    assert all(line["event"] != "end" for line in server.parse(HEADER))
    assert server.process.wait(timeout=10) != 0
    with pytest.raises(ConnectionRefusedError):
        server.connect()
    assert "CleanupError" in server.stop()


def test_output_limit(start: Start) -> None:
    server = start(
        "import os\nwhile True: os.write(4, b'x' * 65536)\n", PARSER_MAX_OUTPUT_BYTES=1_000_000
    )
    output = server.raw(HEADER)
    assert len(output) < 1_000_100
    assert json.loads(output.splitlines()[-1]) == end("INTERNAL_ERROR")


@pytest.mark.parametrize(
    ("death", "code"),
    [("SIGKILL", "PARSER_OOM"), ("SIGXCPU", "PARSE_TIMEOUT"), ("SIGSEGV", "INTERNAL_ERROR")],
)
def test_the_last_line_tells_the_truth(start: Start, death: str, code: str) -> None:
    server = start(
        "import os, signal\n"
        'os.write(4, b\'{"event":"end","code":null}\\n{"half\')\n'
        f"os.kill(os.getpid(), signal.{death})\n"
    )
    lines = server.raw(HEADER).splitlines()
    assert json.loads(lines[-1]) == end(code)
    assert len(lines) > 1


def test_no_process_survives_its_job(start: Start) -> None:
    server = start(
        "import json, os, time\n"
        "seen = sorted(int(n) for n in os.listdir('/proc') if n.isdigit())\n"
        "for _ in range(5):\n"
        "    if os.fork() == 0:\n"
        "        os.setsid()\n"
        "        if os.fork() == 0:\n"
        "            os.close(4)\n"
        "            time.sleep(600)\n"
        "        os._exit(0)\n"
        "os.write(4, json.dumps([seen, os.getpid()]).encode())\n"
    )
    for _ in range(3):
        seen, own = json.loads(server.raw(HEADER).splitlines()[0])
        assert seen == [1, own]


def test_job_cannot_signal_or_inspect_the_supervisor(start: Start) -> None:
    server = start(
        "import json, os, signal\n"
        "out = []\n"
        "for name in ('SIGKILL', 'SIGTERM', 'SIGINT', 'SIGSTOP', 'SIGUSR1'):\n"
        "    os.kill(1, getattr(signal, name))\n"
        "for name in ('mem', 'environ', 'fd'):\n"
        "    try:\n"
        "        p = '/proc/1/' + name\n"
        "        os.listdir(p) if name == 'fd' else open(p, 'rb').read(1)\n"
        "        out.append(name)\n"
        "    except PermissionError:\n"
        "        pass\n"
        "os.write(4, json.dumps(out).encode())\n"
    )
    for _ in range(2):
        lines = server.raw(HEADER).splitlines()
        assert json.loads(lines[0]) == []
        assert json.loads(lines[-1]) == end(None)


def test_hang_up_stops_the_job(start: Start) -> None:
    server = start("import time\ntime.sleep(60)\n")
    server.send(HEADER).close()
    begin = time.monotonic()
    second = server.send(HEADER)
    time.sleep(0.5)
    second.close()
    server.connect().close()
    with server.connect() as client:
        client.sendall(b"\1")
        assert client.recv(1) == b""
    assert time.monotonic() - begin < 10


def test_refuses_to_run_outside_a_pid_namespace(tmp_path: Path) -> None:
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "packetlab_engine.server", str(tmp_path / "s")],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode != 0
    assert "CleanupError" in done.stderr
    assert not (tmp_path / "s").exists()
