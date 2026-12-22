"""homewatch-agent-broker: runs the sandboxed sentry agent's tool OUTSIDE its sandbox.

The agent's scripts/sec.sh is a stub that connects to /run/homewatch-agent/sock
(bind-mounted into the sandbox as /run/agent-tool/sock). The broker runs the
real `sec <verb> args...` (no shell) only if <verb> is in agent.broker_verbs,
streams stdout/stderr back, and logs every call to the journal
(`journalctl -u homewatch-agent-broker`).

The broker can't ask you anything, and opencode's `ask` prompt is not a
boundary. So by default the verbs that change something (apply, accept,
unaccept) are not allowed here: the agent explains, and you run `sec apply N`
yourself. If you add them to agent.broker_verbs, an agent that gets past
opencode's prompt can use them without your approval, including `accept`, which
stops a finding from raising an alert.

Wire format (one connection per call):
  client -> broker: one JSON line {"script", "args", "stdin_len"}, then stdin
  broker -> client: frames b"O" | b"E" + 4-byte big-endian length + data,
                    then b"X" + 4-byte signed exit code
"""
from __future__ import annotations

import json
import os
import pathlib
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

from . import config

REPO = pathlib.Path(__file__).resolve().parent.parent
SOCK = pathlib.Path("/run/homewatch-agent/sock")
SEC = REPO / ".venv/bin/sec"
MAX_ARGS, MAX_ARG_LEN, MAX_STDIN = 50, 16 * 1024, 1024 * 1024
CALL_TIMEOUT = 30 * 60
CONCURRENCY = 2
OWNER_VERBS = {"apply", "accept", "unaccept"}   # they change something


def log(msg: str) -> None:
    print(msg, flush=True)


def check(req: dict, verbs: set[str]) -> str | None:
    """None if the request is allowed, else the reason it isn't."""
    if req.get("script") != "sec.sh":
        return f"{req.get('script')!r} is not the agent's tool"
    args = req.get("args")
    if not (isinstance(args, list) and 1 <= len(args) <= MAX_ARGS
            and all(isinstance(x, str) and len(x) <= MAX_ARG_LEN and "\0" not in x for x in args)):
        return "bad arguments"
    if args[0] not in verbs and args[0] in OWNER_VERBS:
        return f"{args[0]!r} is for the owner only. Don't retry; ask them to run it: sec {args[0]} ..."
    if args[0] not in verbs:
        return f"verb {args[0]!r} isn't allowed (agent.broker_verbs)"
    return None


def child_env() -> dict[str, str]:
    home = os.environ.get("HOME", str(pathlib.Path.home()))
    env = {"HOME": home, "USER": os.environ.get("USER", ""), "LANG": "C.UTF-8",
           "PATH": f"{home}/.local/bin:/home/linuxbrew/.linuxbrew/bin:/usr/local/bin:/usr/bin:/bin",
           "XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}",
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{os.getuid()}/bus",
           "HOMEWATCH_AGENT_CALL": "1"}
    for k in ("HOMEWATCH_CONFIG_DIR", "HOMEWATCH_CONFIG", "HOMEWATCH_STATE_DIR"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(min(65536, n - len(buf)))
        if not chunk:
            raise ConnectionError
        buf += chunk
    return bytes(buf)


def read_header(conn):
    buf = bytearray()
    while b"\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError
        buf += chunk
        if len(buf) > MAX_ARGS * MAX_ARG_LEN + 4096:
            raise ValueError("request too large")
    line, rest = bytes(buf).split(b"\n", 1)
    return json.loads(line), rest


def frame(conn, kind: bytes, data: bytes):
    conn.sendall(kind + struct.pack(">I", len(data)) + data)


class Broker:
    def __init__(self, verbs: set[str]):
        self.verbs = verbs
        self.slots = threading.BoundedSemaphore(CONCURRENCY)

    def handle(self, conn):
        t0, desc, code = time.time(), "?", -1
        try:
            uid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
            if uid != os.getuid():
                raise PermissionError(f"caller uid {uid}")
            req, rest = read_header(conn)
            desc = json.dumps(req.get("args"))[:300]
            why = check(req, self.verbs)
            if why:
                frame(conn, b"E", f"agent-broker: {why}\n".encode())
                code = 126
                return
            n = int(req.get("stdin_len", 0))
            if not 0 <= n <= MAX_STDIN:
                raise ValueError("stdin too large")
            stdin = rest + recv_exact(conn, n - len(rest)) if n > len(rest) else rest[:n]
            if not self.slots.acquire(timeout=30):
                frame(conn, b"E", b"agent-broker: busy, try again\n")
                code = 75
                return
            try:
                code = self.run(conn, req["args"], stdin)
            finally:
                self.slots.release()
        except (ConnectionError, BrokenPipeError):
            pass
        except Exception as e:
            try:
                frame(conn, b"E", f"agent-broker error: {type(e).__name__}\n".encode())
            except OSError:
                pass
            log(f"error: {type(e).__name__}: {e}")
        finally:
            try:
                conn.sendall(b"X" + struct.pack(">i", code))
            except OSError:
                pass
            conn.close()
            log(f"sec {desc} exit={code} {time.time() - t0:.1f}s")

    def run(self, conn, args, stdin) -> int:
        p = subprocess.Popen([str(SEC), *args], cwd=REPO / "agent", env=child_env(),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
        threading.Thread(target=self._feed, args=(p, stdin), daemon=True).start()
        sel = selectors.DefaultSelector()
        sel.register(p.stdout, selectors.EVENT_READ, b"O")
        sel.register(p.stderr, selectors.EVENT_READ, b"E")
        sel.register(conn, selectors.EVENT_READ, None)        # readable = client hung up
        deadline, open_ = time.time() + CALL_TIMEOUT, 2
        try:
            while open_:
                if time.time() > deadline:
                    frame(conn, b"E", b"\nagent-broker: timed out\n")
                    raise TimeoutError
                for key, _ in sel.select(timeout=5):
                    if key.data is None:
                        if not conn.recv(1, socket.MSG_PEEK):
                            raise ConnectionError
                        continue
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        open_ -= 1
                        continue
                    frame(conn, key.data, chunk)
            return p.wait(timeout=30)
        except (ConnectionError, BrokenPipeError, TimeoutError, subprocess.TimeoutExpired):
            try:
                os.killpg(p.pid, signal.SIGTERM)
                p.wait(timeout=10)
            except Exception:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except Exception:
                    pass
            return 124
        finally:
            sel.close()

    @staticmethod
    def _feed(p, data):
        try:
            if data:
                p.stdin.write(data)
            p.stdin.close()
        except OSError:
            pass

    def serve(self, path: pathlib.Path = SOCK):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(path))
        os.chmod(path, 0o600)
        s.listen(8)
        log(f"listening on {path}: sec {', '.join(sorted(self.verbs))}")
        while True:
            conn, _ = s.accept()
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()


def main():
    verbs = set(config.load()["agent"]["broker_verbs"])
    threading.Thread(target=Broker(verbs).serve, daemon=True).start()
    signal.sigwait({signal.SIGTERM, signal.SIGINT})
    sys.exit(0)


if __name__ == "__main__":
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
    main()
