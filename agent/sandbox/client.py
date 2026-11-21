"""Inside the agent's sandbox, scripts/sec.sh runs this: it forwards
`sec.sh <verb> args...` to homewatch-agent-broker (outside the sandbox) and
relays its output and exit code. Copied into build/shim/ by homewatch-agent-sandbox."""
import json
import os
import select
import socket
import struct
import sys

SOCK = "/run/agent-tool/sock"


def read_stdin():
    # forward stdin only if something is actually waiting; never block on a silent one
    try:
        if os.isatty(0) or not select.select([0], [], [], 0.2)[0]:
            return b""
        data = bytearray()
        while chunk := os.read(0, 65536):
            data += chunk
            if len(data) > 1024 * 1024:
                sys.exit("stdin too large for a tool call")
        return bytes(data)
    except OSError:
        return b""


def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise ConnectionError
        buf += c
    return bytes(buf)


def main():
    script, args = sys.argv[1], sys.argv[2:]
    stdin = read_stdin()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(SOCK)
    except OSError as e:
        sys.exit(f"{script}: the tool broker isn't answering ({e.strerror}). "
                 "Tell the user to run: sudo systemctl status homewatch-agent-broker")
    s.sendall(json.dumps({"script": script, "args": args, "stdin_len": len(stdin)}).encode() + b"\n" + stdin)
    out, err = sys.stdout.buffer, sys.stderr.buffer
    try:
        while True:
            kind = recv_exact(s, 1)
            if kind == b"X":
                code = struct.unpack(">i", recv_exact(s, 4))[0]
                out.flush(); err.flush()
                sys.exit(code if 0 <= code < 256 else 1)
            data = recv_exact(s, struct.unpack(">I", recv_exact(s, 4))[0])
            (out if kind == b"O" else err).write(data)
            (out if kind == b"O" else err).flush()
    except ConnectionError:
        sys.exit(f"{script}: connection to the tool broker dropped")
    except BrokenPipeError:
        sys.exit(141)


if __name__ == "__main__":
    main()
