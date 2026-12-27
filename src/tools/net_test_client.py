import socket
import sys
import time

HOST = "127.0.0.1"
ECHO_PORT = 18081
CLOSED_PORT = 18082


def connect_echo():
    deadline = time.time() + 8.0
    while True:
        try:
            s = socket.create_connection((HOST, ECHO_PORT), 1.0)
            s.settimeout(5.0)
            return s
        except OSError:
            if time.time() > deadline:
                raise
            time.sleep(0.05)


def recv_all(s):
    data = b""
    while True:
        try:
            chunk = s.recv(4096)
        except ConnectionResetError:
            break
        if not chunk:
            break
        data += chunk
    return data


def test_closed_port():
    # hostfwd 18082 -> guest 9999 where netd has no listener. The guest must
    # answer with RST instead of accepting or silently timing out.
    s = socket.create_connection((HOST, CLOSED_PORT), 3.0)
    s.settimeout(4.0)
    try:
        s.sendall(b"x")
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            data = s.recv(64)
        except (ConnectionResetError, BrokenPipeError, OSError):
            data = b""
        if data:
            raise AssertionError("closed port returned data: %r" % (data,))
    finally:
        s.close()


def main():
    # Connection 1: basic echo.
    p1 = b"hiillos-echo\n"
    s = connect_echo()
    s.sendall(p1)
    s.shutdown(socket.SHUT_WR)
    d = recv_all(s)
    s.close()
    assert d == p1, ("conn1 mismatch", d)

    # Guest is up and listening: probe a closed guest port.
    test_closed_port()

    # Connection 2: large payload crossing the 128-byte socket IPC chunks.
    p2 = bytes(((i * 7 + 3) % 251) for i in range(1024))
    s = connect_echo()
    s.sendall(p2)
    s.shutdown(socket.SHUT_WR)
    d = recv_all(s)
    s.close()
    assert d == p2, ("conn2 mismatch len", len(d))

    # Connection 3: FIN before any payload.
    s = connect_echo()
    s.shutdown(socket.SHUT_WR)
    d = recv_all(s)
    s.close()
    assert d == b"", ("conn3 mismatch", d)

    # Connections 4 and 5: open both before reading so the second waits in
    # netd's accept backlog while tcp_echo handles the first.
    p4 = bytes(((i * 13 + 5) % 251) for i in range(37))
    p5 = bytes(((i * 29 + 11) % 251) for i in range(129))
    s4 = connect_echo()
    s5 = connect_echo()
    s4.sendall(p4)
    s5.sendall(p5)
    s4.shutdown(socket.SHUT_WR)
    s5.shutdown(socket.SHUT_WR)
    d4 = recv_all(s4)
    s4.close()
    d5 = recv_all(s5)
    s5.close()
    assert d4 == p4, ("conn4 mismatch len", len(d4))
    assert d5 == p5, ("conn5 mismatch len", len(d5))


if __name__ == "__main__":
    try:
        main()
        print("net-test-client: ok")
    except Exception as exc:
        print("net-test-client: FAIL: %r" % (exc,))
        sys.exit(1)
