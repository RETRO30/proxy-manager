"""Run python3 tests/smoke.py to check the TUI, SOCKS5 TCP/UDP and port cleanup."""
import contextlib
import fcntl
import os
from pathlib import Path
import pty
import select
import socket
import socketserver
import struct
import subprocess
import tempfile
import termios
import threading
import time

HOST = "127.0.0.1"
TIMEOUT = 8
BINARY = Path(__file__).resolve().parents[1] / "target/debug/proxy-manager"

class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        while data := self.request.recv(4096):
            self.request.sendall(data)

class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        server.sendto(data, self.client_address)

@contextlib.contextmanager
def echo(server_type, handler):
    with server_type((HOST, 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join(TIMEOUT)

def read_exact(connection, size):
    result = bytearray()
    while len(result) < size:
        data = connection.recv(size - len(result))
        assert data, "Unexpected SOCKS5 EOF"
        result.extend(data)
    return bytes(result)

def encoded_addr(address):
    return b"\x01" + socket.inet_aton(address[0]) + struct.pack("!H", address[1])

def socks_command(port, command, target):
    connection = socket.create_connection((HOST, port), timeout=TIMEOUT)
    try:
        connection.sendall(b"\x05\x01\x00")
        assert read_exact(connection, 2) == b"\x05\x00"
        connection.sendall(bytes([5, command, 0]) + encoded_addr(target))
        assert read_exact(connection, 4) == b"\x05\x00\x00\x01"
        address = (socket.inet_ntoa(read_exact(connection, 4)),
                   struct.unpack("!H", read_exact(connection, 2))[0])
        return connection, address
    except BaseException:
        connection.close()
        raise

def assert_echo(port, tcp_target, udp_target):
    connection, _ = socks_command(port, 1, tcp_target)
    with connection:
        connection.sendall(b"tcp smoke")
        assert read_exact(connection, 9) == b"tcp smoke"
    control, relay = socks_command(port, 3, (HOST, 0))
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(TIMEOUT)
        udp.bind((HOST, 0))
        packet = b"\x00\x00\x00" + encoded_addr(udp_target) + b"udp smoke"
        udp.sendto(packet, relay)
        response, _ = udp.recvfrom(65535)
        assert response == packet, "Invalid SOCKS5 UDP reply"

def wait_port(port, opened):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        with socket.socket() as connection:
            connection.settimeout(0.1)
            if (connection.connect_ex((HOST, port)) == 0) == opened:
                return
        time.sleep(0.05)
    raise AssertionError(f"Port {port} did not reach open={opened}")

def drain_pty(master, stop, ready):
    while not stop.is_set():
        try:
            if select.select([master], [], [], 0.1)[0]:
                data = os.read(master, 8192)
                if os.environ.get('SHOW_PTY'):
                    os.write(2, data)
                if not data:
                    break
                ready.set()
        except OSError:
            break

@contextlib.contextmanager
def application(config, *args):
    master, slave = pty.openpty()
    process = None
    stop = threading.Event()
    ready = threading.Event()
    thread = threading.Thread(target=drain_pty, args=(master, stop, ready), daemon=True)
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        process = subprocess.Popen(
            [str(BINARY), "-c", str(config), *args], stdin=slave, stdout=slave, stderr=slave,
            env={**os.environ, "TERM": "xterm-256color"},
        )
        thread.start()
        assert ready.wait(TIMEOUT), "No application terminal output"
        time.sleep(0.1)
        yield master, process
    finally:
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=TIMEOUT)
        stop.set()
        if thread.is_alive():
            thread.join(TIMEOUT)
        os.close(slave)
        os.close(master)

def ports():
    with socket.socket() as first, socket.socket() as second:
        first.bind((HOST, 0))
        second.bind((HOST, 0))
        return first.getsockname()[1], second.getsockname()[1]

def main():
    upstream_port, frontend_port = ports()
    with tempfile.TemporaryDirectory() as directory:
        upstream = Path(directory) / "upstream.toml"
        frontend = Path(directory) / "frontend.toml"
        log = Path(directory) / "frontend.log"
        upstream.write_text(f'listen = "{HOST}:{upstream_port}"\ntun = false\ndefault = "direct"\n')
        frontend.write_text(
            f'listen = "{HOST}:{frontend_port}"\ntun = false\ndefault = "upstream"\n'
            f'[[proxies]]\nname = "upstream"\nprotocol = "socks5"\n'
            f'server = "{HOST}"\nport = {upstream_port}\n'
            '[[proxies]]\nname = "unused"\nprotocol = "http"\n'
            'server = "192.0.2.1"\nport = 3128\nusername = "private-user"\npassword = "private-key"\n'
            '[[rules]]\ndomain = ["*.example.org"]\noutbound = "upstream"\n'
            '[[rules]]\ndomain = ["*"]\noutbound = "upstream"\n'
        )
        with (echo(socketserver.TCPServer, TcpEcho) as tcp_target,
              echo(socketserver.UDPServer, UdpEcho) as udp_target,
              application(upstream) as (upstream_pty, upstream_process),
              application(frontend, "--log-file", log) as (frontend_pty, frontend_process)):
            wait_port(upstream_port, False)
            wait_port(frontend_port, False)
            os.write(upstream_pty, b" ")
            wait_port(upstream_port, True)
            os.write(frontend_pty, b" ")
            wait_port(frontend_port, True)
            assert_echo(frontend_port, tcp_target, udp_target)
            os.write(frontend_pty, b" ")
            wait_port(frontend_port, False)
            os.write(frontend_pty, b" ")
            wait_port(frontend_port, True)
            assert_echo(frontend_port, tcp_target, udp_target)
            # A reachable target must remain inaccessible when the upstream proxy is down.
            os.write(upstream_pty, b" ")
            wait_port(upstream_port, False)
            with socket.create_connection((HOST, frontend_port), timeout=TIMEOUT) as connection:
                connection.sendall(b"\x05\x01\x00")
                assert read_exact(connection, 2) == b"\x05\x00"
                connection.sendall(b"\x05\x01\x00" + encoded_addr(tcp_target))
                assert read_exact(connection, 2) == b"\x05\x01"
            # Exercise domain rules while the proxy is down. Neither name is resolved locally.
            for host in (b"assets.example.org", b"example.org"):
                with socket.create_connection((HOST, frontend_port), timeout=TIMEOUT) as connection:
                    connection.sendall(b"\x05\x01\x00")
                    assert read_exact(connection, 2) == b"\x05\x00"
                    connection.sendall(bytes([5, 1, 0, 3, len(host)]) + host + struct.pack("!H", 443))
                    assert read_exact(connection, 2) == b"\x05\x01"
            os.write(frontend_pty, b"q")
            assert frontend_process.wait(timeout=TIMEOUT) == 0
            wait_port(frontend_port, False)
            os.write(upstream_pty, b"q")
            assert upstream_process.wait(timeout=TIMEOUT) == 0
            wait_port(upstream_port, False)
        assert log.stat().st_mode & 0o777 == 0o600
        contents = log.read_text()
        for message in ["SOCKS5 TCP", "SOCKS5 UDP", "first UDP reply", "connect failed",
                        "default outbound=upstream", "Network stopped", "Exiting",
                        "assets.example.org:443 app=unchecked rule=1",
                        " example.org:443 app=unchecked rule=2"]:
            assert message in contents, (message, contents)
        for secret in ["private-user", "private-key", "tcp smoke", "udp smoke"]:
            assert secret not in contents
        collision = subprocess.run([BINARY, "-c", frontend, "--log-file", log],
                                   timeout=TIMEOUT, capture_output=True)
        assert collision.returncode != 0 and log.read_text() == contents
    print("TUI, file logging and SOCKS5 tests passed")

if __name__ == "__main__":
    main()
