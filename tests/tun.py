"""Run TUN tests exclusively in a fresh Linux network namespace."""
import errno
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import time

from smoke import HOST, TIMEOUT, application, echo, encoded_addr, ports, read_exact, wait_port


class FakeProxy(socketserver.BaseRequestHandler):
    """Echo CONNECT and UDP ASSOCIATE payloads without opening external connections."""

    def handle(self):
        client = self.request
        client.settimeout(TIMEOUT)
        assert read_exact(client, 3) == b"\x05\x01\x00"
        client.sendall(b"\x05\x00")
        version, command, _, kind = read_exact(client, 4)
        assert version == 5 and kind in (1, 4)
        address = read_exact(client, 6 if kind == 1 else 18)
        if command == 1:
            client.sendall(b"\x05\x00\x00" + encoded_addr((HOST, 0)))
            client.sendall(address)
            while data := client.recv(4096):
                client.sendall(data)
            return
        assert command == 3
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
            relay.bind((HOST, 0))
            relay.settimeout(TIMEOUT)
            client.sendall(b"\x05\x00\x00" + encoded_addr(relay.getsockname()))
            data, peer = relay.recvfrom(65535)
            relay.sendto(data, peer)
            client.recv(1)


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True)


def state():
    return [ip(family, "rule", "show") for family in ("-4", "-6")] + [
        ip(family, "route", "show", "table", "all") for family in ("-4", "-6")
    ]


def exercise(family, host):
    with socket.socket(family, socket.SOCK_STREAM) as tcp:
        tcp.settimeout(TIMEOUT)
        tcp.connect((host, 443))
        tcp.sendall(b"test")
        expected = socket.inet_pton(family, host) + struct.pack("!H", 443) + b"test"
        assert read_exact(tcp, len(expected)) == expected
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.settimeout(TIMEOUT)
        udp.connect((host, 53))
        udp.send(b"test")
        assert udp.recv(4096) == b"test"


def client_hello(host):
    output = ssl.MemoryBIO()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls = context.wrap_bio(ssl.MemoryBIO(), output, server_hostname=host)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = output.read()
    assert host.encode() in hello
    return hello


def exercise_domains(directory, proxy, port):
    config = Path(directory) / "ipv4.toml"
    log = Path(directory) / "ipv4.log"
    config.write_text(f'''
listen = "{HOST}:{port}"
tun = true
tun_ipv6 = false
default = "direct"
[[proxies]]
name = "mock"
protocol = "socks5"
server = "{HOST}"
port = {proxy[1]}
[[rules]]
domain = ["bypass.example.test"]
outbound = "direct"
[[rules]]
domain = ["example.test", "*.example.test"]
outbound = "mock"
''')
    # A usable route would bypass TUN if IPv6 were simply ignored.
    ip("-6", "route", "add", "2001:db8::/32", "dev", "lo")
    before = state()
    with application(config, "--log-file", log) as (terminal, _):
        os.write(terminal, b" ")
        wait_port(port, True)
        assert any("8900:" in line and "unreachable" in line
                   for line in ip("-6", "rule", "show").splitlines())
        assert "fd50:4d::1" not in ip("-6", "addr", "show")
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as tcp:
            tcp.settimeout(TIMEOUT)
            assert tcp.connect_ex(("2001:db8::7", 443)) == errno.ENETUNREACH
        host = "192.0.2.7"
        request = b"GET /private-path HTTP/1.1\r\nHost: EXAMPLE.test:80\r\nX-Test: secret-header\r\n\r\n"
        for dest, data in [(80, request), (443, client_hello("www.example.test"))]:
            with socket.create_connection((host, dest), timeout=TIMEOUT) as tcp:
                tcp.sendall(data[:3])
                time.sleep(0.03)
                tcp.sendall(data[3:])
                expected = encoded_addr((host, dest))[1:] + data
                assert read_exact(tcp, len(expected)) == expected
                tcp.sendall(b"more")
                assert read_exact(tcp, 4) == b"more"
        # Direct connections to this IP fail in the isolated namespace.
        with socket.create_connection((host, 443), timeout=TIMEOUT) as tcp:
            tcp.sendall(client_hello("bypass.example.test"))
            try:
                assert tcp.recv(1) == b""
            except ConnectionResetError:
                pass
        os.write(terminal, b"q")
    assert state() == before, state()
    contents = log.read_text()
    for message in ["IPv6=unreachable", "rule=1 outbound=direct type=direct host=bypass.example.test",
                    "rule=2 outbound=mock type=socks5 host=example.test",
                    "rule=2 outbound=mock type=socks5 host=www.example.test"]:
        assert message in contents, (message, contents)
    assert "private-path" not in contents and "secret-header" not in contents


def main():
    if len(sys.argv) == 1:
        os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--net",
                              sys.executable, __file__, os.readlink("/proc/self/ns/net")])
    if os.readlink("/proc/self/ns/net") == sys.argv[1] or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("An isolated network namespace with no external interfaces is required")
    ip("link", "set", "lo", "up")
    initial = state()
    with tempfile.TemporaryDirectory() as directory, echo(socketserver.ThreadingTCPServer, FakeProxy) as proxy:
        port, _ = ports()
        config = Path(directory) / "tun.toml"
        config.write_text(f'''
listen = "{HOST}:{port}"
tun = true
default = "direct"
[[proxies]]
name = "mock"
protocol = "socks5"
server = "{HOST}"
port = {proxy[1]}
[[rules]]
ip_cidr = ["192.0.2.0/24"]
outbound = "mock"
[[rules]]
ip_cidr = ["0.0.0.0/0"]
outbound = "direct"
[[rules]]
process = ["{os.path.realpath(sys.executable)}"]
outbound = "mock"
''')
        log = Path(directory) / "tun.log"
        with application(config, "--log-file", log) as (terminal, process):
            for key in [b" ", None]:
                os.write(terminal, b" ")
                wait_port(port, True)
                for family, host in [(socket.AF_INET, "192.0.2.7"), (socket.AF_INET6, "2001:db8::7")]:
                    assert "tun" in ip("route", "get", host)
                    bypass = subprocess.run(["ip", "route", "get", host, "mark", "0x504d"],
                                            capture_output=True, text=True)
                    assert "tun" not in bypass.stdout, (bypass.stdout, state())
                    exercise(family, host)
                if key:
                    os.write(terminal, key)
                else:
                    process.terminate()
                    assert process.wait(timeout=TIMEOUT) == 0
                wait_port(port, False)
                assert state() == initial, state()
        contents = log.read_text()
        for message in ["TUN TCP", "TUN UDP", "rule=1 outbound=mock", "rule=3 outbound=mock",
                        "first UDP reply", "TUN packets", "Network stopped", "Exiting"]:
            assert message in contents, (message, contents)
        exercise_domains(directory, proxy, port)
    print("TUN, IPv4/IPv6, TCP/UDP, CIDR, process, TLS SNI, HTTP Host, logs and cleanup tests passed")


if __name__ == "__main__":
    main()
