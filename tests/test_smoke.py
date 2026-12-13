"""The package imports, ships its data files and starts as a module."""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from importlib import resources

import pytest

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def free_ports(count):
    sockets = [socket.socket() for _ in range(count)]
    try:
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def get(port, path):
    with OPENER.open(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
        return response.read().decode()


def test_import():
    import proxy_pool

    assert proxy_pool.__doc__


@pytest.mark.parametrize("name", ["ui.html", "sources.txt"])
def test_package_data(name):
    assert resources.files("proxy_pool").joinpath(name).read_text(encoding="utf-8").strip()


def test_module_serves_status_and_metrics(tmp_path):
    # No sources and no upstreams: the process starts without any outbound traffic.
    sources = tmp_path / "sources.txt"
    sources.write_text("")
    listen_port, metrics_port, auth_port, lease_port = free_ports(4)
    env = os.environ | {
        "SOURCES_FILE": str(sources),
        "UPSTREAMS": "",
        "UPSTREAM": "",
        "LISTEN_PORT": str(listen_port),
        "METRICS_PORT": str(metrics_port),
        "AUTH_PORT": str(auth_port),
        "LEASE_PORT_RANGE": str(lease_port),
    }
    log_path = tmp_path / "proxy_pool.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [sys.executable, "-u", "-m", "proxy_pool"], env=env, cwd=tmp_path, stdout=log, stderr=subprocess.STDOUT
        )
        try:
            deadline = time.monotonic() + 20
            while True:
                assert process.poll() is None, log_path.read_text()
                try:
                    status = get(metrics_port, "/status")
                    break
                except OSError:
                    assert time.monotonic() < deadline, log_path.read_text()
                    time.sleep(0.1)
            assert isinstance(json.loads(status), dict)
            assert "proxy_pool_alive" in get(metrics_port, "/metrics")
            with socket.create_connection(("127.0.0.1", auth_port), timeout=5) as client:
                client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
                assert client.makefile("rb").read().startswith(b"HTTP/1.1 407 ")
            assert 'proxy_pool_requests_total{result="auth_required"} 1' in get(metrics_port, "/metrics")
            with socket.create_connection(("127.0.0.1", lease_port), timeout=5) as client:
                client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
                reply = client.makefile("rb").read()
                assert reply.startswith(b"HTTP/1.1 502 ") and reply.endswith(f"lease port {lease_port} has no lease\n".encode())
            assert "proxy_pool_lease_port_refused_total 1" in get(metrics_port, "/metrics")
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


@pytest.mark.parametrize("other", ["LISTEN_PORT", "METRICS_PORT", "API_PORT"])
def test_module_refuses_an_auth_port_already_in_use_by_another_listener(tmp_path, other):
    ports = dict(zip(["LISTEN_PORT", "METRICS_PORT", "API_PORT"], map(str, free_ports(3))))
    env = os.environ | ports | {"AUTH_PORT": ports[other], "API_TOKEN": "test", "UPSTREAMS": "", "UPSTREAM": ""}
    result = subprocess.run(
        [sys.executable, "-m", "proxy_pool"], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=20
    )

    assert result.returncode == 1
    assert f"AUTH_PORT and {other} are both {ports[other]}" in result.stderr


@pytest.mark.parametrize("other", ["LISTEN_PORT", "AUTH_PORT", "METRICS_PORT", "API_PORT"])
def test_module_refuses_a_lease_port_already_in_use_by_another_listener(tmp_path, other):
    names = ["LISTEN_PORT", "AUTH_PORT", "METRICS_PORT", "API_PORT"]
    ports = dict(zip(names, map(str, free_ports(4))))
    env = os.environ | ports | {"LEASE_PORT_RANGE": ports[other], "API_TOKEN": "test", "UPSTREAMS": "",
                                "UPSTREAM": ""}
    result = subprocess.run(
        [sys.executable, "-m", "proxy_pool"], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=20
    )

    assert result.returncode == 1
    assert f"LEASE_PORT_RANGE and {other} both use port {ports[other]}" in result.stderr


def test_module_refuses_the_replaced_lease_ports_setting(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "proxy_pool"], env=os.environ | {"LEASE_PORTS": "8090=job"}, cwd=tmp_path,
        capture_output=True, text=True, timeout=20,
    )

    assert result.returncode == 1
    assert "LEASE_PORTS was replaced by LEASE_PORT_RANGE and the port field of a lease" in result.stderr
