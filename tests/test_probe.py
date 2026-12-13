import asyncio
import ssl

import pytest
from conftest import FakeWriter, stream

from proxy_pool import checker, probe, state
from proxy_pool.errors import Dead, UpstreamDown
from proxy_pool.probe import MAX_REPLY, ProbeResult, validate_probe_url
from proxy_pool.upstream import Upstream

URL = "https://example.com/health?x=1"


@pytest.fixture(autouse=True)
def no_probe_network(monkeypatch):
    async def refuse(*args, **kwargs):
        raise AssertionError("unfaked dial")

    monkeypatch.setattr(probe, "dial", refuse)
    monkeypatch.setattr(probe, "open_upstream", refuse)


@pytest.fixture
def run_probe(monkeypatch):
    """`run_probe(target, *chunks)` probes URL through a fake tunnel that replies with these bytes."""

    def run(target, *chunks, eof=True, url=URL, timeout=1.0, writer=None, until=None):
        writer = writer or FakeWriter()
        calls = []

        async def main():
            reader = stream(*chunks, eof=eof)

            async def connect(*args, **kwargs):
                calls.append(args)
                return reader, writer

            monkeypatch.setattr(probe, "open_upstream" if isinstance(target, Upstream) else "dial", connect)
            return await probe.probe(target, url, timeout, until=until)

        result = asyncio.run(main())
        return result, writer, calls

    return run


def reply(status, *headers, body=b""):
    return "\r\n".join([f"HTTP/1.1 {status}", *headers, "", ""]).encode() + body


@pytest.mark.parametrize("url, expected", [
    ("https://example.com", ("example.com", "/")),
    ("https://Example.COM.:443/a/b?c=d&e=%20#frag", ("example.com", "/a/b?c=d&e=%20")),
    ("https://bücher.example/ü", ("xn--bcher-kva.example", "/%C3%BC")),
])
def test_valid_urls(url, expected):
    assert validate_probe_url(url) == expected


@pytest.mark.parametrize("url", [
    "http://example.com/",
    "ftp://example.com/",
    "example.com/path",
    "https:///path",
    "https://example.com:8443/",
    "https://example.com:0/",
    "https://example.com:abc/",
    "https://127.0.0.1/",
    "https://127.1/",
    "https://2130706433/",
    "https://0x7f000001/",
    "https://１２７.０.０.１/",
    "https://[::1]/",
    "https://[2001:db8::1]:443/",
    "https://[broken/",
    "https://user@example.com/",
    "https://user:pw@example.com/",
    "https://@example.com/",
    "https://exa mple.com/",
    "https://example.com/a b",
    "https://example.com/\r\nX-Injected: 1",
    "https://example.com/\n",
    "https://example.com/\t",
    "https://example.com/\x00",
    "https://example.com/\x7f",
    "https://example.com/ ",
    " https://example.com/",
    "https://exa%6dple.com/",
    "https://a..example.com/",
    "https://example.com\\evil/",
    "https://example.com/" + "a" * 2048,
    "https://localhost/",
    "https://LOCALHOST./",
    "https://router/",
    "https://app.localhost/",
    "https://nas.local/",
    "https://db.prod.internal/",
    "https://printer.lan./",
    "https://home.arpa/",
    "https://nas.home.arpa/",
])
def test_rejected_urls(url):
    with pytest.raises(ValueError) as e:
        validate_probe_url(url)
    assert str(e.value)


@pytest.mark.parametrize("host", ["local.example.com", "example.lan.dev", "mylocal.net", "notinternal.org"])
def test_public_names_resembling_local_ones_pass(host):
    assert validate_probe_url(f"https://{host}/") == (host, "/")


def test_url_of_exactly_the_maximum_length_passes():
    url = "https://example.com/"
    validate_probe_url(url + "a" * (2048 - len(url)))


def test_request_and_successful_reply(make_proxy, run_probe):
    p = make_proxy()

    result, writer, calls = run_probe(p, reply("200 OK", "CF-RAY: 8a1b2c3d4e5f-AMS", body=b"hi"))

    assert result.ok and result.status == 200 and result.error == ""
    assert result.colo == "AMS"
    assert result.egress == p.egress
    assert result.latency >= 0
    assert calls == [(p, "example.com", 443, 1.0)]
    assert writer.data.startswith(b"GET /health?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n")
    assert b"Connection: close\r\n\r\n" in writer.data
    assert writer.closed


@pytest.mark.parametrize("status, ok", [("302 Found", True), ("403 Forbidden", False), ("503 Unavailable", False)])
def test_status_decides_the_verdict(make_proxy, run_probe, status, ok):
    result, _, _ = run_probe(make_proxy(), reply(status))

    code = int(status.split()[0])
    assert (result.ok, result.status) == (ok, code)
    assert result.error == ("" if ok else f"HTTP {code}")
    assert result.colo is None
    assert result.latency is not None


def test_interim_reply_is_skipped(make_proxy, run_probe):
    result, _, _ = run_probe(make_proxy(), reply("103 Early Hints"), reply("200 OK"))

    assert result.ok and result.status == 200


@pytest.mark.parametrize("data", [b"", b"HTTP/1.1 200 OK\r\nServer: x\r\n", b"SSH-2.0-x\r\n\r\n"])
def test_truncated_or_foreign_reply(make_proxy, run_probe, data):
    result, _, _ = run_probe(make_proxy(), data)

    assert (result.ok, result.status, result.latency) == (False, None, None)
    assert result.error


def test_body_is_not_waited_for(make_proxy, run_probe):
    result, writer, _ = run_probe(make_proxy(), reply("200 OK", body=b"partial"), eof=False, timeout=5.0)

    assert result.ok and result.status == 200 and result.error == ""
    assert result.latency < 1.0
    assert writer.closed


def test_reading_stops_at_the_headers(make_proxy, run_probe, monkeypatch):
    seen = []
    parse = probe.parse_head
    monkeypatch.setattr(probe, "parse_head", lambda data: seen.append(len(data)) or parse(data))

    result, _, _ = run_probe(make_proxy(), reply("200 OK", body=b"x" * (MAX_REPLY * 2)))

    assert result.ok
    assert seen == [8192]


def test_body_is_read_until_asked_to_stop(make_proxy, run_probe):
    result, _, _ = run_probe(make_proxy(), reply("200 OK"), eof=False, until=lambda data: b"ip=" in data, timeout=0.2)

    assert result.ok and b"ip=" not in result.data  # the headers count even if the body never comes

    result, _, _ = run_probe(make_proxy(), reply("200 OK", body=b"ip=192.0.2.1\n"), eof=False,
                             until=lambda data: b"ip=" in data)

    assert result.ok and result.data.endswith(b"ip=192.0.2.1\n") and result.latency < 1.0


def test_headers_over_the_limit_fail(make_proxy, run_probe):
    result, _, _ = run_probe(make_proxy(), reply("200 OK", "X: " + "a" * MAX_REPLY))

    assert (result.ok, result.status) == (False, None)


def test_timeout_without_a_reply(make_proxy, run_probe):
    result, writer, _ = run_probe(make_proxy(), eof=False, timeout=0.05)

    assert (result.ok, result.status, result.error) == (False, None, "TimeoutError")
    assert writer.closed


def test_through_an_upstream(run_probe):
    u = Upstream("vpn.example.net:1080")
    u.egress = "198.51.100.200"

    result, _, calls = run_probe(u, reply("200 OK", "cf-ray: abc-FRA"))

    assert result.ok and result.colo == "FRA"
    assert result.egress == "198.51.100.200"
    assert calls == [(u, "example.com", 443)]


def test_down_upstream_is_reported(monkeypatch):
    async def down(*args):
        raise UpstreamDown("upstream vpn is down")

    monkeypatch.setattr(probe, "open_upstream", down)

    result = asyncio.run(probe.probe(Upstream("vpn.example.net:1080"), URL, 1.0))

    assert result == ProbeResult(False, None, None, None, "", "UpstreamDown: upstream vpn is down")


def test_invalid_url_is_a_result_not_an_exception(make_proxy):
    result = asyncio.run(probe.probe(make_proxy(), "http://example.com/", 1.0))

    assert not result.ok
    assert "https" in result.error


@pytest.mark.parametrize("outcome", ["200 OK", "403 Forbidden", "dead"])
def test_probe_does_not_touch_rotation(make_proxy, run_probe, monkeypatch, outcome):
    p = make_proxy(latency=0.5, rel=0.8)
    before = {name: getattr(p, name) for name in p.__slots__}
    score = p.score
    stats = dict(state.stats)

    if outcome == "dead":
        async def dead(*args):
            raise Dead("connect refused")

        monkeypatch.setattr(probe, "dial", dead)
        result = asyncio.run(probe.probe(p, URL, 1.0))
        assert result.error == "Dead: connect refused"
    else:
        run_probe(p, reply(outcome))

    assert {name: getattr(p, name) for name in p.__slots__} == before
    assert p.score == score
    assert state.stats == stats
    assert not state.recent_hosts


class ForgedWriter(FakeWriter):
    async def start_tls(self, *args, **kwargs):
        raise ssl.SSLCertVerificationError("self-signed certificate")


def test_forged_certificate_bans_the_proxy(make_proxy, run_probe, monkeypatch):
    async def genuine_elsewhere(host, suspect):
        return True

    monkeypatch.setattr(checker, "domain_good", genuine_elsewhere)
    p = make_proxy()

    result, _, _ = run_probe(p, writer=ForgedWriter())

    assert not result.ok and result.error.startswith("certificate error")
    assert p.key not in state.pool
    assert checker.is_banned(p)


def test_bad_certificate_through_an_upstream_bans_nothing(run_probe, monkeypatch):
    async def fail(*args):
        raise AssertionError("an upstream must not be banned")

    monkeypatch.setattr(probe, "confirm_and_ban", fail)

    result, _, _ = run_probe(Upstream("vpn.example.net:1080"), writer=ForgedWriter())

    assert not result.ok and result.error.startswith("certificate error")
    assert not state.banned
