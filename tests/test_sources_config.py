import pytest

from proxy_pool.config import env, parse_port_range
from proxy_pool.sources import parse

# parse() keeps only globally routable addresses, so the documentation ranges cannot be used as accepted examples.
A, B = "8.8.8.8", "1.1.1.1"


def keys(text, default="http"):
    return [p.key for p in parse(text, default)]


@pytest.mark.parametrize("line, default, expected", [
    (f"{A}:80", "http", f"http://{A}:80"),
    (f"{A}:1080", "socks5", f"socks5://{A}:1080"),
    (f"https://{A}:443", "socks5", f"http://{A}:443"),
    (f"SOCKS4A://{A}:1080", "http", f"socks4://{A}:1080"),
    (f"socks5h://{A}:1080", "http", f"socks5://{A}:1080"),
    (f"  {A}:3128:US elite", "http", f"http://{A}:3128"),
    (f'{{"proxy": "{A}:8000"}}', "http", f"http://{A}:8000"),
])
def test_parse_line_formats(line, default, expected):
    assert keys(line, default) == [expected]


def test_parse_reads_every_address_and_skips_noise():
    text = f"# title\n\n{A}:80\nnot a proxy\n<td>{B}:8080</td>\n"

    assert keys(text) == [f"http://{A}:80", f"http://{B}:8080"]


@pytest.mark.parametrize("line", [
    f"ftp://{A}:21",
    f"{A}:0",
    f"{A}:65536",
    f"{A}",
    "999.1.1.1:80",
    "127.0.0.1:80",
    "10.0.0.1:80",
    "192.168.1.1:80",
    "203.0.113.5:80",
    "224.0.0.1:80",
    "example.com:80",
])
def test_parse_rejects(line):
    assert keys(line) == []


def test_parse_rejects_an_overlong_port():
    assert keys(f"{A}:123456") == []


@pytest.mark.parametrize("line", ["1211.2.3.4:80", "5.11.2.3.4:80"])
def test_parse_does_not_read_an_address_out_of_a_longer_one(line):
    assert keys(line) == []


@pytest.mark.parametrize("raw, default, expected", [
    ("9000", 8080, 9000),
    ("2", 0.5, 2.0),
    ("abc", "x", "abc"),
])
def test_env_converts_to_the_type_of_the_default(monkeypatch, raw, default, expected):
    monkeypatch.setenv("PROXY_POOL_TEST", raw)

    value = env("PROXY_POOL_TEST", default)

    assert value == expected
    assert type(value) is type(default)


def test_env_returns_the_default_when_unset(monkeypatch):
    monkeypatch.delenv("PROXY_POOL_TEST", raising=False)

    assert env("PROXY_POOL_TEST", 1.5) == 1.5


def test_env_rejects_a_value_of_the_wrong_type(monkeypatch):
    monkeypatch.setenv("PROXY_POOL_TEST", "soon")

    with pytest.raises(ValueError):
        env("PROXY_POOL_TEST", 10)


@pytest.mark.parametrize("text, ports", [
    ("", ()),
    ("  ", ()),
    ("8090", (8090,)),
    ("8090-8092", (8090, 8091, 8092)),
    (" 8090 - 8090 ", (8090,)),
    ("65535", (65535,)),
    ("1-1000", tuple(range(1, 1001))),
])
def test_parse_port_range(text, ports):
    assert parse_port_range(text) == ports


@pytest.mark.parametrize("text, message", [
    ("a", "expected a port or a range"),
    ("-1", "expected a port or a range"),
    ("8090-", "expected a port or a range"),
    ("8090-8091-8092", "expected a port or a range"),
    ("8090,8091", "expected a port or a range"),
    ("8090=job1", "expected a port or a range"),
    ("123456", "expected a port or a range"),
    ("0", "from 1 to 65535"),
    ("0-5", "from 1 to 65535"),
    ("65535-65536", "from 1 to 65535"),
    ("8091-8090", "the first port is above the last one"),
    ("1-1001", "at most 1000 ports"),
])
def test_parse_port_range_rejects(text, message):
    with pytest.raises(SystemExit, match=f"LEASE_PORT_RANGE: .*{message}"):
        parse_port_range(text)
