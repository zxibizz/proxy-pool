import asyncio

import pytest
from conftest import FakeWriter

from proxy_pool import checker, routing


@pytest.fixture
def reply(monkeypatch):
    """Fakes the tunnel to CHECK_URL: `reply(p, *chunks)` runs one check that receives these bytes."""
    monkeypatch.setattr(checker, "TLS_CHECK_HOSTS", [])

    def run_check(p, *chunks):
        async def run():
            reader = asyncio.StreamReader()

            async def dial(*args, **kwargs):
                return reader, FakeWriter()

            async def send():
                for chunk in chunks:
                    await asyncio.sleep(0.01)
                    reader.feed_data(chunk)
                reader.feed_eof()

            monkeypatch.setattr(checker, "dial", dial)
            sender = asyncio.create_task(send())
            result = await checker.check(p)
            await sender
            return result

        return asyncio.run(run())

    return run_check


def trace(ip):
    return f"HTTP/1.1 200 OK\r\n\r\nfl=1\nip={ip}\nts=1\n".encode()


def test_first_check_records_egress_without_a_flip(make_proxy, reply):
    p = make_proxy(egress="", ok=False)

    assert reply(p, trace("198.51.100.1")) is True
    assert p.ok
    assert p.egress == "198.51.100.1"
    assert p.egress_flip == 0


def test_same_egress_is_not_a_flip(make_proxy, reply):
    p = make_proxy(egress="198.51.100.1")

    assert reply(p, trace("198.51.100.1")) is True
    assert p.egress_flip == 0


def test_changed_egress_marks_a_flip_and_disqualifies_pinning(make_proxy, reply):
    p = make_proxy(egress="198.51.100.1")

    assert reply(p, trace("198.51.100.2")) is True
    assert p.egress == "198.51.100.2"
    assert p.egress_flip > 0
    assert routing.pick(set(), "alice#egress=198.51.100.2") is None


def test_bad_reply_fails_the_check(make_proxy, reply):
    p = make_proxy()

    assert reply(p, b"HTTP/1.1 503 Unavailable\r\n\r\n") is False
    assert not p.ok
    assert p.check_fails == 1


def test_egress_split_between_reads_is_read_completely(make_proxy, reply):
    p = make_proxy(egress="198.51.100.123")
    data = trace("198.51.100.123")
    cut = data.index(b".123")

    reply(p, data[:cut], data[cut:])

    assert p.egress == "198.51.100.123"
    assert p.egress_flip == 0
