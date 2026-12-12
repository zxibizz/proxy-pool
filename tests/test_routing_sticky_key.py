import pytest

from proxy_pool.routing import sticky_key


@pytest.mark.parametrize("user, password, expected", [
    ("alice", "", "alice"),
    ("alice", "x", "alice"),
    ("alice", "egress=203.0.113.7", "alice#egress=203.0.113.7"),
    ("alice", "egress=", "alice"),
    ("alice", "EGRESS=203.0.113.7", "alice"),
    ("alice", "please-egress=203.0.113.7", "alice"),
    ("", "egress=203.0.113.7", "#egress=203.0.113.7"),
    ("", "egress=", None),
    ("", "", None),
])
def test_sticky_key(user, password, expected):
    assert sticky_key(user, password) == expected


def test_malformed_pin_stays_strict():
    # A broken address must not turn into an unpinned session: it matches no proxy and is refused.
    assert sticky_key("alice", "egress=not-an-ip") == "alice#egress=not-an-ip"
