from vlogdigest.redact import Redactor


def test_stable_tokens_and_restore():
    r = Redactor()
    data = {
        "a": "login from 192.0.2.7 by bob@example.com",
        "b": ["again 192.0.2.7", "198.51.100.1"],
    }
    red = r.obj(data)
    assert red["a"] == "login from <ip-1> by <email-1>"
    assert red["b"] == ["again <ip-1>", "<ip-2>"]
    assert r.restore("block <ip-1> and <ip-2>") == "block 192.0.2.7 and 198.51.100.1"


def test_ipv6_but_not_times():
    r = Redactor()
    assert r.text("from 2001:db8:0:1::5 at 12:34:56") == "from <ip-1> at 12:34:56"
    assert r.text("to 2001:db8:85a3:0:0:8a2e:370:7334.") == "to <ip-2>."


def test_custom_patterns():
    r = Redactor([r"\binternal\.example\b"])
    assert r.text("host a.internal.example") == "host a.<secret-1>"
