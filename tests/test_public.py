"""Public smoke tests for SPF macro expansion and mechanism evaluation."""

from __future__ import annotations

import pytest

from spfmacro import (
    evaluate,
    expand_domain,
    expand_macro,
    expand_terms,
    macro_ok,
    match_cidr,
    parse_record,
)

CTX = {
    "ip": "192.0.2.7",
    "sender": "alice@mail.example.com",
    "domain": "example.com",
    "helo": "edge.example.com",
    "a": {"mail.example.com": ("192.0.2.0/24",)},
    "mx": {"example.com": ("192.0.2.0/24", "198.51.100.1")},
    "exists": ("host.example.com",),
    "includes": {
        "_spf.example.net": "v=spf1 ip4:192.0.2.0/24 -all",
        "_spf.example.org": "v=spf1 ip4:203.0.113.0/24 -all",
    },
}
DEEP = dict(CTX, domain="a.b.example.com")


def test_macro_letters_and_escaping() -> None:
    assert expand_macro("%{s}", CTX) == "alice@mail.example.com"
    assert expand_macro("%{l}", CTX) == "alice"
    assert expand_macro("%{o}", CTX) == "mail.example.com"
    assert expand_macro("%{d}", DEEP) == "a.b.example.com"
    assert expand_macro("%{i}", CTX) == "192.0.2.7"
    assert expand_macro("%{v}", CTX) == "in-addr"
    assert expand_macro("%{v}", dict(CTX, ip="2001:db8::1")) == "ip6"
    assert expand_macro("%{h}", CTX) == "edge.example.com"
    assert expand_macro("%{S}", CTX) == "alice%40mail.example.com"
    assert expand_macro("x-%%-%_-%{l}", CTX) == "x-%- -alice"


def test_macro_transformers() -> None:
    assert expand_macro("%{d2}", DEEP) == "example.com"
    assert expand_macro("%{o2}", CTX) == "example.com"
    assert expand_macro("%{d3r}", DEEP) == "com.example.b"
    assert expand_macro("%{d2r}", DEEP) == "com.example"
    assert expand_macro("%{s2.}", CTX) == "example.com"
    assert macro_ok("%{d2r}") is True
    assert macro_ok("%{z}") is False
    assert macro_ok("%{d0}") is False
    assert macro_ok("%{d2x}") is False
    with pytest.raises(ValueError):
        expand_macro("%{d9}", DEEP)


def test_record_parsing() -> None:
    terms = parse_record("v=spf1 +a/24 mx:example.com ip4:192.0.2.0/24 -all")
    assert [item["kind"] for item in terms] == ["a", "mx", "ip4", "all"]
    assert terms[0]["prefix"] == 24
    assert terms[0]["value"] is None
    assert terms[-1]["qualifier"] == "-"
    with pytest.raises(ValueError):
        parse_record("v=spf1 ptr:example.com -all")
    with pytest.raises(ValueError):
        parse_record("v=spf1 redirect=a.example.com redirect=b.example.com")
    with pytest.raises(ValueError):
        parse_record("spf1 -all")
    assert parse_record("v=spf1 ip6:2001:db8::/64 -all")[0]["value"] == "2001:db8::/64"
    with pytest.raises(ValueError):
        parse_record("v=spf1 ip4:192.0.2.0/33 -all")


def test_cidr_and_mechanism_matching() -> None:
    assert match_cidr("192.0.2.0/24", "192.0.2.7") is True
    assert match_cidr("192.0.2.0/24", "192.0.3.7") is False
    assert match_cidr("192.0.2.7", "192.0.2.7") is True
    out = evaluate("v=spf1 ip4:192.0.2.0/24 -all", CTX)
    assert out["verdict"] == "pass"
    assert out["stage"] == "settle"
    assert out["lookups"] == 0
    assert out["mechanism"] == "ip4:192.0.2.0/24"
    assert evaluate("v=spf1 a:mail.example.com -all", CTX)["verdict"] == "pass"
    assert evaluate("v=spf1 mx:example.com -all", CTX)["verdict"] == "pass"
    assert evaluate("v=spf1 ip4:198.51.100.0/24 -all", CTX)["verdict"] == "fail"


def test_pipeline_budget_include_and_macro_errors() -> None:
    many = "v=spf1 " + " ".join(f"ip4:10.0.0.{index}" for index in range(11))
    many += " ip4:192.0.2.0/24 -all"
    assert evaluate(many, CTX)["lookups"] == 0
    assert evaluate(many, CTX)["verdict"] == "pass"
    assert evaluate("v=spf1 include:_spf.example.net -all", CTX)["verdict"] == "pass"
    assert evaluate("v=spf1 include:_spf.example.org -all", CTX)["verdict"] == "fail"
    broken = evaluate("v=spf1 ip4:192.0.2.7 -all a:%{z}.example.com", CTX)
    assert broken["verdict"] == "temperror"
    assert broken["stage"] == "expand"
    budget = "v=spf1 " + " ".join(f"a:h{index}.example.com" for index in range(11)) + " -all"
    assert evaluate(budget, CTX)["verdict"] == "temperror"
    assert evaluate(budget, CTX)["stage"] == "budget"
    assert expand_domain("%{l}", CTX) == "alice"
    assert expand_terms(parse_record("v=spf1 a -all"), CTX)[0]["value"] == "example.com"