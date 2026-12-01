"""SPF record parsing, macro expansion and mechanism evaluation.

A record is a space separated term list led by ``v=spf1``.  Terms carry an
optional qualifier, a mechanism name and a domain-spec that may contain
``%{...}`` macros.  Macros support the standard letters, a digits transformer
that keeps the rightmost labels, the ``r`` transformer and a delimiter; an upper
case macro letter yields a percent encoded value.  Every domain-spec is expanded
before any mechanism is matched, and only ``a``, ``mx``, ``include``, ``exists``
and ``redirect`` consume the lookup budget.
"""

from __future__ import annotations

import ipaddress

VERSION = "v=spf1"
QUALIFIERS = "+-~?"
KINDS = frozenset(("a", "mx", "include", "exists", "ip4", "ip6", "all"))
LOOKUP_KINDS = frozenset(("a", "mx", "include", "exists", "redirect"))
MACRO_LETTERS = frozenset("slodivh")
DELIMITERS = ".-+,/_"
MAX_LOOKUPS = 10
MAX_EXPANSION = 253
_ERROR = "invalid spf record"


def parse_record(text):
    """Parse a record into ordered terms, rejecting unknown mechanisms."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    raw = text.split()
    if not raw or raw[0].lower() != VERSION:
        raise ValueError(_ERROR)
    terms = []
    redirects = 0
    for token in raw[1:]:
        qualifier = "+"
        if token[0] in QUALIFIERS:
            qualifier = token[0]
            token = token[1:]
        if not token:
            raise ValueError(_ERROR)
        if token.lower() == "all":
            terms.append({"qualifier": qualifier, "kind": "all", "value": None, "prefix": None})
            continue
        name, separator, rest = token.partition(":")
        if not separator and "=" in name:
            key, _, value = name.partition("=")
            key = key.lower()
            if not value or key not in ("redirect", "exp"):
                raise ValueError(_ERROR)
            if key == "redirect":
                redirects += 1
                if redirects > 1:
                    raise ValueError(_ERROR)
            terms.append({"qualifier": qualifier, "kind": key, "value": value, "prefix": None})
            continue
        lowered = name.lower()
        if not separator:
            base, _, suffix = lowered.partition("/")
            if base not in ("a", "mx") or (suffix and not suffix.isdigit()):
                raise ValueError(_ERROR)
            if suffix and not 0 <= int(suffix) <= 32:
                raise ValueError(_ERROR)
            terms.append(
                {
                    "qualifier": qualifier,
                    "kind": base,
                    "value": None,
                    "prefix": int(suffix) if suffix else None,
                }
            )
            continue
        if lowered in ("a", "mx"):
            prefix = None
            if "/" in rest:
                rest, _, suffix = rest.rpartition("/")
                if not suffix.isdigit() or not 0 <= int(suffix) <= 32:
                    raise ValueError(_ERROR)
                prefix = int(suffix)
            terms.append(
                {
                    "qualifier": qualifier,
                    "kind": lowered,
                    "value": rest or None,
                    "prefix": prefix,
                }
            )
            continue
        if lowered in ("ip4", "ip6"):
            address, _, mask = rest.partition("/")
            limit = 32 if lowered == "ip4" else 128
            if not address or (mask and not mask.isdigit()):
                raise ValueError(_ERROR)
            if mask and not 0 <= int(mask) <= limit:
                raise ValueError(_ERROR)
            try:
                ipaddress.ip_network(rest if mask else address, strict=False)
            except ValueError:
                raise ValueError(_ERROR) from None
            terms.append({"qualifier": qualifier, "kind": lowered, "value": rest, "prefix": None})
            continue
        if lowered in ("include", "exists"):
            if not rest:
                raise ValueError(_ERROR)
            terms.append({"qualifier": qualifier, "kind": lowered, "value": rest, "prefix": None})
            continue
        # Any mechanism outside the allowed set invalidates the whole record;
        # it must never silently truncate the terms that follow.
        raise ValueError(_ERROR)
    return terms


def macro_ok(spec):
    """Return True when every macro in spec is syntactically valid."""
    if not isinstance(spec, str):
        return False
    position = 0
    while True:
        start = spec.find("%", position)
        if start < 0:
            return True
        following = spec[start + 1 : start + 2]
        if following in ("%", "_"):
            position = start + 2
            continue
        if following != "{":
            return False
        end = spec.find("}", start + 2)
        if end < 0:
            return False
        body = spec[start + 2 : end]
        if not body:
            return False
        letter = body[0]
        if letter.lower() not in MACRO_LETTERS:
            return False
        rest = body[1:]
        cut = 0
        while cut < len(rest) and rest[cut].isdigit():
            cut += 1
        if cut and int(rest[:cut]) == 0:
            return False
        rest = rest[cut:]
        if rest[:1] in ("r", "R"):
            rest = rest[1:]
        if rest and rest[0] not in DELIMITERS:
            return False
        position = end + 1


def _url_escape(text):
    out = []
    for char in text:
        if char.isascii() and (char.isalnum() or char in ".-_~"):
            out.append(char)
        else:
            for byte in char.encode("utf-8"):
                out.append("%{:02X}".format(byte))
    return "".join(out)


def _macro_value(letter, ctx):
    sender = str(ctx.get("sender", ""))
    local, _, sender_domain = sender.partition("@")
    if letter == "s":
        return sender
    if letter == "l":
        return local
    if letter == "o":
        return sender_domain
    if letter == "d":
        # The domain currently being evaluated (the record's own domain, or
        # the included/redirect target while evaluating that record).
        return str(ctx.get("domain", ""))
    if letter == "i":
        return str(ctx["ip"])
    if letter == "v":
        return "ip6" if ":" in str(ctx["ip"]) else "in-addr"
    if letter == "h":
        return str(ctx.get("helo", ""))
    return None


def expand_macro(spec, ctx):
    """Expand one macro string with transformers and escaping."""
    if not macro_ok(spec):
        raise ValueError(_ERROR)
    out = []
    position = 0
    while position < len(spec):
        char = spec[position]
        if char != "%":
            out.append(char)
            position += 1
            continue
        following = spec[position + 1]
        if following == "%":
            out.append("%")
            position += 2
            continue
        if following == "_":
            out.append(" ")
            position += 2
            continue
        end = spec.find("}", position + 2)
        body = spec[position + 2 : end]
        position = end + 1
        letter = body[0]
        rest = body[1:]
        cut = 0
        while cut < len(rest) and rest[cut].isdigit():
            cut += 1
        digits = int(rest[:cut]) if cut else None
        rest = rest[cut:]
        reverse = rest[:1] in ("r", "R")
        if reverse:
            rest = rest[1:]
        delimiter = rest[:1] or "."
        escaped = letter.isupper()
        value = _macro_value(letter.lower(), ctx)
        if value is None:
            raise ValueError(_ERROR)
        parts = str(value).split(delimiter)
        if digits is not None:
            if digits > len(parts):
                raise ValueError(_ERROR)
            # The digit keeps the rightmost N labels after the split.
            parts = parts[-digits:]
        if reverse:
            # Reverse only after the rightmost-label truncation.
            parts.reverse()
        text = delimiter.join(parts)
        if escaped:
            # An upper-case macro letter percent-encodes every character that
            # is not an RFC 3986 unreserved character.
            text = _url_escape(text)
        out.append(text)
    return "".join(out)


def expand_domain(spec, ctx):
    """Expand a domain-spec and check the result length."""
    if not isinstance(spec, str) or not spec:
        raise ValueError(_ERROR)
    value = expand_macro(spec, ctx)
    if not 1 <= len(value) <= MAX_EXPANSION:
        raise ValueError(_ERROR)
    return value


def expand_terms(terms, ctx):
    """Expand every domain-spec before any mechanism is matched."""
    expanded = []
    for term in terms:
        kind = term["kind"]
        if kind in ("a", "mx", "include", "exists", "redirect"):
            value = term["value"]
            if value is None:
                value = str(ctx.get("domain", ""))
                if not value:
                    raise ValueError(_ERROR)
            expanded.append(dict(term, value=expand_domain(value, ctx)))
            continue
        expanded.append(dict(term))
    return expanded


def match_cidr(cidr, address):
    """Return True when address lies inside the given CIDR network."""
    network = ipaddress.ip_network(cidr, strict=False)
    return ipaddress.ip_address(address) in network


def _verdict(qualifier):
    if qualifier == "-":
        return "fail"
    if qualifier == "~":
        return "softfail"
    if qualifier == "?":
        return "neutral"
    return "pass"


def _settle(result, term, mechanism):
    result["verdict"] = _verdict(term["qualifier"])
    result["stage"] = "settle"
    result["reason"] = ""
    result["mechanism"] = mechanism
    return result


def _family(address):
    text = str(address)
    if ":" in text:
        return "ip6"
    return "ip4"


def evaluate(text, ctx):
    """Run parse, expand, budget, match and settle in that order."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "mechanism": None,
        "lookups": 0,
    }
    try:
        terms = parse_record(text)
    except (ValueError, TypeError):
        return result
    result["stage"] = "expand"
    result["reason"] = "macro"
    try:
        expanded = expand_terms(terms, ctx)
    except (ValueError, TypeError, KeyError):
        # All domain macros are expanded before matching starts; a failure
        # there is a temporary error, never a silent fall-through.
        result["verdict"] = "temperror"
        result["stage"] = "expand"
        result["reason"] = "macro"
        return result
    # The budget counts only the DNS-query mechanisms; ip4/ip6/all are free.
    lookups = sum(1 for term in expanded if term["kind"] in LOOKUP_KINDS)
    result["lookups"] = lookups
    result["stage"] = "budget"
    result["reason"] = "too_many_lookups"
    if lookups > MAX_LOOKUPS:
        result["verdict"] = "temperror"
        return result
    result["stage"] = "match"
    result["reason"] = "no_match"
    for term in expanded:
        kind = term["kind"]
        if kind == "all":
            result["verdict"] = _verdict(term["qualifier"])
            result["stage"] = "settle"
            result["reason"] = ""
            result["mechanism"] = "all"
            return result
        if kind in ("ip4", "ip6"):
            if _family(ctx["ip"]) != kind:
                continue
            if match_cidr(term["value"], ctx["ip"]):
                return _settle(result, term, kind + ":" + term["value"])
            continue
        if kind in ("a", "mx"):
            table = ctx.get(kind) or {}
            for candidate in table.get(term["value"], ()):
                network = candidate if "/" in candidate else candidate + "/32"
                if match_cidr(network, ctx["ip"]):
                    return _settle(result, term, kind + ":" + term["value"])
            continue
        if kind == "include":
            nested = (ctx.get("includes") or {}).get(term["value"])
            if nested is None:
                continue
            chain = tuple(ctx.get("_spf_chain") or ())
            if term["value"] in chain:
                result["verdict"] = "temperror"
                result["stage"] = "match"
                result["reason"] = "include_loop"
                return result
            inner_ctx = dict(ctx, domain=term["value"], _spf_chain=chain + (term["value"],))
            inner = evaluate(nested, inner_ctx)
            if inner["verdict"] == "pass":
                # Only a pass from the included record makes the include match;
                # fail, softfail and neutral simply continue to the next term.
                return _settle(result, term, "include:" + term["value"])
            if inner["verdict"] == "temperror":
                # A temporary DNS/evaluation error in the target propagates.
                result["verdict"] = "temperror"
                result["stage"] = "match"
                result["reason"] = "include_error"
                return result
            continue
        if kind == "exists":
            if term["value"] in (ctx.get("exists") or ()):
                return _settle(result, term, "exists:" + term["value"])
            continue
    result["stage"] = "settle"
    result["reason"] = "no_match"
    return result
