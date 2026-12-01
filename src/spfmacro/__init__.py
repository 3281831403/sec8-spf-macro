"""Public interface for the sec8-spf-macro exercise."""

from .expand import (
    DELIMITERS,
    KINDS,
    LOOKUP_KINDS,
    MAX_LOOKUPS,
    QUALIFIERS,
    VERSION,
    evaluate,
    expand_domain,
    expand_macro,
    expand_terms,
    macro_ok,
    match_cidr,
    parse_record,
)

__all__ = [
    "VERSION",
    "QUALIFIERS",
    "KINDS",
    "LOOKUP_KINDS",
    "DELIMITERS",
    "MAX_LOOKUPS",
    "parse_record",
    "macro_ok",
    "expand_macro",
    "expand_domain",
    "expand_terms",
    "match_cidr",
    "evaluate",
]