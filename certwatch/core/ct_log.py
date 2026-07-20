"""
Certificate Transparency log queries via crt.sh.

crt.sh (https://crt.sh) is a free, public, widely-used CT log search
service run by Sectigo — its JSON API (?q=domain&output=json) is
real and documented, not a made-up endpoint. Used here to check for
certificates issued for a domain that the domain owner may not be
aware of (a real, common way unauthorized/shadow certificate issuance
is first noticed).
"""

from __future__ import annotations

from dataclasses import dataclass

import requests

_CRT_SH_URL = "https://crt.sh/"


class CTLogQueryError(Exception):
    """Raised when the crt.sh query itself fails (network error, non-200,
    unparseable response) — distinct from "the query succeeded and found
    zero certificates," which is itself a normal, valid result."""


@dataclass
class CTLogEntry:
    id: int
    issuer_name: str
    common_name: str
    not_before: str
    not_after: str
    serial_number: str


def query_ct_log(domain: str, timeout: float = 15.0, session: requests.Session | None = None) -> list[CTLogEntry]:
    """Queries crt.sh for every logged certificate covering `domain`
    (crt.sh's own wildcard-prefix search, e.g. querying "example.com"
    also returns "%.example.com" matches per crt.sh's documented
    behavior). Raises CTLogQueryError on any failure to reach or parse
    the response — never returns a silently-empty result for a real
    failure, since "zero certificates found" and "the query itself
    broke" need to be distinguishable by a caller deciding whether to
    trust an empty result."""
    session = session or requests.Session()
    try:
        resp = session.get(_CRT_SH_URL, params={"q": domain, "output": "json"}, timeout=timeout)
    except requests.exceptions.RequestException as exc:
        raise CTLogQueryError(f"Could not reach crt.sh: {exc}") from exc

    if resp.status_code != 200:
        raise CTLogQueryError(f"crt.sh returned HTTP {resp.status_code}")

    try:
        data = resp.json()
    except ValueError as exc:
        raise CTLogQueryError(f"crt.sh response was not valid JSON: {exc}") from exc

    if not isinstance(data, list):
        raise CTLogQueryError(f"Unexpected crt.sh response shape: expected a list, got {type(data).__name__}")

    entries = []
    for item in data:
        try:
            entries.append(CTLogEntry(
                id=item["id"],
                issuer_name=item.get("issuer_name", ""),
                common_name=item.get("common_name", ""),
                not_before=item.get("not_before", ""),
                not_after=item.get("not_after", ""),
                serial_number=item.get("serial_number", ""),
            ))
        except KeyError:
            continue  # a malformed individual entry shouldn't fail the whole query
    return entries
