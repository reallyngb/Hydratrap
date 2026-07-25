"""
Threat intel enrichment.

Design decision: real GeoIP/ASN/WHOIS lookups need either a paid API key
or a local MaxMind database file — neither of which this project should
assume the reviewer has. So enrichment is a pluggable interface: if
`GEOIP_LOOKUP_URL` is configured, call it; otherwise return a clearly
labelled "unknown" result rather than silently fabricating a country.
This keeps the intelligence honest, which matters more in a security
tool than in almost any other kind of project.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from dataclasses import dataclass

import httpx

logger = logging.getLogger("hydratrap.intel")

GEOIP_LOOKUP_URL = os.getenv("GEOIP_LOOKUP_URL")  # e.g. a self-hosted MaxMind API


@dataclass
class Enrichment:
    country: str | None
    asn: str | None
    is_private: bool


async def enrich_ip(ip: str) -> Enrichment:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return Enrichment(country=None, asn=None, is_private=False)

    if addr.is_private or addr.is_loopback:
        return Enrichment(country="RFC1918/local", asn=None, is_private=True)

    if not GEOIP_LOOKUP_URL:
        return Enrichment(country="unknown", asn="unknown", is_private=False)

    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.get(f"{GEOIP_LOOKUP_URL}/{ip}")
            resp.raise_for_status()
            data = resp.json()
            return Enrichment(country=data.get("country"), asn=data.get("asn"), is_private=False)
    except Exception as exc:  # noqa: BLE001 - enrichment must never break ingestion
        logger.warning("GeoIP enrichment failed for %s: %s", ip, exc)
        return Enrichment(country="unknown", asn="unknown", is_private=False)
