#!/usr/bin/env python3

from __future__ import annotations

import argparse
import random
import socket
import ssl
import sys
import textwrap
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field


BANNER = r"""
    ___              _      ____            __
   /   |  ___  ____ (_)____/ __ \________  / /_  ___
  / /| | / _ \/ __ `/ / ___/ /_/ / ___/ _ \/ __ \/ _ \
 / ___ |/  __/ /_/ / (__  ) ____/ /  /  __/ /_/ /  __/
/_/  |_|\___/\__, /_/____/_/   /_/   \___/_.___/\___/
            /____/

        Passive WAF / Firewall Fingerprinter
"""

DEFAULT_TIMEOUT = 8
USER_AGENT = "AegisProbe/1.0 (passive edge detection)"

WAF_FINGERPRINTS = {
    "cloudflare": {
        "headers": {"cf-ray", "cf-cache-status"},
        "server_contains": {"cloudflare"},
        "cookie_contains": {"__cf_bm", "cf_clearance"},
        "label": "Cloudflare",
        "kind": "waf",
    },
    "imperva": {
        "headers": {"x-cdn", "x-iinfo"},
        "header_values": {"x-cdn": {"imperva"}},
        "cookie_contains": {"visid_incap", "incap_ses", "nlbi_"},
        "label": "Imperva / Incapsula",
        "kind": "waf",
    },
    "sucuri": {
        "headers": {"x-sucuri-id", "x-sucuri-cache"},
        "server_contains": {"sucuri"},
        "cookie_contains": {"sucuri_cloudproxy_uuid"},
        "label": "Sucuri",
        "kind": "waf",
    },
    "akamai": {
        "headers": {"akamai-origin-hop", "x-akamai-transformed"},
        "cookie_contains": {"ak_bmsc", "bm_sv"},
        "label": "Akamai",
        "kind": "waf",
    },
    "f5": {
        "headers": {"x-waf-event-info"},
        "server_contains": {"bigip", "f5"},
        "cookie_contains": {"bigipserver", "f5avr"},
        "label": "F5 BIG-IP / Advanced WAF",
        "kind": "waf",
    },
    "barracuda": {
        "headers": {"barra_counter_session"},
        "cookie_contains": {"barra_counter_session"},
        "label": "Barracuda",
        "kind": "waf",
    },
    "fortinet": {
        "headers": {"fortigate", "x-frame-options"},
        "cookie_contains": {"ccsrftoken"},
        "server_contains": {"fortiwaf"},
        "label": "Fortinet / FortiWeb",
        "kind": "waf",
    },
    "aws_waf": {
        "headers": {"x-amz-cf-id"},
        "server_contains": {"cloudfront"},
        "label": "AWS edge stack (CloudFront, possibly AWS WAF)",
        "kind": "proxy",
    },
    "azure_front_door": {
        "headers": {"x-azure-ref", "x-cache"},
        "header_values": {"x-cache": {"tcp_hit", "tcp_miss"}},
        "label": "Azure Front Door / Azure CDN",
        "kind": "proxy",
    },
}

DIRECT_SERVER_HINTS = ("apache", "nginx", "iis", "gunicorn", "uvicorn", "caddy", "openresty")


@dataclass
class ProbeResult:
    category: str
    confidence: str
    vendor: str | None = None
    reasons: list[str] = field(default_factory=list)
    resolved_ips: list[str] = field(default_factory=list)
    server_header: str | None = None
    tls_issuer: str | None = None
    notes: list[str] = field(default_factory=list)


def normalize_target(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise ValueError("target is empty")
    if "://" not in value:
        value = f"https://{value}"
    parsed = urllib.parse.urlparse(value)
    if not parsed.netloc:
        raise ValueError("target must include a hostname")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", "", ""))


def make_request(url: str, method: str = "GET") -> tuple[int | None, dict[str, str], str | None]:
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=DEFAULT_TIMEOUT, context=ssl.create_default_context()) as resp:
            body = None
            if method == "GET":
                snippet = resp.read(512)
                body = snippet.decode("utf-8", errors="replace")
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, body
    except urllib.error.HTTPError as exc:
        body = None
        try:
            body = exc.read(512).decode("utf-8", errors="replace")
        except Exception:
            body = None
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, body


def resolve_ips(hostname: str) -> list[str]:
    try:
        _, _, ips = socket.gethostbyname_ex(hostname)
        return sorted(set(ips))
    except socket.gaierror:
        return []


def fetch_certificate(hostname: str, port: int) -> dict[str, object] | None:
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=DEFAULT_TIMEOUT) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as wrapped:
            return wrapped.getpeercert()


def cert_issuer_name(cert: dict[str, object] | None) -> str | None:
    if not cert:
        return None
    issuer = cert.get("issuer")
    if not issuer:
        return None
    parts: list[str] = []
    for group in issuer:
        for key, value in group:
            if key == "organizationName":
                parts.append(value)
    return ", ".join(parts) if parts else None


def collect_cookies(headers: dict[str, str]) -> str:
    values = []
    for key, value in headers.items():
        if key == "set-cookie":
            values.append(value.lower())
    return " ".join(values)


def score_fingerprints(headers: dict[str, str]) -> tuple[list[str], list[str], str | None]:
    reasons: list[str] = []
    labels: list[str] = []
    strongest_vendor = None
    cookie_blob = collect_cookies(headers)
    server_value = headers.get("server", "").lower()

    for data in WAF_FINGERPRINTS.values():
        matched = False
        for header_name in data.get("headers", set()):
            if header_name in headers:
                reasons.append(f"Header `{header_name}` is present")
                matched = True
        for needle in data.get("server_contains", set()):
            if needle in server_value:
                reasons.append(f"Server header suggests `{data['label']}`")
                matched = True
        for cookie_name in data.get("cookie_contains", set()):
            if cookie_name in cookie_blob:
                reasons.append(f"Cookie pattern suggests `{data['label']}`")
                matched = True
        for header_name, expected_values in data.get("header_values", {}).items():
            actual = headers.get(header_name, "").lower()
            if any(expected in actual for expected in expected_values):
                reasons.append(f"Header `{header_name}` value suggests `{data['label']}`")
                matched = True
        if matched:
            labels.append(f"{data['kind']}::{data['label']}")
            strongest_vendor = strongest_vendor or data["label"]

    return reasons, labels, strongest_vendor


def classify(
    normal_status: int | None,
    missing_status: int | None,
    headers: dict[str, str],
    missing_headers: dict[str, str],
    cert: dict[str, object] | None,
    hostname: str,
) -> ProbeResult:
    reasons: list[str] = []
    notes: list[str] = []
    all_headers = dict(headers)
    all_headers.update({f"missing::{k}": v for k, v in missing_headers.items()})

    fingerprint_reasons, labels, vendor = score_fingerprints(headers)
    reasons.extend(fingerprint_reasons)

    if missing_status == 403 and normal_status and normal_status < 400:
        reasons.append("Harmless missing path returned `403`, which can indicate edge filtering")

    if headers.get("via"):
        reasons.append("`Via` header indicates an intermediary proxy")
    if "x-cache" in headers:
        reasons.append("`X-Cache` header indicates caching or edge delivery")
    if "x-served-by" in headers:
        reasons.append("`X-Served-By` header indicates a delivery layer in front of origin")

    issuer = cert_issuer_name(cert)
    if issuer:
        notes.append(f"TLS issuer: {issuer}")

    server_header = headers.get("server")
    if server_header:
        notes.append(f"Server header: {server_header}")

    proxy_hits = [label for label in labels if label.startswith("proxy::")]
    waf_hits = [label for label in labels if label.startswith("waf::")]

    if waf_hits:
        return ProbeResult(
            category="Likely WAF / edge firewall present",
            confidence="high" if len(waf_hits) > 1 or len(reasons) >= 3 else "medium",
            vendor=vendor,
            reasons=dedupe(reasons),
            server_header=server_header,
            tls_issuer=issuer,
            notes=notes,
        )

    if proxy_hits or headers.get("via") or headers.get("x-cache") or headers.get("x-served-by"):
        return ProbeResult(
            category="Likely reverse proxy / CDN / load balancer present",
            confidence="medium",
            vendor=vendor,
            reasons=dedupe(reasons) or ["Intermediary delivery headers were present"],
            server_header=server_header,
            tls_issuer=issuer,
            notes=notes,
        )

    if server_header and any(hint in server_header.lower() for hint in DIRECT_SERVER_HINTS):
        reasons.append("Server header looks like a direct origin service banner")

    if normal_status in (200, 301, 302, 307, 308) and missing_status in (404, 410):
        reasons.append("Normal and missing-path responses look origin-like and unsurprising")

    if reasons:
        return ProbeResult(
            category="No clear evidence of an edge firewall or WAF",
            confidence="low",
            vendor=vendor,
            reasons=dedupe(reasons),
            server_header=server_header,
            tls_issuer=issuer,
            notes=notes + [
                "Absence of evidence is not proof. Host firewalls or cloud ACLs may still exist."
            ],
        )

    return ProbeResult(
        category="Unable to determine",
        confidence="low",
        vendor=vendor,
        reasons=["Not enough passive signals were exposed by the target"],
        server_header=server_header,
        tls_issuer=issuer,
        notes=notes,
    )


def dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return ordered


def format_result(target: str, hostname: str, result: ProbeResult, ips: list[str]) -> str:
    lines = [
        "",
        f"Target      : {target}",
        f"Hostname    : {hostname}",
        f"Resolved IPs: {', '.join(ips) if ips else 'none'}",
        f"Assessment  : {result.category}",
        f"Confidence  : {result.confidence}",
    ]
    if result.vendor:
        lines.append(f"Vendor Guess: {result.vendor}")
    if result.reasons:
        lines.append("")
        lines.append("Signals:")
        for reason in result.reasons:
            lines.append(f"  - {reason}")
    if result.notes:
        lines.append("")
        lines.append("Notes:")
        for note in result.notes:
            lines.append(f"  - {note}")
    lines.append("")
    lines.append("Use only on systems you own or are authorized to assess.")
    return "\n".join(lines)


def run_probe(target: str) -> ProbeResult:
    normalized = normalize_target(target)
    parsed = urllib.parse.urlparse(normalized)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("unable to parse hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    ips = resolve_ips(hostname)
    cert = None
    if parsed.scheme == "https":
        try:
            cert = fetch_certificate(hostname, port)
        except OSError:
            cert = None

    normal_status, headers, _ = make_request(normalized, method="GET")
    missing_path = f"/aegisprobe-miss-{random.randint(100000, 999999)}"
    missing_url = urllib.parse.urlunparse(
        (parsed.scheme, parsed.netloc, missing_path, "", "probe=1", "")
    )
    missing_status, missing_headers, _ = make_request(missing_url, method="GET")

    result = classify(normal_status, missing_status, headers, missing_headers, cert, hostname)
    result.resolved_ips = ips
    return result


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Passive CLI for estimating whether a website is behind a WAF or firewall."
    )
    parser.add_argument("target", nargs="?", help="Target URL or hostname")
    return parser.parse_args()


def main() -> int:
    print(BANNER)
    print(textwrap.fill(
        "AegisProbe performs passive checks only. It estimates whether a target is behind "
        "a WAF, reverse proxy, CDN, or similar edge control layer.",
        width=78,
    ))
    print()

    args = parse_args()
    target = args.target
    if not target:
        try:
            target = input("Enter URL or hostname: ").strip()
        except EOFError:
            print("No target provided.", file=sys.stderr)
            return 1

    try:
        normalized = normalize_target(target)
        parsed = urllib.parse.urlparse(normalized)
        result = run_probe(target)
    except ValueError as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Network error: {exc.reason}", file=sys.stderr)
        return 2
    except socket.timeout:
        print("Network error: request timed out", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Socket error: {exc}", file=sys.stderr)
        return 2

    print(format_result(normalized, parsed.hostname or "unknown", result, result.resolved_ips))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
