from __future__ import annotations

import argparse
import base64
import concurrent.futures
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parent
SOURCES = ROOT / "config" / "sources.txt"
OUT = ROOT / "public"
USER_AGENT = "VLESS-Public-Aggregator/2.0 (+https://github.com/valentinovgpt/VPN-VLESS)"
MAX_BYTES = 12 * 1024 * 1024
TIMEOUT = 15
FETCH_RETRIES = 2


def fetch(url: str, timeout: float = TIMEOUT, retries: int = FETCH_RETRIES) -> str:
    last_exc: Exception | None = None
    for attempt in range(max(1, retries)):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as response:
                raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError(f"feed exceeds {MAX_BYTES // (1024 * 1024)} MiB limit")
            return raw.decode("utf-8-sig", errors="replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt + 1 < retries:
                time.sleep(0.75 * (attempt + 1))
    assert last_exc is not None
    raise last_exc


def decode_feed(raw: str) -> str:
    """Decode plain-text or Base64/URL-safe-Base64 subscription bodies."""
    text = raw.strip()
    if not text:
        return ""
    if "vless://" in text.lower():
        return text
    compact = re.sub(r"\s+", "", text)
    padded = compact + "=" * (-len(compact) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8", errors="replace")
            if "vless://" in decoded.lower():
                return decoded
        except Exception:
            continue
    return text


def extract_links(text: str) -> list[str]:
    """Extract vless:// URIs, preserving query and fragment while trimming surrounding punctuation."""
    found = re.findall(r"(?i)vless://[^\s<>\"']+", text)
    return [x.rstrip("),;]}") for x in found]


def canonical(uri: str) -> str:
    """Normalize scheme case and surrounding whitespace without altering parameters."""
    return re.sub(r"(?i)^vless://", "vless://", uri.strip())


def valid_vless(uri: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(uri)
        if parsed.scheme.lower() != "vless":
            return False
        port = parsed.port
        if not parsed.hostname or not port or not (1 <= port <= 65535):
            return False
        if not parsed.username or any(ch.isspace() for ch in parsed.username):
            return False
        host = parsed.hostname.strip("[]")
        try:
            ip = ipaddress.ip_address(host)
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_unspecified
                or ip.is_reserved
            ):
                return False
        except ValueError:
            if host.lower() in {"localhost", "localhost.localdomain"} or "." not in host:
                return False
        return True
    except Exception:
        return False


def identity(uri: str) -> tuple[str, str, int, tuple[tuple[str, str], ...]] | None:
    """Return a semantic key for deduplication, ignoring #remark and query parameter ordering."""
    try:
        parsed = urllib.parse.urlsplit(uri)
        if not parsed.hostname or not parsed.port:
            return None
        username = urllib.parse.unquote(parsed.username or "").strip()
        host = parsed.hostname.strip("[]").lower()
        query_items = tuple(sorted(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)))
        return (username, host, parsed.port, query_items)
    except Exception:
        return None


def deduplicate(links: Iterable[str]) -> list[str]:
    result: list[str] = []
    seen: set[tuple[str, str, int, tuple[tuple[str, str], ...]]] = set()
    for link in links:
        key = identity(link)
        if key is None or key in seen:
            continue
        seen.add(key)
        result.append(link)
    return result


def endpoint(uri: str) -> tuple[str, int, dict[str, str]]:
    parsed = urllib.parse.urlsplit(uri)
    params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    assert parsed.hostname is not None and parsed.port is not None
    return parsed.hostname, parsed.port, params


def probe_node(uri: str, timeout: float, check_tls: bool = False) -> tuple[bool, float | None]:
    """Measure TCP connect latency and optionally verify a TLS handshake for security=tls nodes."""
    try:
        host, port, params = endpoint(uri)
        start = time.perf_counter()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            if check_tls and params.get("security", "").lower() == "tls":
                sni = params.get("sni") or params.get("host") or host
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock.settimeout(timeout)
                with ctx.wrap_socket(sock, server_hostname=sni):
                    pass
            ms = (time.perf_counter() - start) * 1000.0
        return True, round(ms, 1)
    except Exception:
        return False, None


def fetch_source(url: str) -> tuple[list[str], dict]:
    try:
        links = extract_links(decode_feed(fetch(url)))
        valid = [canonical(x) for x in links if valid_vless(x)]
        stat = {"source": url, "found": len(links), "valid": len(valid), "error": None}
        return valid, stat
    except Exception as exc:
        stat = {"source": url, "found": 0, "valid": 0, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
        return [], stat


def load_sources(path: Path = SOURCES) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect and publish public VLESS subscription links.")
    parser.add_argument("--no-tcp-check", action="store_true", help="skip TCP reachability checks")
    parser.add_argument("--check-tls", action="store_true", help="also perform TLS handshake check for security=tls nodes")
    parser.add_argument("--timeout", type=float, default=3.5, help="network timeout per node in seconds")
    parser.add_argument("--workers", type=int, default=40, help="parallel probe workers")
    parser.add_argument("--max-candidates", type=int, default=1000, help="maximum unique candidates to probe")
    parser.add_argument("--max-nodes", type=int, default=500, help="maximum published nodes")
    args = parser.parse_args(argv)

    source_urls = load_sources()
    if not source_urls:
        print("[ERROR] No sources configured in config/sources.txt")
        return 2

    all_links: list[str] = []
    source_stats: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(source_urls))) as pool:
        results = list(pool.map(fetch_source, source_urls))

    for valid, stat in results:
        source_stats.append(stat)
        if stat["error"] is None:
            all_links.extend(valid)
            print(f"[OK] {stat['source']} -> {stat['valid']} valid VLESS")
        else:
            print(f"[WARN] source failed: {stat['source']} ({stat['error']})")

    unique = deduplicate(all_links)
    duplicates_removed = len(all_links) - len(unique)
    if not unique:
        print("[ERROR] No valid VLESS links collected. Existing published output is left untouched.")
        return 2

    candidates = unique[: max(1, args.max_candidates)]
    checked: list[tuple[str, float | None]] = []
    if args.no_tcp_check:
        checked = [(u, None) for u in candidates]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futures = {pool.submit(probe_node, u, args.timeout, args.check_tls): u for u in candidates}
            for future in concurrent.futures.as_completed(futures):
                ok, latency = future.result()
                if ok:
                    checked.append((futures[future], latency))

    # If all probes fail, publish syntactically valid candidates rather than wiping
    # a feed due to a transient GitHub Actions/network restriction.
    probe_fallback = False
    if not checked:
        checked = [(u, None) for u in candidates]
        probe_fallback = True

    checked.sort(key=lambda item: (item[1] is None, item[1] if item[1] is not None else 10**9))
    checked = checked[: max(1, args.max_nodes)]
    uris = [u for u, _ in checked]
    latencies = [lat for _, lat in checked if lat is not None]

    OUT.mkdir(parents=True, exist_ok=True)
    plain = "\n".join(uris) + "\n"
    encoded = base64.b64encode(plain.encode("utf-8")).decode("ascii") + "\n"
    (OUT / "vless.txt").write_text(plain, encoding="utf-8")
    (OUT / "sub.txt").write_text(encoded, encoding="ascii")

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    report = {
        "updated_at_utc": now,
        "sources_configured": len(source_urls),
        "sources_succeeded": sum(1 for x in source_stats if x["error"] is None),
        "collected_valid_total": len(all_links),
        "duplicates_removed": duplicates_removed,
        "collected_valid_unique": len(unique),
        "probed_candidates": len(candidates),
        "published": len(uris),
        "tcp_check_enabled": not args.no_tcp_check,
        "tls_check_enabled": bool(args.check_tls and not args.no_tcp_check),
        "tcp_check_fallback_used": probe_fallback,
        "min_latency_ms": min(latencies) if latencies else None,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
        "note": "TCP/TLS reachability is not a full end-to-end VPN traffic test.",
        "sources": source_stats,
        "nodes": [
            {"index": i + 1, "latency_ms": latency}
            for i, (_, latency) in enumerate(checked)
        ],
    }
    (OUT / "status.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"[DONE] total={len(all_links)} unique={len(unique)} dedup={duplicates_removed} "
        f"published={len(uris)} tcp_fallback={probe_fallback}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
