from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parent
SOURCES = ROOT / "config" / "sources.txt"
OUT = ROOT / "public"
HISTORY_FILE = OUT / "history.json"
USER_AGENT = "VLESS-Public-Aggregator/2.1 (+https://github.com/valentinovgpt/VPN-VLESS)"
MAX_BYTES = 12 * 1024 * 1024
TIMEOUT = 15
FETCH_RETRIES = 2
HISTORY_RETENTION_DAYS = 7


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


def node_hash(uri: str) -> str:
    """Anonymous stable identifier for history tracking (does not expose credentials)."""
    key = identity(uri)
    raw = repr(key) if key is not None else uri
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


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


def probe_once(uri: str, timeout: float, check_tls: bool = False) -> tuple[bool, float | None]:
    """Measure one TCP connect (and optional TLS handshake for security=tls)."""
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


def probe_candidates(
    candidates: list[str],
    timeout: float,
    workers: int,
    rounds: int,
    round_delay: float,
    check_tls: bool = False,
) -> dict[str, list[float]]:
    """Run multi-round probes. Only nodes surviving Round 1 proceed to subsequent rounds."""
    rounds = max(1, rounds)
    samples: dict[str, list[float]] = {u: [] for u in candidates}
    active = list(candidates)

    for round_idx in range(rounds):
        if not active:
            break
        if round_idx > 0 and round_delay > 0:
            time.sleep(round_delay)
        next_active: list[str] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(active)))) as pool:
            futures = {pool.submit(probe_once, u, timeout, check_tls): u for u in active}
            for future in concurrent.futures.as_completed(futures):
                uri = futures[future]
                ok, latency = future.result()
                if ok and latency is not None:
                    samples[uri].append(latency)
                    next_active.append(uri)
        # Round 1 filters out dead nodes; later rounds keep probing Round-1 survivors to measure drop rate & jitter.
        if round_idx == 0:
            active = next_active

    return samples


def load_history(path: Path = HISTORY_FILE) -> dict[str, dict]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("nodes"), dict):
            return data["nodes"]
    except Exception:
        pass
    return {}


def update_history(
    history: dict[str, dict],
    samples: dict[str, list[float]],
    rounds: int,
    now_dt: datetime,
) -> dict[str, dict]:
    """Update per-node uptime history and prune stale nodes."""
    now_iso = now_dt.isoformat(timespec="seconds")
    cutoff = now_dt - timedelta(days=HISTORY_RETENTION_DAYS)
    updated: dict[str, dict] = {}

    # Preserve recent entries from previous runs
    for key, rec in history.items():
        try:
            last_dt = datetime.fromisoformat(rec.get("last_seen_utc", ""))
            if last_dt.tzinfo is None:
                last_dt = last_dt.replace(tzinfo=timezone.utc)
            if last_dt >= cutoff:
                updated[key] = dict(rec)
        except Exception:
            continue

    for uri, latencies in samples.items():
        key = node_hash(uri)
        rec = updated.get(
            key,
            {
                "seen_runs": 0,
                "ok_runs": 0,
                "streak": 0,
                "ema_ms": None,
                "last_seen_utc": now_iso,
            },
        )
        passed_all = len(latencies) == rounds
        rec["seen_runs"] = int(rec.get("seen_runs", 0)) + 1
        if passed_all:
            med = float(statistics.median(latencies))
            rec["ok_runs"] = int(rec.get("ok_runs", 0)) + 1
            rec["streak"] = int(rec.get("streak", 0)) + 1
            prev_ema = rec.get("ema_ms")
            rec["ema_ms"] = round(med if prev_ema is None else (0.6 * med + 0.4 * float(prev_ema)), 1)
        else:
            rec["streak"] = 0
        rec["last_seen_utc"] = now_iso
        updated[key] = rec

    return updated


def stability_score(
    latencies: list[float],
    rounds: int,
    hist: dict | None,
) -> tuple[int, float, dict]:
    """Compute ranking key (tier, score) where lower is better.

    Tier 0: passed 100% of probe rounds (zero drops).
    Tier 1: passed at least 1 round but had drops (fallback only).
    """
    ok_count = len(latencies)
    med = round(float(statistics.median(latencies)), 1)
    min_ms = round(min(latencies), 1)
    max_ms = round(max(latencies), 1)
    jitter = round(max_ms - min_ms, 1)

    seen_runs = int(hist.get("seen_runs", 1)) if hist else 1
    ok_runs = int(hist.get("ok_runs", 1 if ok_count == rounds else 0)) if hist else (1 if ok_count == rounds else 0)
    streak = int(hist.get("streak", 1 if ok_count == rounds else 0)) if hist else (1 if ok_count == rounds else 0)
    uptime_ratio = ok_runs / max(1, seen_runs)

    tier = 0 if ok_count == rounds else 1
    drop_penalty = (rounds - ok_count) * 500.0
    # Lower score = lower latency, lower jitter, higher historical uptime, longer unbroken streak.
    score = round(
        med + (1.5 * jitter) + ((1.0 - uptime_ratio) * 300.0) - (min(streak, 8) * 8.0) + drop_penalty,
        1,
    )
    meta = {
        "median_ms": med,
        "min_ms": min_ms,
        "max_ms": max_ms,
        "jitter_ms": jitter,
        "probe_ok": f"{ok_count}/{rounds}",
        "streak": streak,
        "uptime_pct": round(uptime_ratio * 100.0, 1),
        "score": score,
    }
    return tier, score, meta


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
    parser = argparse.ArgumentParser(description="Collect and publish the most stable public VLESS nodes.")
    parser.add_argument("--no-tcp-check", action="store_true", help="skip TCP reachability checks")
    parser.add_argument("--check-tls", action="store_true", help="also perform TLS handshake check for security=tls nodes")
    parser.add_argument("--timeout", type=float, default=2.5, help="network timeout per probe in seconds")
    parser.add_argument("--rounds", type=int, default=3, help="number of probe rounds to measure stability")
    parser.add_argument("--round-delay", type=float, default=1.5, help="delay in seconds between probe rounds")
    parser.add_argument("--workers", type=int, default=40, help="parallel probe workers")
    parser.add_argument("--max-candidates", type=int, default=1000, help="maximum unique candidates to probe")
    parser.add_argument("--max-nodes", type=int, default=20, help="maximum published nodes")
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

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat(timespec="seconds")
    candidates = unique[: max(1, args.max_candidates)]
    rounds = max(1, args.rounds)

    ranked: list[tuple[int, float, str, dict]] = []
    probe_fallback = False
    stable_zero_drop_count = 0

    if args.no_tcp_check:
        for uri in candidates[: max(1, args.max_nodes)]:
            ranked.append((0, 0.0, uri, {"median_ms": None, "jitter_ms": None, "probe_ok": "skipped"}))
    else:
        samples = probe_candidates(
            candidates,
            timeout=args.timeout,
            workers=args.workers,
            rounds=rounds,
            round_delay=args.round_delay,
            check_tls=args.check_tls,
        )
        history = load_history()
        updated_history = update_history(history, samples, rounds=rounds, now_dt=now_dt)

        for uri, latencies in samples.items():
            if not latencies:
                continue
            tier, score, meta = stability_score(latencies, rounds=rounds, hist=updated_history.get(node_hash(uri)))
            if tier == 0:
                stable_zero_drop_count += 1
            ranked.append((tier, score, uri, meta))

        if not ranked:
            probe_fallback = True
            for uri in candidates[: max(1, args.max_nodes)]:
                ranked.append((2, 10**9, uri, {"median_ms": None, "jitter_ms": None, "probe_ok": f"0/{rounds}"}))
        else:
            ranked.sort(key=lambda item: (item[0], item[1]))
            OUT.mkdir(parents=True, exist_ok=True)
            HISTORY_FILE.write_text(
                json.dumps({"updated_at_utc": now_iso, "nodes": updated_history}, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

    selected = ranked[: max(1, args.max_nodes)]
    uris = [uri for _, _, uri, _ in selected]
    medians = [meta["median_ms"] for _, _, _, meta in selected if meta.get("median_ms") is not None]
    jitters = [meta["jitter_ms"] for _, _, _, meta in selected if meta.get("jitter_ms") is not None]

    OUT.mkdir(parents=True, exist_ok=True)
    plain = "\n".join(uris) + "\n"
    encoded = base64.b64encode(plain.encode("utf-8")).decode("ascii") + "\n"
    (OUT / "vless.txt").write_text(plain, encoding="utf-8")
    (OUT / "sub.txt").write_text(encoded, encoding="ascii")

    report = {
        "updated_at_utc": now_iso,
        "sources_configured": len(source_urls),
        "sources_succeeded": sum(1 for x in source_stats if x["error"] is None),
        "collected_valid_total": len(all_links),
        "duplicates_removed": duplicates_removed,
        "collected_valid_unique": len(unique),
        "probed_candidates": len(candidates),
        "probe_rounds": rounds if not args.no_tcp_check else 0,
        "stable_zero_drop_nodes": stable_zero_drop_count,
        "published": len(uris),
        "tcp_check_enabled": not args.no_tcp_check,
        "tls_check_enabled": bool(args.check_tls and not args.no_tcp_check),
        "tcp_check_fallback_used": probe_fallback,
        "min_median_ms": min(medians) if medians else None,
        "avg_median_ms": round(sum(medians) / len(medians), 1) if medians else None,
        "avg_jitter_ms": round(sum(jitters) / len(jitters), 1) if jitters else None,
        "note": "Multi-round TCP/TLS probing with historical uptime tracking; not a full Xray tunnel test.",
        "sources": source_stats,
        "nodes": [
            {"index": i + 1, **meta}
            for i, (_, _, _, meta) in enumerate(selected)
        ],
    }
    (OUT / "status.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"[DONE] total={len(all_links)} unique={len(unique)} zero_drop={stable_zero_drop_count} "
        f"published={len(uris)} avg_ms={report['avg_median_ms']} avg_jitter={report['avg_jitter_ms']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
