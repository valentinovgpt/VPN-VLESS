from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import statistics
import subprocess
import tempfile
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
HISTORY_VERSION = 2
USER_AGENT = "VLESS-Public-Aggregator/3.0 (+https://github.com/valentinovgpt/VPN-VLESS)"
MAX_BYTES = 12 * 1024 * 1024
TIMEOUT = 15
FETCH_RETRIES = 2
HISTORY_RETENTION_DAYS = 7
XRAY_TEST_URLS = (
    "http://www.gstatic.com/generate_204",
    "http://cp.cloudflare.com/generate_204",
    "http://www.gstatic.com/generate_204",
)
UNSTABLE_FREE_SUFFIXES = (".workers.dev", ".pages.dev")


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


def is_free_worker_node(uri: str) -> bool:
    """Detect overloaded free-tier Cloudflare Workers/Pages endpoints."""
    try:
        host, _, params = endpoint(uri)
        candidates = (
            host.lower(),
            params.get("sni", "").lower(),
            params.get("host", "").lower(),
        )
        return any(val.endswith(UNSTABLE_FREE_SUFFIXES) for val in candidates if val)
    except Exception:
        return False


def node_security(uri: str) -> str:
    try:
        _, _, params = endpoint(uri)
        return (params.get("security") or "none").lower()
    except Exception:
        return "none"


def vless_to_xray_outbound(uri: str, tag: str) -> dict | None:
    """Convert a vless:// URI into an Xray-core outbound dict. Returns None if unsupported/invalid."""
    try:
        parsed = urllib.parse.urlsplit(uri)
        host = parsed.hostname
        port = parsed.port
        uuid = urllib.parse.unquote(parsed.username or "").strip()
        if not host or not port or not uuid:
            return None
        params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    except Exception:
        return None

    network = (params.get("type") or "tcp").lower()
    if network == "raw":
        network = "tcp"
    if network not in {"tcp", "ws", "grpc", "xhttp", "splithttp", "httpupgrade"}:
        return None

    security = (params.get("security") or "none").lower()
    if security not in {"none", "tls", "reality"}:
        return None

    user: dict[str, object] = {
        "id": uuid,
        "encryption": params.get("encryption") or "none",
    }
    flow = params.get("flow", "").strip()
    if flow and network == "tcp" and security in {"tls", "reality"}:
        user["flow"] = flow

    stream: dict[str, object] = {
        "network": "xhttp" if network == "splithttp" else network,
        "security": security,
    }

    if security == "tls":
        tls_settings: dict[str, object] = {
            "allowInsecure": params.get("allowInsecure", "0").lower() in {"1", "true"},
        }
        sni = params.get("sni") or params.get("host") or host
        if sni:
            tls_settings["serverName"] = sni
        fp = params.get("fp", "").strip()
        if fp:
            tls_settings["fingerprint"] = fp
        alpn = params.get("alpn", "").strip()
        if alpn:
            tls_settings["alpn"] = [x.strip() for x in alpn.split(",") if x.strip()]
        stream["tlsSettings"] = tls_settings
    elif security == "reality":
        pbk = params.get("pbk", "").strip()
        if not pbk:
            return None
        reality_settings: dict[str, object] = {
            "publicKey": pbk,
            "shortId": params.get("sid", "").strip(),
            "fingerprint": params.get("fp", "").strip() or "chrome",
            "serverName": params.get("sni", "").strip() or host,
        }
        spx = params.get("spx", "").strip()
        if spx:
            reality_settings["spiderX"] = spx
        stream["realitySettings"] = reality_settings

    if network == "ws":
        ws_settings: dict[str, object] = {"path": params.get("path") or "/"}
        ws_host = params.get("host", "").strip()
        if ws_host:
            ws_settings["host"] = ws_host
        stream["wsSettings"] = ws_settings
    elif network == "grpc":
        grpc_settings: dict[str, object] = {
            "serviceName": params.get("serviceName", "").strip(),
        }
        if params.get("mode", "").strip().lower() == "multi":
            grpc_settings["multiMode"] = True
        stream["grpcSettings"] = grpc_settings
    elif network in {"xhttp", "splithttp"}:
        xhttp_settings: dict[str, object] = {
            "path": params.get("path") or "/",
        }
        xh_host = params.get("host", "").strip()
        if xh_host:
            xhttp_settings["host"] = xh_host
        mode = params.get("mode", "").strip()
        if mode:
            xhttp_settings["mode"] = mode
        stream["xhttpSettings"] = xhttp_settings
    elif network == "httpupgrade":
        hu_settings: dict[str, object] = {
            "path": params.get("path") or "/",
        }
        hu_host = params.get("host", "").strip()
        if hu_host:
            hu_settings["host"] = hu_host
        stream["httpupgradeSettings"] = hu_settings

    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": host.strip("[]"),
                    "port": port,
                    "users": [user],
                }
            ]
        },
        "streamSettings": stream,
    }


def _find_free_ports(count: int) -> list[int]:
    sockets: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
    finally:
        for s in sockets:
            s.close()
    return ports


def _http_probe_via_proxy(port: int, url: str, timeout: float) -> tuple[bool, float | None, str]:
    proxy_url = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    start = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status in (200, 204):
                ms = (time.perf_counter() - start) * 1000.0
                return True, round(ms, 1), ""
            return False, None, f"HTTP {status}"
    except Exception as exc:
        return False, None, f"{type(exc).__name__}: {str(exc)[:80]}"


def _wait_for_port(port: int, proc: subprocess.Popen, timeout: float = 3.0) -> bool:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _run_xray_batch(
    xray_bin: str,
    batch: list[tuple[str, dict]],
    base_port: int,
    timeout: float,
    rounds: int,
    round_delay: float,
    diag: dict,
) -> dict[str, list[float]]:
    """Start one Xray-core process for a batch of outbounds and run multi-round HTTP-over-VLESS checks."""
    samples: dict[str, list[float]] = {uri: [] for uri, _ in batch}
    if not batch:
        return samples

    ports = [base_port + i for i in range(len(batch))]
    inbounds = []
    outbounds = []
    rules = []
    port_by_uri: dict[str, int] = {}

    for idx, ((uri, outbound), port) in enumerate(zip(batch, ports)):
        in_tag = f"in_{idx}"
        out_tag = outbound["tag"]
        inbounds.append(
            {
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "http",
            }
        )
        outbounds.append(outbound)
        rules.append(
            {
                "type": "field",
                "inboundTag": [in_tag],
                "outboundTag": out_tag,
            }
        )
        port_by_uri[uri] = port

    config = {
        "log": {"loglevel": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
        json.dump(config, tmp)
        cfg_path = tmp.name

    proc: subprocess.Popen | None = None
    try:
        proc = subprocess.Popen(
            [xray_bin, "run", "-c", cfg_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if not _wait_for_port(ports[0], proc, timeout=3.0):
            err_msg = ""
            if proc.poll() is None:
                proc.terminate()
                try:
                    out_bytes, _ = proc.communicate(timeout=2)
                    err_msg = out_bytes.decode("utf-8", errors="replace").strip()[-300:]
                except Exception:
                    proc.kill()
            else:
                out_bytes, _ = proc.communicate(timeout=2)
                err_msg = out_bytes.decode("utf-8", errors="replace").strip()[-300:]
            if err_msg and len(diag["xray_start_errors"]) < 5:
                diag["xray_start_errors"].append(err_msg)
            if len(batch) > 1:
                mid = len(batch) // 2
                left = _run_xray_batch(xray_bin, batch[:mid], base_port, timeout, rounds, round_delay, diag)
                right = _run_xray_batch(xray_bin, batch[mid:], base_port + mid, timeout, rounds, round_delay, diag)
                samples.update(left)
                samples.update(right)
            return samples

        diag["batches_started"] += 1
        active = [uri for uri, _ in batch]
        for round_idx in range(max(1, rounds)):
            if not active:
                break
            if round_idx > 0 and round_delay > 0:
                time.sleep(round_delay)
            test_url = XRAY_TEST_URLS[round_idx % len(XRAY_TEST_URLS)]
            next_active: list[str] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(active)) as pool:
                futures = {
                    pool.submit(_http_probe_via_proxy, port_by_uri[uri], test_url, timeout): uri
                    for uri in active
                }
                for future in concurrent.futures.as_completed(futures):
                    uri = futures[future]
                    ok, latency, err = future.result()
                    if ok and latency is not None:
                        samples[uri].append(latency)
                        next_active.append(uri)
                    elif err and len(diag["sample_probe_errors"]) < 5:
                        diag["sample_probe_errors"].append(err)
            if round_idx == 0:
                active = next_active
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            os.unlink(cfg_path)
        except OSError:
            pass

    return samples


def probe_candidates_xray(
    xray_bin: str,
    candidates: list[str],
    timeout: float,
    batch_size: int,
    rounds: int,
    round_delay: float,
) -> tuple[dict[str, list[float]], dict]:
    """Pre-filter by fast TCP connect, then run real end-to-end HTTP tests through Xray-core in parallel batches."""
    diag: dict = {"tcp_alive": 0, "convertible": 0, "batches_started": 0, "xray_start_errors": [], "sample_probe_errors": []}
    samples: dict[str, list[float]] = {uri: [] for uri in candidates}
    if not candidates:
        return samples, diag

    # Fast 1-round TCP pre-filter removes dead IPs before spawning Xray batches.
    tcp_alive: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(50, len(candidates))) as pool:
        futures = {pool.submit(probe_once_tcp, u, min(2.0, timeout), False): u for u in candidates}
        for future in concurrent.futures.as_completed(futures):
            ok, _ = future.result()
            if ok:
                tcp_alive.append(futures[future])
    diag["tcp_alive"] = len(tcp_alive)

    convertible: list[tuple[str, dict]] = []
    for idx, uri in enumerate(tcp_alive):
        outbound = vless_to_xray_outbound(uri, tag=f"node_{idx}")
        if outbound is not None:
            convertible.append((uri, outbound))
    diag["convertible"] = len(convertible)

    if not convertible:
        return samples, diag

    step = max(1, batch_size)
    chunks = [convertible[offset : offset + step] for offset in range(0, len(convertible), step)]
    # Assign strictly non-overlapping port ranges (25000 + batch_idx * (step + 5)) to each batch.
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(chunks))) as pool:
        batch_futures = [
            pool.submit(_run_xray_batch, xray_bin, chunk, 25000 + i * (step + 5), timeout, rounds, round_delay, diag)
            for i, chunk in enumerate(chunks)
        ]
        for future in concurrent.futures.as_completed(batch_futures):
            samples.update(future.result())
    return samples, diag


def probe_once_tcp(uri: str, timeout: float, check_tls: bool = False) -> tuple[bool, float | None]:
    """Fallback TCP connect (and optional TLS handshake for security=tls)."""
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


def probe_candidates_tcp(
    candidates: list[str],
    timeout: float,
    workers: int,
    rounds: int,
    round_delay: float,
    check_tls: bool = False,
) -> dict[str, list[float]]:
    """Run multi-round TCP probes. Only nodes surviving Round 1 proceed to subsequent rounds."""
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
            futures = {pool.submit(probe_once_tcp, u, timeout, check_tls): u for u in active}
            for future in concurrent.futures.as_completed(futures):
                uri = futures[future]
                ok, latency = future.result()
                if ok and latency is not None:
                    samples[uri].append(latency)
                    next_active.append(uri)
        if round_idx == 0:
            active = next_active

    return samples


def load_history(path: Path = HISTORY_FILE) -> dict[str, dict]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if (
            isinstance(data, dict)
            and data.get("version") == HISTORY_VERSION
            and isinstance(data.get("nodes"), dict)
        ):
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
    security: str = "tls",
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
    drop_penalty = (rounds - ok_count) * 1000.0
    # Prefer VLESS+Reality (resilient against DPI/throttling) with a modest bonus.
    reality_bonus = 60.0 if security == "reality" else 0.0
    score = round(
        med + (1.5 * jitter) + ((1.0 - uptime_ratio) * 500.0) - (min(streak, 8) * 15.0) - reality_bonus + drop_penalty,
        1,
    )
    meta = {
        "security": security,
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


def select_diverse_top(
    ranked: list[tuple[int, float, str, dict]],
    max_nodes: int,
    max_per_host: int = 1,
) -> list[tuple[int, float, str, dict]]:
    """Select top nodes while limiting duplicates from the same server IP/host."""
    selected: list[tuple[int, float, str, dict]] = []
    overflow: list[tuple[int, float, str, dict]] = []
    host_counts: dict[str, int] = {}

    for item in ranked:
        uri = item[2]
        host = (urllib.parse.urlsplit(uri).hostname or "").lower()
        count = host_counts.get(host, 0)
        if count < max_per_host:
            host_counts[host] = count + 1
            selected.append(item)
            if len(selected) >= max_nodes:
                return selected
        else:
            overflow.append(item)

    for item in overflow:
        if len(selected) >= max_nodes:
            break
        selected.append(item)
    return selected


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
    parser.add_argument("--xray-bin", type=str, default="", help="path to xray binary for real end-to-end tunnel tests")
    parser.add_argument("--no-tcp-check", action="store_true", help="skip reachability checks")
    parser.add_argument("--check-tls", action="store_true", help="perform TLS handshake check in TCP fallback mode")
    parser.add_argument("--include-workers", action="store_true", help="include free *.workers.dev / *.pages.dev nodes")
    parser.add_argument("--timeout", type=float, default=5.0, help="network timeout per probe in seconds")
    parser.add_argument("--rounds", type=int, default=3, help="number of probe rounds to measure stability")
    parser.add_argument("--round-delay", type=float, default=1.5, help="delay in seconds between probe rounds")
    parser.add_argument("--workers", type=int, default=30, help="parallel probe workers / Xray batch size")
    parser.add_argument("--max-candidates", type=int, default=1000, help="maximum unique candidates to probe")
    parser.add_argument("--max-nodes", type=int, default=20, help="maximum published nodes")
    parser.add_argument("--max-per-host", type=int, default=1, help="maximum published nodes sharing the same host")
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

    filtered = unique
    workers_filtered = 0
    if not args.include_workers:
        filtered = [u for u in unique if not is_free_worker_node(u) and node_security(u) != "none"]
        workers_filtered = len(unique) - len(filtered)
        if not filtered:
            filtered = unique
            workers_filtered = 0

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat(timespec="seconds")
    candidates = filtered[: max(1, args.max_candidates)]
    rounds = max(1, args.rounds)

    ranked: list[tuple[int, float, str, dict]] = []
    probe_fallback = False
    stable_zero_drop_count = 0
    probe_mode = "skipped"

    xray_diag: dict | None = None
    if args.no_tcp_check:
        for uri in candidates[: max(1, args.max_nodes)]:
            ranked.append((0, 0.0, uri, {"security": node_security(uri), "median_ms": None, "jitter_ms": None, "probe_ok": "skipped"}))
    else:
        if args.xray_bin:
            probe_mode = "xray-e2e"
            samples, xray_diag = probe_candidates_xray(
                args.xray_bin,
                candidates,
                timeout=args.timeout,
                batch_size=args.workers,
                rounds=rounds,
                round_delay=args.round_delay,
            )
        else:
            probe_mode = "tcp"
            samples = probe_candidates_tcp(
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
            tier, score, meta = stability_score(
                latencies,
                rounds=rounds,
                hist=updated_history.get(node_hash(uri)),
                security=node_security(uri),
            )
            if tier == 0:
                stable_zero_drop_count += 1
            ranked.append((tier, score, uri, meta))

        if not ranked:
            probe_fallback = True
            for uri in candidates[: max(1, args.max_nodes)]:
                ranked.append((2, 10**9, uri, {"security": node_security(uri), "median_ms": None, "jitter_ms": None, "probe_ok": f"0/{rounds}"}))
        else:
            ranked.sort(key=lambda item: (item[0], item[1]))
            OUT.mkdir(parents=True, exist_ok=True)
            HISTORY_FILE.write_text(
                json.dumps(
                    {"version": HISTORY_VERSION, "updated_at_utc": now_iso, "nodes": updated_history},
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

    selected = select_diverse_top(ranked, max_nodes=max(1, args.max_nodes), max_per_host=max(1, args.max_per_host))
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
        "probe_mode": probe_mode,
        "sources_configured": len(source_urls),
        "sources_succeeded": sum(1 for x in source_stats if x["error"] is None),
        "collected_valid_total": len(all_links),
        "duplicates_removed": duplicates_removed,
        "collected_valid_unique": len(unique),
        "free_workers_filtered": workers_filtered,
        "probed_candidates": len(candidates),
        "probe_rounds": rounds if not args.no_tcp_check else 0,
        "stable_zero_drop_nodes": stable_zero_drop_count,
        "published": len(uris),
        "probe_fallback_used": probe_fallback,
        "min_median_ms": min(medians) if medians else None,
        "avg_median_ms": round(sum(medians) / len(medians), 1) if medians else None,
        "avg_jitter_ms": round(sum(jitters) / len(jitters), 1) if jitters else None,
        "xray_diag": xray_diag,
        "sources": source_stats,
        "nodes": [
            {"index": i + 1, **meta}
            for i, (_, _, _, meta) in enumerate(selected)
        ],
    }
    (OUT / "status.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"[DONE] mode={probe_mode} total={len(all_links)} unique={len(unique)} filtered={workers_filtered} "
        f"zero_drop={stable_zero_drop_count} published={len(uris)} avg_ms={report['avg_median_ms']} avg_jitter={report['avg_jitter_ms']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
