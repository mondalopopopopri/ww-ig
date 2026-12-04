# app.py
import os
import re
import json
import time
import random
import requests
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
from flask import Flask, request, jsonify
from threading import Lock

app = Flask(__name__)

# ==================== CONFIG ====================
VALIDITY_DAYS = 30
DAILY_LIMIT = 480
PROXY_REFRESH_INTERVAL = 600      # refresh proxy list every 10 min
PROXY_VALIDATE_TIMEOUT = 5        # seconds to test a proxy
PROXY_VALIDATE_WORKERS = 40       # parallel test threads
PROXY_MAX_POOL = 400              # keep max live proxies
PROXY_DEAD_RETRY = 120            # re-check dead proxies after 2 min

TG_NUM_API = "https://tg-num-api.noobster11001.workers.dev/v1/lookup"
DEEP_API   = "https://deep-osint-api.noobster11001.workers.dev/v1/lookup"

KEYS_DB = {}
RATE_DB = {}

PROXY_STATE = {
    "live": [],           # validated working proxies (ip:port)
    "dead": set(),        # failed proxies
    "last_fetch": 0,
    "index": 0,
    "refreshing": False,
}
LOCK = Lock()


# ==================== PROXY SOURCES ====================
PROXY_URLS = [
    # APIs (TXT)
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
    "https://api.proxyscrape.com/v4/free-proxy-list/get?request=displayproxies&protocol=http&timeout=10000",
    "https://api.proxyscrape.com/?request=displayproxies&proxytype=http",
    "https://www.proxy-list.download/api/v1/get?type=http",
    "http://pubproxy.com/api/proxy?limit=50&format=txt&http=true",

    # APIs (JSON)
    "https://api.proxifly.dev/proxy?protocol=http&limit=50",
    "https://api.getproxylist.com/proxy?protocol=http",

    # GitHub raw
    "https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/http.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
    "https://raw.githubusercontent.com/opsxcq/proxy-list/master/list.txt",
    "https://raw.githubusercontent.com/almighty-uncle/Proxy-List/main/HTTP.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",

    # HTML pages
    "https://free-proxy-list.net/",
    "https://www.sslproxies.org/",
    "https://www.us-proxy.org/",
    "https://www.socks-proxy.net/",
    "https://www.proxy-list.org/download.php?list=proxy",
    "https://spys.one/en/free-proxy-list/",
]

IP_PORT_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}:\d+\b')
STRICT_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+$')


# ==================== PROXY FETCH (port of PHP code) ====================
def _fetch_one_url(url: str):
    """Fetch single URL and extract proxy strings."""
    out = []
    try:
        r = requests.get(
            url,
            timeout=6,
            verify=False,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
        )
        if r.status_code != 200 or not r.text:
            return out

        text = r.text
        low = text.lower()

        # HTML page → regex extract
        if "<html" in low or "<body" in low:
            out.extend(IP_PORT_RE.findall(text))
            return out

        # Try JSON
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                if "proxy" in data and isinstance(data["proxy"], str):
                    out.append(data["proxy"])
                if "data" in data and isinstance(data["data"], list):
                    for it in data["data"]:
                        if isinstance(it, dict) and "ip" in it and "port" in it:
                            out.append(f"{it['ip']}:{it['port']}")
                if "proxies" in data and isinstance(data["proxies"], list):
                    for p in data["proxies"]:
                        if isinstance(p, str):
                            out.append(p)
                        elif isinstance(p, dict) and "ip" in p and "port" in p:
                            out.append(f"{p['ip']}:{p['port']}")
            elif isinstance(data, list):
                for it in data:
                    if isinstance(it, str):
                        out.append(it)
                    elif isinstance(it, dict) and "ip" in it and "port" in it:
                        out.append(f"{it['ip']}:{it['port']}")
            return out
        except (ValueError, TypeError):
            pass

        # Plain text → line by line
        for line in text.splitlines():
            line = line.strip()
            if line and ":" in line:
                out.append(line)
        return out

    except Exception:
        return out


def fetch_live_proxies():
    """Parallel fetch all URLs, dedupe, validate format."""
    collected = []
    with ThreadPoolExecutor(max_workers=len(PROXY_URLS)) as ex:
        futures = {ex.submit(_fetch_one_url, u): u for u in PROXY_URLS}
        for f in as_completed(futures):
            try:
                collected.extend(f.result())
            except Exception:
                pass

    # Strict validate + dedupe
    seen = set()
    cleaned = []
    for p in collected:
        p = p.strip()
        if STRICT_RE.match(p) and p not in seen:
            seen.add(p)
            cleaned.append(p)
    return cleaned


def _test_proxy(proxy_str: str) -> bool:
    """Quick test: can this proxy reach the deep API host?"""
    try:
        r = requests.get(
            "http://httpbin.org/ip",
            proxies={"http": f"http://{proxy_str}", "https": f"http://{proxy_str}"},
            timeout=PROXY_VALIDATE_TIMEOUT,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        return r.status_code == 200
    except Exception:
        return False


def refresh_proxies_if_needed(force=False):
    """Fetch + validate proxy list if stale (or force)."""
    with LOCK:
        if PROXY_STATE["refreshing"]:
            return
        age = time.time() - PROXY_STATE["last_fetch"]
        if not force and age < PROXY_REFRESH_INTERVAL and PROXY_STATE["live"]:
            return
        PROXY_STATE["refreshing"] = True

    try:
        print("[PROXY] Fetching live proxy list...")
        raw = fetch_live_proxies()
        print(f"[PROXY] Scraped {len(raw)} raw proxies, validating...")

        # Shuffle to avoid always testing the same ones
        random.shuffle(raw)
        raw = raw[: PROXY_MAX_POOL * 3]  # test a slice

        live = []
        with ThreadPoolExecutor(max_workers=PROXY_VALIDATE_WORKERS) as ex:
            futures = {ex.submit(_test_proxy, p): p for p in raw}
            for f in as_completed(futures):
                p = futures[f]
                try:
                    if f.result():
                        live.append(p)
                        if len(live) >= PROXY_MAX_POOL:
                            break
                except Exception:
                    pass

        with LOCK:
            if live:
                PROXY_STATE["live"] = live
                PROXY_STATE["dead"].clear()
                PROXY_STATE["index"] = 0
            PROXY_STATE["last_fetch"] = time.time()

        print(f"[PROXY] Live proxies ready: {len(live)}")

    finally:
        with LOCK:
            PROXY_STATE["refreshing"] = False


# ==================== PROXY PICK / ROTATE ====================
def get_next_proxy():
    """Round-robin over live proxies. Returns proxy_str or None."""
    with LOCK:
        live = PROXY_STATE["live"]
        if not live:
            return None
        n = len(live)
        for _ in range(n):
            idx = PROXY_STATE["index"] % n
            PROXY_STATE["index"] = (PROXY_STATE["index"] + 1) % n
            p = live[idx]
            if p not in PROXY_STATE["dead"]:
                return p
        # All dead → clear and retry
        PROXY_STATE["dead"].clear()
        return live[0]


def mark_proxy_dead(proxy_str: str):
    with LOCK:
        PROXY_STATE["dead"].add(proxy_str)


# ==================== FETCH WITH AUTO-REFRESH ====================
def fetch_with_proxy_rotation(target_url: str, max_attempts: int = 25):
    """
    Try live proxies one-by-one. On fail → mark dead, pick NEW proxy (auto-refresh).
    If pool exhausted → refresh proxy list from sources → retry.
    If still nothing → direct fetch fallback.
    """
    attempts = 0
    tried = set()

    while attempts < max_attempts:
        proxy = get_next_proxy()

        # No live proxies → fetch fresh pool
        if not proxy:
            print("[PROXY] Pool empty, forcing refresh...")
            refresh_proxies_if_needed(force=True)
            proxy = get_next_proxy()
            if not proxy:
                break

        if proxy in tried:
            # All unique proxies already tried
            refresh_proxies_if_needed(force=True)
            tried.clear()

        tried.add(proxy)
        attempts += 1

        proxy_dict = {"http": f"http://{proxy}", "https": f"http://{proxy}"}
        try:
            r = requests.get(
                target_url,
                proxies=proxy_dict,
                timeout=15,
                headers={"User-Agent": "Mozilla/5.0 OSINT-Client"},
            )
            if r.status_code >= 400:
                raise requests.HTTPError(f"HTTP {r.status_code}")

            try:
                data = r.json()
            except ValueError:
                data = {"raw": r.text[:2000]}

            return {"data": data, "proxy_used": proxy, "attempts": attempts}

        except Exception as e:
            mark_proxy_dead(proxy)
            print(f"[PROXY] ✗ {proxy} → {e}")
            continue

    # Fallback: direct fetch
    print("[PROXY] All proxies failed → direct fallback")
    try:
        r = requests.get(target_url, timeout=20,
                         headers={"User-Agent": "Mozilla/5.0 OSINT-Client"})
        try:
            data = r.json()
        except ValueError:
            data = {"raw": r.text[:2000]}
        return {"data": data, "proxy_used": "direct_fallback", "attempts": attempts}
    except Exception as e:
        raise RuntimeError(f"All proxies failed & direct fetch failed: {e}")


# ==================== AUTH / RATE ====================
def validate_key(api_key: str):
    with LOCK:
        rec = KEYS_DB.get(api_key)
        if not rec:
            now = time.time()
            rec = {
                "created_at": now,
                "expires_at": now + VALIDITY_DAYS * 86400,
                "active": True,
            }
            KEYS_DB[api_key] = rec
        if not rec.get("active"):
            return False, "API key disabled"
        if time.time() > rec["expires_at"]:
            return False, "API key expired (30 days limit)"
        return True, "ok"


def rate_check_and_inc(api_key: str, ip: str):
    key = f"{api_key}:{ip}:{datetime.utcnow().strftime('%Y-%m-%d')}"
    with LOCK:
        used = RATE_DB.get(key, 0)
        if used >= DAILY_LIMIT:
            tomorrow = (datetime.utcnow() + timedelta(days=1)).replace(
                hour=0, minute=0, second=0, microsecond=0)
            return False, used, DAILY_LIMIT, tomorrow.isoformat() + "Z"
        RATE_DB[key] = used + 1
        return True, used + 1, DAILY_LIMIT, None


def get_client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "unknown"


# ==================== ROUTES ====================
@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": True,
        "service": "OSINT API Gateway (Render, live proxies)",
        "usage": {
            "tg_userid":   "/v1/lookup?key=KEY&userid=123456789",
            "tg_username": "/v1/lookup?key=KEY&username=@username",
            "deep_osint":  "/v1/lookup?key=KEY&query=919876543210",
            "note": "10-digit number → auto 91 prefix",
        },
        "limits": {
            "validity_days": VALIDITY_DAYS,
            "daily_limit_per_ip": DAILY_LIMIT,
        },
        "proxies": {
            "live": len(PROXY_STATE["live"]),
            "dead": len(PROXY_STATE["dead"]),
        },
    })


@app.route("/v1/lookup", methods=["GET"])
def lookup():
    try:
        api_key = request.args.get("key")
        if not api_key:
            return jsonify({"status": False, "error": "Missing key"}), 401

        ok, reason = validate_key(api_key)
        if not ok:
            return jsonify({"status": False, "error": reason}), 403

        ip = get_client_ip()
        allowed, used, limit, reset_at = rate_check_and_inc(api_key, ip)
        if not allowed:
            return jsonify({
                "status": False,
                "error": f"Daily limit reached ({limit}/IP)",
                "reset_at": reset_at,
            }), 429

        # Lazy proxy refresh (won't block unless empty)
        refresh_proxies_if_needed()

        # Route
        userid = request.args.get("userid")
        username = request.args.get("username")
        query = request.args.get("query")

        if userid:
            api_type = "tg_userid_to_num"
            target = f"{TG_NUM_API}?key=1month&userid={requests.utils.quote(userid)}"
        elif username:
            api_type = "tg_username_to_num"
            target = f"{TG_NUM_API}?key=1month&username={requests.utils.quote(username)}"
        elif query:
            q = query.strip()
            if q.isdigit() and len(q) == 10:
                q = "91" + q
            api_type = "deep_osint"
            target = f"{DEEP_API}?key=1month&query={requests.utils.quote(q)}"
        else:
            return jsonify({"status": False, "error": "Missing param: userid / username / query"}), 400

        result = fetch_with_proxy_rotation(target)

        return jsonify({
            "status": True,
            "api_type": api_type,
            "client_ip": ip,
            "requests_today": used,
            "requests_left": limit - used,
            "proxy_used": result["proxy_used"],
            "proxy_attempts": result["attempts"],
            "data": result["data"],
        })

    except Exception as e:
        return jsonify({"status": False, "error": str(e)}), 500


@app.route("/admin/refresh_proxies", methods=["POST"])
def admin_refresh_proxies():
    token = request.headers.get("X-Admin-Token", "")
    if token != os.environ.get("ADMIN_TOKEN", ""):
        return jsonify({"status": False, "error": "forbidden"}), 403
    refresh_proxies_if_needed(force=True)
    return jsonify({
        "status": True,
        "live": len(PROXY_STATE["live"]),
        "dead": len(PROXY_STATE["dead"]),
    })


@app.route("/admin/stats", methods=["GET"])
def admin_stats():
    token = request.headers.get("X-Admin-Token", "")
    if token != os.environ.get("ADMIN_TOKEN", ""):
        return jsonify({"status": False, "error": "forbidden"}), 403
    with LOCK:
        return jsonify({
            "status": True,
            "proxies_live": len(PROXY_STATE["live"]),
            "proxies_dead": list(PROXY_STATE["dead"])[:50],
            "proxy_index": PROXY_STATE["index"],
            "last_fetch": PROXY_STATE["last_fetch"],
            "keys": len(KEYS_DB),
            "rate_entries": len(RATE_DB),
        })


# ==================== BACKGROUND REFRESHER ====================
def _bg_proxy_refresher():
    """Daemon thread: periodically refresh proxy pool."""
    while True:
        try:
            refresh_proxies_if_needed()
        except Exception as e:
            print(f"[BG] refresh error: {e}")
        time.sleep(60)


# ==================== RUN ====================
# Bootstrap proxies once at import (so gunicorn workers have them)
try:
    refresh_proxies_if_needed(force=True)
except Exception as e:
    print(f"[BOOT] proxy bootstrap failed: {e}")

if os.environ.get("RUN_BG_REFRESH", "1") == "1":
    import threading
    threading.Thread(target=_bg_proxy_refresher, daemon=True).start()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
