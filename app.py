# app.py
import os
import re
import json
import time
import random
import threading
import concurrent.futures
import requests
import urllib3
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
from flask import Flask, request, jsonify
from threading import Lock

# Silence SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# ==================== CONFIG ====================
VALIDITY_DAYS = 30
DAILY_LIMIT = 480
PROXY_REFRESH_INTERVAL = 300
PROXY_VALIDATE_TIMEOUT = 3
PROXY_VALIDATE_WORKERS = 60
PROXY_MAX_POOL = 400
FETCH_TIMEOUT = 8
CACHE_TTL = 60

TG_NUM_API = "https://tg-num-api.noobster11001.workers.dev/v1/lookup"
DEEP_API   = "https://deep-osint-api.noobster11001.workers.dev/v1/lookup"

KEYS_DB = {}
RATE_DB = {}
QUERY_CACHE = {}

PROXY_STATE = {
    "live": [],
    "dead": set(),
    "last_fetch": 0,
    "index": 0,
    "refreshing": False,
}
LOCK = Lock()


# ==================== GLOBAL SESSION (connection pooling) ====================
SESSION = requests.Session()
_adapter = requests.adapters.HTTPAdapter(
    pool_connections=50,
    pool_maxsize=100,
    max_retries=0,
)
SESSION.mount("http://", _adapter)
SESSION.mount("https://", _adapter)


# ==================== PROXY SOURCES ====================
PROXY_URLS = [
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
    "https://api.proxyscrape.com/v4/free-proxy-list/get?request=displayproxies&protocol=http&timeout=10000",
    "https://api.proxyscrape.com/?request=displayproxies&proxytype=http",
    "https://www.proxy-list.download/api/v1/get?type=http",
    "http://pubproxy.com/api/proxy?limit=50&format=txt&http=true",
    "https://api.proxifly.dev/proxy?protocol=http&limit=50",
    "https://api.getproxylist.com/proxy?protocol=http",
    "https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/http.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
    "https://raw.githubusercontent.com/opsxcq/proxy-list/master/list.txt",
    "https://raw.githubusercontent.com/almighty-uncle/Proxy-List/main/HTTP.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://free-proxy-list.net/",
    "https://www.sslproxies.org/",
    "https://www.us-proxy.org/",
    "https://www.socks-proxy.net/",
    "https://www.proxy-list.org/download.php?list=proxy",
    "https://spys.one/en/free-proxy-list/",
]

IP_PORT_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}:\d+\b')
STRICT_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+$')


# ==================== CACHE ====================
def _cache_get(key):
    rec = QUERY_CACHE.get(key)
    if rec and time.time() - rec[0] < CACHE_TTL:
        return rec[1]
    return None


def _cache_set(key, data):
    QUERY_CACHE[key] = (time.time(), data)
    if len(QUERY_CACHE) > 500:
        oldest = sorted(QUERY_CACHE.items(), key=lambda x: x[1][0])[:100]
        for k, _ in oldest:
            QUERY_CACHE.pop(k, None)


# ==================== PROXY FETCH ====================
def _fetch_one_url(url):
    out = []
    try:
        r = SESSION.get(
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

        if "<html" in low or "<body" in low:
            out.extend(IP_PORT_RE.findall(text))
            return out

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

        for line in text.splitlines():
            line = line.strip()
            if line and ":" in line:
                out.append(line)
        return out

    except Exception:
        return out


def fetch_live_proxies():
    collected = []
    with ThreadPoolExecutor(max_workers=len(PROXY_URLS)) as ex:
        futures = {ex.submit(_fetch_one_url, u): u for u in PROXY_URLS}
        for f in as_completed(futures):
            try:
                collected.extend(f.result())
            except Exception:
                pass

    seen = set()
    cleaned = []
    for p in collected:
        p = p.strip()
        if STRICT_RE.match(p) and p not in seen:
            seen.add(p)
            cleaned.append(p)
    return cleaned


def _test_proxy(proxy_str):
    try:
        r = SESSION.get(
            "http://httpbin.org/ip",
            proxies={"http": f"http://{proxy_str}", "https": f"http://{proxy_str}"},
            timeout=PROXY_VALIDATE_TIMEOUT,
            headers={"User-Agent": "Mozilla/5.0"},
            verify=False,
        )
        return r.status_code == 200
    except Exception:
        return False


def refresh_proxies_if_needed(force=False):
    with LOCK:
        if PROXY_STATE["refreshing"]:
            return
        age = time.time() - PROXY_STATE["last_fetch"]
        if not force and age < PROXY_REFRESH_INTERVAL and PROXY_STATE["live"]:
            return
        PROXY_STATE["refreshing"] = True

    try:
        print("[PROXY] Fetching live proxy list...", flush=True)
        raw = fetch_live_proxies()
        print(f"[PROXY] Scraped {len(raw)} raw proxies, validating...", flush=True)

        random.shuffle(raw)
        raw = raw[: PROXY_MAX_POOL * 3]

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

        print(f"[PROXY] Live proxies ready: {len(live)}", flush=True)

    except Exception as e:
        print(f"[PROXY] refresh error: {e}", flush=True)
    finally:
        with LOCK:
            PROXY_STATE["refreshing"] = False


def get_next_proxy():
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
        PROXY_STATE["dead"].clear()
        return live[0]


def mark_proxy_dead(proxy_str):
    with LOCK:
        PROXY_STATE["dead"].add(proxy_str)


# ==================== FAST FETCH (direct-first + race) ====================
def _single_fetch(target_url, proxy_str, timeout=FETCH_TIMEOUT):
    proxy_dict = None
    if proxy_str:
        proxy_dict = {"http": f"http://{proxy_str}", "https": f"http://{proxy_str}"}
    r = SESSION.get(
        target_url,
        proxies=proxy_dict,
        timeout=timeout,
        headers={"User-Agent": "Mozilla/5.0 OSINT-Client"},
        verify=False,
    )
    if r.status_code >= 400:
        raise requests.HTTPError(f"HTTP {r.status_code}")
    try:
        return r.json()
    except ValueError:
        return {"raw": r.text[:2000]}


def fetch_with_proxy_rotation(target_url, max_attempts=25):
    # ---------- STEP 1: DIRECT (fast path) ----------
    try:
        data = _single_fetch(target_url, None, timeout=FETCH_TIMEOUT)
        return {"data": data, "proxy_used": "direct", "attempts": 1}
    except Exception as e:
        print(f"[FETCH] Direct failed ({e}), racing proxies...", flush=True)

    # ---------- STEP 2: RACE 3 PROXIES IN PARALLEL ----------
    with LOCK:
        live_snapshot = list(PROXY_STATE["live"])
        alive = [p for p in live_snapshot if p not in PROXY_STATE["dead"]]

    if not alive:
        if live_snapshot:
            with LOCK:
                PROXY_STATE["dead"].clear()
            alive = live_snapshot
        else:
            if not PROXY_STATE["refreshing"]:
                threading.Thread(
                    target=refresh_proxies_if_needed, args=(True,), daemon=True
                ).start()
            raise RuntimeError("Direct failed & no proxies in pool")

    random.shuffle(alive)
    race_proxies = alive[:3]

    attempts = 1
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(race_proxies)) as ex:
        futures = {
            ex.submit(_single_fetch, target_url, p, FETCH_TIMEOUT): p for p in race_proxies
        }
        for f in concurrent.futures.as_completed(futures):
            attempts += 1
            p = futures[f]
            try:
                data = f.result()
                for other in futures:
                    if other is not f:
                        other.cancel()
                return {"data": data, "proxy_used": p, "attempts": attempts}
            except Exception as e:
                mark_proxy_dead(p)
                print(f"[FETCH] Proxy {p} failed: {e}", flush=True)

    raise RuntimeError(f"All {len(race_proxies)} proxy attempts failed")


# ==================== AUTH / RATE ====================
def validate_key(api_key):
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


def rate_check_and_inc(api_key, ip):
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
        "service": "OSINT API Gateway (Render, fast proxies)",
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
            "refreshing": PROXY_STATE["refreshing"],
        },
        "cache_entries": len(QUERY_CACHE),
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "proxies_live": len(PROXY_STATE["live"]),
        "proxies_refreshing": PROXY_STATE["refreshing"],
    }), 200


@app.route("/v1/lookup", methods=["GET"])
def lookup():
    start_time = time.time()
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

        if not PROXY_STATE["live"] and not PROXY_STATE["refreshing"]:
            threading.Thread(
                target=refresh_proxies_if_needed, args=(True,), daemon=True
            ).start()

        userid = request.args.get("userid")
        username = request.args.get("username")
        query = request.args.get("query")

        if userid:
            api_type = "tg_userid_to_num"
            cache_key = f"uid:{userid}"
            target = f"{TG_NUM_API}?key=1month&userid={requests.utils.quote(userid)}"
        elif username:
            api_type = "tg_username_to_num"
            cache_key = f"uname:{username}"
            target = f"{TG_NUM_API}?key=1month&username={requests.utils.quote(username)}"
        elif query:
            q = query.strip()
            if q.isdigit() and len(q) == 10:
                q = "91" + q
            api_type = "deep_osint"
            cache_key = f"deep:{q}"
            target = f"{DEEP_API}?key=1month&query={requests.utils.quote(q)}"
        else:
            return jsonify({"status": False, "error": "Missing param: userid / username / query"}), 400

        # ---- CACHE HIT ----
        cached = _cache_get(cache_key)
        if cached is not None:
            return jsonify({
                "status": True,
                "api_type": api_type,
                "client_ip": ip,
                "requests_today": used,
                "requests_left": limit - used,
                "cached": True,
                "response_time_sec": round(time.time() - start_time, 3),
                "data": cached,
            })

        # ---- FETCH ----
        result = fetch_with_proxy_rotation(target)
        _cache_set(cache_key, result["data"])

        return jsonify({
            "status": True,
            "api_type": api_type,
            "client_ip": ip,
            "requests_today": used,
            "requests_left": limit - used,
            "cached": False,
            "proxy_used": result["proxy_used"],
            "proxy_attempts": result["attempts"],
            "response_time_sec": round(time.time() - start_time, 3),
            "data": result["data"],
        })

    except Exception as e:
        return jsonify({
            "status": False,
            "error": str(e),
            "response_time_sec": round(time.time() - start_time, 3),
        }), 500


@app.route("/admin/refresh_proxies", methods=["POST"])
def admin_refresh_proxies():
    token = request.headers.get("X-Admin-Token", "")
    if token != os.environ.get("ADMIN_TOKEN", ""):
        return jsonify({"status": False, "error": "forbidden"}), 403
    threading.Thread(target=refresh_proxies_if_needed, args=(True,), daemon=True).start()
    return jsonify({"status": True, "message": "refresh started"})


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
            "refreshing": PROXY_STATE["refreshing"],
            "keys": len(KEYS_DB),
            "rate_entries": len(RATE_DB),
            "cache_entries": len(QUERY_CACHE),
        })


# ==================== BACKGROUND REFRESHER ====================
def _bg_proxy_refresher():
    time.sleep(5)
    while True:
        try:
            refresh_proxies_if_needed()
        except Exception as e:
            print(f"[BG] refresh error: {e}", flush=True)
        time.sleep(300)


if os.environ.get("RUN_BG_REFRESH", "1") == "1":
    threading.Thread(target=_bg_proxy_refresher, daemon=True).start()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port, threaded=True)
