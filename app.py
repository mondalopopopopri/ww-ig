# app.py
import os
import time
import random
import threading
import concurrent.futures
import requests
import urllib3
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from threading import Lock

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# ==================== CONFIG ====================
VALIDITY_DAYS = 30
DAILY_LIMIT = 480
FETCH_TIMEOUT = 12
CACHE_TTL = 60

TG_NUM_API = "https://tg-num-api.noobster11001.workers.dev/v1/lookup"
DEEP_API   = "https://deep-osint-api.noobster11001.workers.dev/v1/lookup"

# ==================== YOUR PROXIES (ONLY THESE) ====================
RAW_PROXIES = [
    "45.38.107.97:6014:ecjolicj:6iuywc43eqgl",
    "198.23.243.226:6361:ecjolicj:6iuywc43eqgl",
    "38.154.185.97:6370:ecjolicj:6iuywc43eqgl",
    "191.96.254.138:6185:ecjolicj:6iuywc43eqgl",
    "198.46.161.42:5092:ecjolicj:6iuywc43eqgl",
    "64.137.10.153:5803:ecjolicj:6iuywc43eqgl",
    "104.164.49.38:7693:ecjolicj:6iuywc43eqgl",
    "23.26.71.145:5628:ecjolicj:6iuywc43eqgl",
    "104.239.107.47:5699:ecjolicj:6iuywc43eqgl",
    "23.27.208.120:5830:ecjolicj:6iuywc43eqgl",
]


def _parse_proxy(raw):
    """ip:port:user:pass -> dict + url"""
    parts = raw.strip().split(":")
    if len(parts) != 4:
        return None
    ip, port, user, pwd = parts
    url = f"http://{user}:{pwd}@{ip}:{port}"
    return {"ip": ip, "port": port, "user": user, "pwd": pwd, "url": url}


PROXIES = []
for r in RAW_PROXIES:
    p = _parse_proxy(r)
    if p:
        PROXIES.append(p)

# Round-robin + dead tracking (hidden internally)
PROXY_STATE = {
    "index": 0,
    "dead": set(),
}
LOCK = Lock()


# ==================== GLOBAL SESSION ====================
SESSION = requests.Session()
_adapter = requests.adapters.HTTPAdapter(
    pool_connections=20,
    pool_maxsize=40,
    max_retries=0,
)
SESSION.mount("http://", _adapter)
SESSION.mount("https://", _adapter)


# ==================== CACHE ====================
QUERY_CACHE = {}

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


# ==================== PROXY PICK ====================
def get_next_proxy():
    with LOCK:
        n = len(PROXIES)
        if n == 0:
            return None
        for _ in range(n):
            idx = PROXY_STATE["index"] % n
            PROXY_STATE["index"] = (PROXY_STATE["index"] + 1) % n
            p = PROXIES[idx]
            if p["url"] not in PROXY_STATE["dead"]:
                return p
        # all dead -> reset
        PROXY_STATE["dead"].clear()
        return PROXIES[0] if PROXIES else None


def mark_dead(proxy):
    with LOCK:
        PROXY_STATE["dead"].add(proxy["url"])


# ==================== FETCH ====================
def _single_fetch(target_url, proxy_url, timeout=FETCH_TIMEOUT):
    proxies = None
    if proxy_url:
        proxies = {"http": proxy_url, "https": proxy_url}
    r = SESSION.get(
        target_url,
        proxies=proxies,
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


def fetch_with_rotation(target_url):
    """
    Fast race: pick 3 proxies, fire in parallel, first success wins.
    No proxy info leaked in the result.
    """
    n = len(PROXIES)
    if n == 0:
        # No proxies configured -> direct
        data = _single_fetch(target_url, None)
        return data

    # Pick 3 unique proxies (round-robin)
    picked = []
    for _ in range(min(3, n)):
        p = get_next_proxy()
        if p and p not in picked:
            picked.append(p)

    if not picked:
        data = _single_fetch(target_url, None)
        return data

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(picked)) as ex:
        futures = {
            ex.submit(_single_fetch, target_url, p["url"]): p for p in picked
        }
        last_err = None
        for f in concurrent.futures.as_completed(futures):
            p = futures[f]
            try:
                data = f.result()
                for other in futures:
                    if other is not f:
                        other.cancel()
                return data
            except Exception as e:
                mark_dead(p)
                last_err = e
                continue

    # All 3 failed -> try remaining proxies sequentially (fast)
    for _ in range(n):
        p = get_next_proxy()
        if not p:
            break
        try:
            return _single_fetch(target_url, p["url"], timeout=FETCH_TIMEOUT)
        except Exception as e:
            mark_dead(p)
            last_err = e
            continue

    # Last resort: direct
    try:
        return _single_fetch(target_url, None)
    except Exception as e:
        raise RuntimeError("Service temporarily unavailable") from e


# ==================== AUTH / RATE (SILENT) ====================
KEYS_DB = {}
RATE_DB = {}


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
            return False, "API key expired"
        return True, "ok"


def rate_check_and_inc(api_key, ip):
    key = f"{api_key}:{ip}:{datetime.utcnow().strftime('%Y-%m-%d')}"
    with LOCK:
        used = RATE_DB.get(key, 0)
        if used >= DAILY_LIMIT:
            return False
        RATE_DB[key] = used + 1
        return True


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
        "service": "OSINT API",
        "usage": {
            "tg_userid":   "/v1/lookup?key=KEY&userid=123456789",
            "tg_username": "/v1/lookup?key=KEY&username=@username",
            "deep_osint":  "/v1/lookup?key=KEY&query=919876543210",
            "note": "10-digit number → auto 91 prefix",
        },
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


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
        if not rate_check_and_inc(api_key, ip):
            return jsonify({"status": False, "error": "Limit reached"}), 429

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
            return jsonify({"status": False, "error": "Missing param"}), 400

        cached = _cache_get(cache_key)
        if cached is not None:
            return jsonify({
                "status": True,
                "api_type": api_type,
                "data": cached,
            })

        data = fetch_with_rotation(target)
        _cache_set(cache_key, data)

        return jsonify({
            "status": True,
            "api_type": api_type,
            "data": data,
        })

    except Exception as e:
        return jsonify({"status": False, "error": "Request failed"}), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port, threaded=True)
