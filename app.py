#!/usr/bin/env python3
"""
ProxyHunter — asyncio hot path, tuned for 12 CPU / 98 GB.
Buckets: 1-200ms → proxies.txt | 300-600ms → normalproxy.txt
"""
import asyncio, os, re, signal, sqlite3, threading, time
from concurrent.futures import ThreadPoolExecutor

import aiohttp
from aiohttp import ClientTimeout, TCPConnector
from flask import Flask, jsonify, render_template, send_file, Response, request

try:
    import uvloop
    uvloop.install()
    UVLOOP = True
except ImportError:
    UVLOOP = False

app = Flask(__name__)

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
os.makedirs(DATA, exist_ok=True)
DB_PATH     = os.path.join(DATA, "proxies.db")
FAST_FILE   = os.path.join(DATA, "proxies.txt")
NORMAL_FILE = os.path.join(DATA, "normalproxy.txt")

# ── config — tuned for 12c / 98GB ──────────────────────────────
cfg = {
    "fast_min":          1,
    "fast_max":          200,
    "normal_min":        300,
    "normal_max":        600,
    "timeout":           6,          # per-check timeout
    "check_conc":        2000,       # 2000 concurrent checks
    "fetch_conc":        200,        # 200 concurrent source fetches
    "fetch_timeout":     15,
    "cycle_gap_sec":     30,
    "recheck_every_n":   3,
    "file_rebuild_sec":  5,
    "db_batch":          500,        # batch insert size
}

# fast single-probe URL — small response, high reliability
CHECK_URL_HTTP  = "http://checkip.amazonaws.com"
CHECK_URL_HTTPS = "https://checkip.amazonaws.com"

# ── source list — 100+ high-yield endpoints ────────────────────
GH = "https://raw.githubusercontent.com/"
DEFAULT_SOURCES = [
    # TheSpeedX
    ("TheSpeedX HTTP",   GH+"TheSpeedX/PROXY-List/master/http.txt",   "http"),
    ("TheSpeedX SOCKS4", GH+"TheSpeedX/PROXY-List/master/socks4.txt", "socks4"),
    ("TheSpeedX SOCKS5", GH+"TheSpeedX/PROXY-List/master/socks5.txt", "socks5"),
    # monosans
    ("monosans HTTP",    GH+"monosans/proxy-list/main/proxies/http.txt",   "http"),
    ("monosans HTTPS",   GH+"monosans/proxy-list/main/proxies/https.txt",  "https"),
    ("monosans SOCKS4",  GH+"monosans/proxy-list/main/proxies/socks4.txt", "socks4"),
    ("monosans SOCKS5",  GH+"monosans/proxy-list/main/proxies/socks5.txt", "socks5"),
    # ProxyScrape
    ("PS HTTP",   "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=all",   "http"),
    ("PS HTTPS",  "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=all&ssl=yes&anonymity=elite", "https"),
    ("PS SOCKS4", "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks4&timeout=10000&country=all", "socks4"),
    ("PS SOCKS5", "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=10000&country=all", "socks5"),
    # proxifly
    ("proxifly HTTP",   GH+"proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",   "http"),
    ("proxifly HTTPS",  GH+"proxifly/free-proxy-list/main/proxies/protocols/https/data.txt",  "https"),
    ("proxifly SOCKS4", GH+"proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt", "socks4"),
    ("proxifly SOCKS5", GH+"proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt", "socks5"),
    # Vann-Dev
    ("Vann HTTP",   GH+"Vann-Dev/proxy-list/main/proxies/http.txt",   "http"),
    ("Vann HTTPS",  GH+"Vann-Dev/proxy-list/main/proxies/https.txt",  "https"),
    ("Vann SOCKS4", GH+"Vann-Dev/proxy-list/main/proxies/socks4.txt", "socks4"),
    ("Vann SOCKS5", GH+"Vann-Dev/proxy-list/main/proxies/socks5.txt", "socks5"),
    # mmpx12
    ("mmpx12 HTTP",   GH+"mmpx12/proxy-list/master/http.txt",   "http"),
    ("mmpx12 HTTPS",  GH+"mmpx12/proxy-list/master/https.txt",  "https"),
    ("mmpx12 SOCKS4", GH+"mmpx12/proxy-list/master/socks4.txt", "socks4"),
    ("mmpx12 SOCKS5", GH+"mmpx12/proxy-list/master/socks5.txt", "socks5"),
    # iplocate
    ("iplocate HTTP",   GH+"iplocate/free-proxy-list/main/protocols/http.txt",   "http"),
    ("iplocate SOCKS4", GH+"iplocate/free-proxy-list/main/protocols/socks4.txt", "socks4"),
    ("iplocate SOCKS5", GH+"iplocate/free-proxy-list/main/protocols/socks5.txt", "socks5"),
    # ErcinDedeoglu
    ("Ercin HTTP",   GH+"ErcinDedeoglu/proxies/main/proxies/http.txt",   "http"),
    ("Ercin HTTPS",  GH+"ErcinDedeoglu/proxies/main/proxies/https.txt",  "https"),
    ("Ercin SOCKS4", GH+"ErcinDedeoglu/proxies/main/proxies/socks4.txt", "socks4"),
    ("Ercin SOCKS5", GH+"ErcinDedeoglu/proxies/main/proxies/socks5.txt", "socks5"),
    # Anonym0us
    ("Anonym HTTP",   GH+"Anonym0usWork1221/Free-Proxies/main/proxy_files/http_proxies.txt",   "http"),
    ("Anonym SOCKS4", GH+"Anonym0usWork1221/Free-Proxies/main/proxy_files/socks4_proxies.txt", "socks4"),
    ("Anonym SOCKS5", GH+"Anonym0usWork1221/Free-Proxies/main/proxy_files/socks5_proxies.txt", "socks5"),
    # vmheaven
    ("vmh HTTP",   GH+"vmheaven/VMHeaven-Free-Proxy-Updated/main/http.txt",   "http"),
    ("vmh HTTPS",  GH+"vmheaven/VMHeaven-Free-Proxy-Updated/main/https.txt",  "https"),
    ("vmh SOCKS4", GH+"vmheaven/VMHeaven-Free-Proxy-Updated/main/socks4.txt", "socks4"),
    ("vmh SOCKS5", GH+"vmheaven/VMHeaven-Free-Proxy-Updated/main/socks5.txt", "socks5"),
    # sunny9577
    ("sunny HTTP",   GH+"sunny9577/proxy-scraper/master/generated/http_proxies.txt",   "http"),
    ("sunny SOCKS4", GH+"sunny9577/proxy-scraper/master/generated/socks4_proxies.txt", "socks4"),
    ("sunny SOCKS5", GH+"sunny9577/proxy-scraper/master/generated/socks5_proxies.txt", "socks5"),
    # prxchk
    ("prxchk HTTP",   GH+"prxchk/proxy-list/main/http.txt",   "http"),
    ("prxchk SOCKS4", GH+"prxchk/proxy-list/main/socks4.txt", "socks4"),
    ("prxchk SOCKS5", GH+"prxchk/proxy-list/main/socks5.txt", "socks5"),
    # zloi-user
    ("zloi HTTP",   GH+"zloi-user/hideip.me/main/http.txt",   "http"),
    ("zloi HTTPS",  GH+"zloi-user/hideip.me/main/https.txt",  "https"),
    ("zloi SOCKS4", GH+"zloi-user/hideip.me/main/socks4.txt", "socks4"),
    ("zloi SOCKS5", GH+"zloi-user/hideip.me/main/socks5.txt", "socks5"),
    # jetkai
    ("jetkai HTTP",   GH+"jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",   "http"),
    ("jetkai HTTPS",  GH+"jetkai/proxy-list/main/online-proxies/txt/proxies-https.txt",  "https"),
    ("jetkai SOCKS4", GH+"jetkai/proxy-list/main/online-proxies/txt/proxies-socks4.txt", "socks4"),
    ("jetkai SOCKS5", GH+"jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt", "socks5"),
    # ShiftyTR
    ("Shifty HTTP",   GH+"ShiftyTR/Proxy-List/master/http.txt",   "http"),
    ("Shifty SOCKS4", GH+"ShiftyTR/Proxy-List/master/socks4.txt", "socks4"),
    ("Shifty SOCKS5", GH+"ShiftyTR/Proxy-List/master/socks5.txt", "socks5"),
    # MuRongPIG
    ("MuRong HTTP",   GH+"MuRongPIG/Proxy-Master/main/http.txt",   "http"),
    ("MuRong SOCKS4", GH+"MuRongPIG/Proxy-Master/main/socks4.txt", "socks4"),
    ("MuRong SOCKS5", GH+"MuRongPIG/Proxy-Master/main/socks5.txt", "socks5"),
    # databay
    ("databay HTTP",   GH+"databay-labs/free-proxy-list/master/http.txt",   "http"),
    ("databay HTTPS",  GH+"databay-labs/free-proxy-list/master/https.txt",  "https"),
    ("databay SOCKS5", GH+"databay-labs/free-proxy-list/master/socks5.txt", "socks5"),
    # im-razvan
    ("im-razvan HTTP",   GH+"im-razvan/proxy_list/main/http.txt",   "http"),
    ("im-razvan SOCKS5", GH+"im-razvan/proxy_list/main/socks5.txt", "socks5"),
    # rdavydov
    ("rdavydov HTTP",   GH+"rdavydov/proxy-list/main/proxies/http.txt",   "http"),
    ("rdavydov SOCKS4", GH+"rdavydov/proxy-list/main/proxies/socks4.txt", "socks4"),
    ("rdavydov SOCKS5", GH+"rdavydov/proxy-list/main/proxies/socks5.txt", "socks5"),
    # roosterkid
    ("rooster HTTPS",  GH+"roosterkid/openproxylist/main/HTTPS_RAW.txt",  "https"),
    ("rooster SOCKS4", GH+"roosterkid/openproxylist/main/SOCKS4_RAW.txt", "socks4"),
    ("rooster SOCKS5", GH+"roosterkid/openproxylist/main/SOCKS5_RAW.txt", "socks5"),
    # proxy-list.download
    ("PLD HTTP",   "https://www.proxy-list.download/api/v1/get?type=http",   "http"),
    ("PLD HTTPS",  "https://www.proxy-list.download/api/v1/get?type=https",  "https"),
    ("PLD SOCKS4", "https://www.proxy-list.download/api/v1/get?type=socks4", "socks4"),
    ("PLD SOCKS5", "https://www.proxy-list.download/api/v1/get?type=socks5", "socks5"),
    # openproxylist.xyz
    ("OPL HTTP",   "https://openproxylist.xyz/http.txt",   "http"),
    ("OPL SOCKS4", "https://openproxylist.xyz/socks4.txt", "socks4"),
    ("OPL SOCKS5", "https://openproxylist.xyz/socks5.txt", "socks5"),
    # proxyspace
    ("PSPACE HTTP",   "https://proxyspace.pro/http.txt",   "http"),
    ("PSPACE HTTPS",  "https://proxyspace.pro/https.txt",  "https"),
    ("PSPACE SOCKS4", "https://proxyspace.pro/socks4.txt", "socks4"),
    ("PSPACE SOCKS5", "https://proxyspace.pro/socks5.txt", "socks5"),
    # elliottophellia
    ("elliott HTTP",   GH+"elliottophellia/proxylist/master/results/http/global/http_checked.txt",     "http"),
    ("elliott SOCKS4", GH+"elliottophellia/proxylist/master/results/socks4/global/socks4_checked.txt", "socks4"),
    ("elliott SOCKS5", GH+"elliottophellia/proxylist/master/results/socks5/global/socks5_checked.txt", "socks5"),
    # misc
    ("hookzof SOCKS5", GH+"hookzof/socks5_list/master/proxy.txt", "socks5"),
    ("clarketm",       GH+"clarketm/proxy-list/master/proxy-list-raw.txt", "http"),
    ("spys.me http",   "https://spys.me/proxy.txt", "http"),
    ("spys.me socks",  "https://spys.me/socks.txt", "socks5"),
    ("multiproxy",     "https://multiproxy.org/txt_all/proxy.txt", "http"),
    ("rootjazz",       "https://rootjazz.com/proxies/proxies.txt", "http"),
    ("B4RC0DE HTTP",   GH+"B4RC0DE-TM/proxy-list/main/HTTP.txt",   "http"),
    ("B4RC0DE SOCKS4", GH+"B4RC0DE-TM/proxy-list/main/SOCKS4.txt", "socks4"),
    ("B4RC0DE SOCKS5", GH+"B4RC0DE-TM/proxy-list/main/SOCKS5.txt", "socks5"),
    ("TuanMinPay HTTP",   GH+"TuanMinPay/live-proxy/master/http.txt",   "http"),
    ("TuanMinPay SOCKS4", GH+"TuanMinPay/live-proxy/master/socks4.txt", "socks4"),
    ("TuanMinPay SOCKS5", GH+"TuanMinPay/live-proxy/master/socks5.txt", "socks5"),
    ("dpangestuw HTTP",   GH+"dpangestuw/Free-Proxy/main/http_proxies.txt",   "http"),
    ("dpangestuw SOCKS4", GH+"dpangestuw/Free-Proxy/main/socks4_proxies.txt", "socks4"),
    ("dpangestuw SOCKS5", GH+"dpangestuw/Free-Proxy/main/socks5_proxies.txt", "socks5"),
    ("ObcbO HTTP",   GH+"ObcbO/getproxy/master/file/http.txt",   "http"),
    ("ObcbO HTTPS",  GH+"ObcbO/getproxy/master/file/https.txt",  "https"),
    ("ObcbO SOCKS4", GH+"ObcbO/getproxy/master/file/socks4.txt", "socks4"),
    ("ObcbO SOCKS5", GH+"ObcbO/getproxy/master/file/socks5.txt", "socks5"),
    ("a2u",          GH+"a2u/free-proxy-list/master/free-proxy-list.txt", "http"),
    ("hendrikbgr",   GH+"hendrikbgr/Free-Proxy-Repo/master/proxy_list.txt", "http"),
    ("opsxcq",       GH+"opsxcq/proxy-list/master/list.txt", "http"),
    ("almroot",      GH+"almroot/proxylist/master/list.txt", "http"),
    ("stormsia",     GH+"stormsia/proxy-list/main/working_proxies.txt", "http"),
    ("proxy4parsing",GH+"proxy4parsing/proxy-list/main/http.txt", "http"),
    ("r00tee HTTPS", GH+"r00tee/Proxy-List/main/Https.txt", "https"),
]

# ── runtime state ──────────────────────────────────────────────
state = {
    "auto":          True,
    "phase":         "starting",
    "cycle":         0,
    "scraping":      False,
    "checking":      False,
    "scrape_total":  0,
    "scrape_done":   0,
    "scrape_found":  0,
    "check_total":   0,
    "check_done":    0,
    "check_fast":    0,
    "check_normal":  0,
    "check_rps":     0.0,
    "last_msg":      "",
    "last_error":    "",
    "stop_flag":     False,
    "started_at":    int(time.time()),
}
_lock = threading.Lock()

# ── db ─────────────────────────────────────────────────────────
def db():
    c = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("PRAGMA busy_timeout=5000")
    c.execute("PRAGMA temp_store=MEMORY")
    c.execute("PRAGMA cache_size=-65536")   # 64 MB page cache
    return c

def db_init():
    c = db()
    try:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS proxies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL, port INTEGER NOT NULL, type TEXT NOT NULL,
            latency INTEGER NOT NULL, source TEXT, checked_at INTEGER NOT NULL,
            UNIQUE(ip, port, type)
        );
        CREATE TABLE IF NOT EXISTS sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL, url TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL, enabled INTEGER DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS idx_latency ON proxies(latency);
        CREATE INDEX IF NOT EXISTS idx_type_lat ON proxies(type, latency);
        """)
        if c.execute("SELECT COUNT(*) FROM sources").fetchone()[0] == 0:
            for n, u, t in DEFAULT_SOURCES:
                c.execute("INSERT OR IGNORE INTO sources(name,url,type) VALUES(?,?,?)", (n,u,t))
        c.commit()
    finally:
        c.close()

db_init()

# ── parsing ────────────────────────────────────────────────────
IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\s*[:\s]\s*(\d{1,5})\b")

def valid_ip(ip):
    try:
        p = ip.split(".")
        return len(p) == 4 and all(0 <= int(x) <= 255 and str(int(x)) == x for x in p)
    except Exception:
        return False

def parse_proxies(text, default_type):
    seen, out = set(), []
    for m in IP_RE.finditer(text):
        ip, port = m.group(1), int(m.group(2))
        if not valid_ip(ip) or not (0 < port < 65536): continue
        k = (ip, port, default_type)
        if k in seen: continue
        seen.add(k); out.append(k)
    return out

# ── async fetch + check ────────────────────────────────────────
async def fetch_source(session, src):
    try:
        async with session.get(src["url"], timeout=ClientTimeout(total=cfg["fetch_timeout"])) as r:
            if r.status != 200: return []
            text = await r.text(errors="ignore")
            return parse_proxies(text, src["type"])
    except Exception:
        return []

def _proxy_url(ip, port, type_):
    scheme = "http" if type_ == "https" else type_
    return f"{scheme}://{ip}:{port}"

async def test_proxy(session, ip, port, type_):
    """Single fast probe: HTTP first, HTTPS fallback. Returns ms or None."""
    url = _proxy_url(ip, port, type_)
    t0 = time.perf_counter()
    # HTTP probe (fast, works for http + socks)
    try:
        async with session.get(CHECK_URL_HTTP, proxy=url,
                               timeout=ClientTimeout(total=cfg["timeout"]),
                               ssl=False) as r:
            if r.status == 200:
                await r.read()
                return int((time.perf_counter() - t0) * 1000)
    except Exception:
        pass
    # HTTPS probe (CONNECT) — useful when HTTP path is blocked
    if type_ in ("http", "https", "socks5"):
        t0 = time.perf_counter()
        try:
            async with session.get(CHECK_URL_HTTPS, proxy=url,
                                   timeout=ClientTimeout(total=cfg["timeout"]),
                                   ssl=False) as r:
                if r.status == 200:
                    await r.read()
                    return int((time.perf_counter() - t0) * 1000)
        except Exception:
            pass
    return None

# ── pipeline (async) ───────────────────────────────────────────
async def scrape_all_async():
    with _lock:
        state["scraping"] = True
        state["phase"] = "scrape"
        state["scrape_done"] = 0
        state["scrape_found"] = 0
        state["last_msg"] = "loading sources"

    c = db()
    try:
        sources = [dict(r) for r in c.execute("SELECT * FROM sources WHERE enabled=1")]
    finally:
        c.close()

    with _lock:
        state["scrape_total"] = len(sources)

    # large connection pool — 4x concurrency for parallel fetch
    connector = TCPConnector(limit=cfg["fetch_conc"]*2, limit_per_host=20, ttl_dns_cache=300, ssl=False)
    found = {}

    async with aiohttp.ClientSession(connector=connector, trust_env=True) as session:
        sem = asyncio.Semaphore(cfg["fetch_conc"])
        async def one(src):
            async with sem:
                if state["stop_flag"]: return
                results = await fetch_source(session, src)
                for k in results: found[k] = src["name"]
                with _lock:
                    state["scrape_done"] += 1
                    state["scrape_found"] = len(found)
                    state["last_msg"] = f"{src['name']} → {len(results)}"
        await asyncio.gather(*[one(s) for s in sources])

    with _lock:
        state["scraping"] = False
        state["phase"] = "idle"
        state["last_msg"] = f"scrape done: {len(found)} unique"

    # new-only filter
    c = db()
    try:
        existing = {(r["ip"], r["port"], r["type"])
                    for r in c.execute("SELECT ip, port, type FROM proxies")}
    finally:
        c.close()

    new_list = [(ip, port, t, src) for (ip, port, t), src in found.items()
                if (ip, port, t) not in existing]
    await check_list_async(new_list)

async def check_list_async(items):
    if not items: return
    with _lock:
        state["checking"] = True
        state["phase"] = "check"
        state["check_total"] = len(items)
        state["check_done"] = 0
        state["check_fast"] = 0
        state["check_normal"] = 0
        state["check_rps"] = 0.0
        state["last_msg"] = "checking"
        t_start = time.perf_counter()

    connector = TCPConnector(limit=cfg["check_conc"]*2, limit_per_host=0,
                             ttl_dns_cache=600, ssl=False, force_close=False)
    batch, total_done = [], 0

    def flush_batch(c, batch):
        if not batch: return
        try:
            c.executemany(
                "INSERT OR REPLACE INTO proxies"
                "(ip,port,type,latency,source,checked_at) VALUES(?,?,?,?,?,?)", batch)
            c.commit()
        except Exception: pass
        batch.clear()

    c = db()
    try:
        async with aiohttp.ClientSession(connector=connector, trust_env=True) as session:
            sem = asyncio.Semaphore(cfg["check_conc"])
            async def one(args):
                nonlocal total_done
                ip, port, t, src = args
                async with sem:
                    if state["stop_flag"]: return
                    lat = await test_proxy(session, ip, port, t)
                    total_done += 1
                    with _lock:
                        state["check_done"] = total_done
                        if total_done % 100 == 0:
                            el = max(0.001, time.perf_counter() - t_start)
                            state["check_rps"] = total_done / el
                            state["last_msg"] = f"{total_done}/{len(items)} · {state['check_rps']:.0f}/s"
                    if lat is None: return
                    bucket = None
                    if cfg["fast_min"] <= lat <= cfg["fast_max"]: bucket = "fast"
                    elif cfg["normal_min"] <= lat <= cfg["normal_max"]: bucket = "normal"
                    if bucket is None: return
                    batch.append((ip, port, t, lat, src, int(time.time())))
                    with _lock:
                        if bucket == "fast":   state["check_fast"]   += 1
                        else:                  state["check_normal"] += 1
                    if len(batch) >= cfg["db_batch"]:
                        flush_batch(c, batch)

            await asyncio.gather(*[one(p) for p in items])
        flush_batch(c, batch)
    finally:
        c.close()

    with _lock:
        state["checking"] = False
        state["phase"] = "idle"
        state["last_msg"] = f"check done: {state['check_fast']} fast, {state['check_normal']} normal"

async def recheck_all_async():
    c = db()
    try:
        rows = [dict(r) for r in c.execute("SELECT id,ip,port,type FROM proxies")]
    finally:
        c.close()
    if not rows: return

    with _lock:
        state["checking"] = True
        state["phase"] = "check"
        state["check_total"] = len(rows)
        state["check_done"] = 0
        state["check_fast"] = 0
        state["check_normal"] = 0
        state["last_msg"] = "recheck"

    connector = TCPConnector(limit=cfg["check_conc"]*2, limit_per_host=0, ssl=False)
    c = db()
    to_del, to_upd = [], []
    try:
        async with aiohttp.ClientSession(connector=connector, trust_env=True) as session:
            sem = asyncio.Semaphore(cfg["check_conc"])
            async def one(r):
                async with sem:
                    if state["stop_flag"]: return
                    lat = await test_proxy(session, r["ip"], r["port"], r["type"])
                    with _lock: state["check_done"] += 1
                    if lat is None or not (
                        cfg["fast_min"] <= lat <= cfg["fast_max"]
                        or cfg["normal_min"] <= lat <= cfg["normal_max"]
                    ):
                        to_del.append((r["id"],))
                        return
                    to_upd.append((lat, int(time.time()), r["id"]))
                    with _lock:
                        if lat <= cfg["fast_max"]: state["check_fast"] += 1
                        else:                      state["check_normal"] += 1
            await asyncio.gather(*[one(r) for r in rows])
        if to_del:
            c.executemany("DELETE FROM proxies WHERE id=?", to_del); c.commit()
        if to_upd:
            c.executemany("UPDATE proxies SET latency=?,checked_at=? WHERE id=?", to_upd); c.commit()
    finally:
        c.close()

    with _lock:
        state["checking"] = False
        state["phase"] = "idle"
        state["last_msg"] = "recheck done"

# ── files ──────────────────────────────────────────────────────
def rebuild_files():
    c = db()
    try:
        fast = c.execute(
            "SELECT ip,port FROM proxies WHERE latency BETWEEN ? AND ? ORDER BY latency",
            (cfg["fast_min"], cfg["fast_max"])).fetchall()
        normal = c.execute(
            "SELECT ip,port FROM proxies WHERE latency BETWEEN ? AND ? ORDER BY latency",
            (cfg["normal_min"], cfg["normal_max"])).fetchall()
    finally:
        c.close()

    for path, rows in ((FAST_FILE, fast), (NORMAL_FILE, normal)):
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                for r in rows: f.write(f"{r['ip']}:{r['port']}\n")
            os.replace(tmp, path)
        except Exception: pass

def file_writer_loop():
    while True:
        try: rebuild_files()
        except Exception: pass
        time.sleep(cfg["file_rebuild_sec"])

# ── auto loop ──────────────────────────────────────────────────
def auto_loop():
    """Runs in its own thread with its own event loop — asyncio.run per cycle."""
    while True:
        if not state["auto"]:
            with _lock: state["phase"] = "stopped"
            time.sleep(2)
            continue
        try:
            state["stop_flag"] = False
            with _lock:
                state["cycle"] += 1
                state["phase"] = "scrape"
            t_cycle = time.perf_counter()

            asyncio.run(scrape_all_async())

            if state["cycle"] % max(1, cfg["recheck_every_n"]) == 0 and not state["stop_flag"]:
                asyncio.run(recheck_all_async())

            rebuild_files()
            dur = time.perf_counter() - t_cycle
            with _lock:
                state["phase"] = "sleep"
                state["last_msg"] = f"cycle {state['cycle']} done in {dur:.0f}s · sleeping {cfg['cycle_gap_sec']}s"
            for _ in range(cfg["cycle_gap_sec"]):
                if not state["auto"] or state["stop_flag"]: break
                time.sleep(1)
        except Exception as e:
            with _lock:
                state["last_error"] = str(e)
                state["phase"] = "error"
                state["last_msg"] = f"error: {e}"
            time.sleep(10)

# ── routes ─────────────────────────────────────────────────────
@app.route("/")
def index(): return render_template("index.html")

@app.route("/api/status")
def api_status():
    c = db()
    try:
        total   = c.execute("SELECT COUNT(*) FROM proxies").fetchone()[0]
        fast_n  = c.execute("SELECT COUNT(*) FROM proxies WHERE latency BETWEEN ? AND ?",
                            (cfg["fast_min"], cfg["fast_max"])).fetchone()[0]
        norm_n  = c.execute("SELECT COUNT(*) FROM proxies WHERE latency BETWEEN ? AND ?",
                            (cfg["normal_min"], cfg["normal_max"])).fetchone()[0]
        avg     = c.execute("SELECT AVG(latency) FROM proxies").fetchone()[0]
    finally:
        c.close()

    return jsonify({
        **state,
        "total_saved": total,
        "fast_count":  fast_n,
        "normal_count": norm_n,
        "avg_latency": int(avg) if avg else 0,
        "cfg": cfg,
        "uvloop": UVLOOP,
        "fast_bytes":   os.path.getsize(FAST_FILE)   if os.path.exists(FAST_FILE)   else 0,
        "normal_bytes": os.path.getsize(NORMAL_FILE) if os.path.exists(NORMAL_FILE) else 0,
        "uptime_sec":   int(time.time()) - state["started_at"],
    })

@app.route("/api/start", methods=["POST"])
def api_start():
    state["auto"] = True; state["stop_flag"] = False
    return jsonify({"ok": True})

@app.route("/api/stop", methods=["POST"])
def api_stop():
    state["auto"] = False; state["stop_flag"] = True
    return jsonify({"ok": True})

@app.route("/api/recheck", methods=["POST"])
def api_recheck():
    threading.Thread(target=lambda: asyncio.run(recheck_all_async()), daemon=True).start()
    return jsonify({"ok": True})

@app.route("/api/config", methods=["GET", "POST"])
def api_config():
    if request.method == "POST":
        data = request.get_json() or {}
        for k in cfg:
            if k in data:
                try: cfg[k] = int(data[k])
                except (ValueError, TypeError): pass
        return jsonify({"ok": True, "cfg": cfg})
    return jsonify(cfg)

@app.route("/download/proxies.txt")
def download_fast():
    rebuild_files()
    return send_file(FAST_FILE, mimetype="text/plain", as_attachment=True,
                     download_name="proxies.txt") if os.path.exists(FAST_FILE) \
           else Response("empty\n", mimetype="text/plain")

@app.route("/download/normalproxy.txt")
def download_normal():
    rebuild_files()
    return send_file(NORMAL_FILE, mimetype="text/plain", as_attachment=True,
                     download_name="normalproxy.txt") if os.path.exists(NORMAL_FILE) \
           else Response("empty\n", mimetype="text/plain")

@app.route("/api/preview")
def api_preview():
    c = db()
    try:
        fast = c.execute("SELECT ip,port,type,latency FROM proxies WHERE latency BETWEEN ? AND ? ORDER BY latency LIMIT 20",
                         (cfg["fast_min"], cfg["fast_max"])).fetchall()
        norm = c.execute("SELECT ip,port,type,latency FROM proxies WHERE latency BETWEEN ? AND ? ORDER BY latency LIMIT 20",
                         (cfg["normal_min"], cfg["normal_max"])).fetchall()
    finally:
        c.close()
    return jsonify({"fast": [dict(r) for r in fast], "normal": [dict(r) for r in norm]})

# ── boot ───────────────────────────────────────────────────────
if __name__ == "__main__":
    # raise OS fd limit for 2000 sockets + 500 DB handles
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = min(hard, 65535)
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
        print(f"ulimit raised → {want} fds")
    except Exception: pass

    print(f"ProxyHunter — asyncio hot path (uvloop={UVLOOP})")
    print(f"  check_conc={cfg['check_conc']} fetch_conc={cfg['fetch_conc']} timeout={cfg['timeout']}s")
    print(f"  fast={cfg['fast_min']}-{cfg['fast_max']}ms → {FAST_FILE}")
    print(f"  normal={cfg['normal_min']}-{cfg['normal_max']}ms → {NORMAL_FILE}")
    threading.Thread(target=file_writer_loop, daemon=True, name="file-writer").start()
    threading.Thread(target=auto_loop,        daemon=True, name="auto-loop").start()
    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)