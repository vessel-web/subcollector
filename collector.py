import base64
import json
import os
import random
import re
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from queue import Queue
from urllib.parse import parse_qs, quote, unquote, urlparse

import geoip2.database
import requests

SOURCES_FILE = "freesources.txt"
OUTPUT_DIR = "output"
XRAY_BIN = "xray"
MMDB_PATH = "Country.mmdb"
NUM_WORKERS = 5
TIMEOUT_SEC = 6
MAX_CONFIGS_TO_CHECK: int | None = None  # None = проверять все уникальные конфиги
TEST_URL = "http://www.gstatic.com/generate_204"
MAX_DEBUG_ERRORS = 12

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
SUPPORTED_SS_METHODS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}

port_queue = Queue()
for p in range(30800, 30800 + NUM_WORKERS):
    port_queue.put(p)

geo_cache: dict[str, str] = {}
geo_reader = geoip2.database.Reader(MMDB_PATH) if os.path.exists(MMDB_PATH) else None

debug_lock = threading.Lock()
debug_errors_printed = 0
stats_lock = threading.Lock()
stats = {"built": 0, "valid_json": 0, "alive": 0}


def log_debug_error(msg: str):
    global debug_errors_printed
    with debug_lock:
        if debug_errors_printed < MAX_DEBUG_ERRORS:
            print(f"[DEBUG] {msg}")
            debug_errors_printed += 1


def inc_stat(key: str):
    with stats_lock:
        stats[key] += 1


def decode_base64_safe(data: str) -> str:
    data = data.strip().replace("-", "+").replace("_", "/")
    padding = len(data) % 4
    if padding:
        data += "=" * (4 - padding)
    try:
        return base64.b64decode(data).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def source_name_from_url(url: str) -> str:
    parsed = urlparse(url)
    parts = [p for p in parsed.path.split("/") if p]
    host = parsed.netloc.lower()

    if "githubusercontent.com" in host and len(parts) >= 2:
        return f"{parts[0]}-{parts[1]}"
    if "github.com" in host and len(parts) >= 2:
        return f"{parts[0]}-{parts[1].removesuffix('.git')}"

    tail = parts[-1].rsplit(".", 1)[0] if parts else "sub"
    clean_host = host.replace("www.", "").split(".")[0] or "source"
    return f"{clean_host}-{tail}"[:40]


def fetch_sources() -> list[tuple[str, str]]:
    if not os.path.exists(SOURCES_FILE):
        print(f"Файл {SOURCES_FILE} не найден.")
        return []

    with open(SOURCES_FILE, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    unique_configs: dict[str, str] = {}
    for url in urls:
        src_name = source_name_from_url(url)
        try:
            resp = requests.get(url, timeout=15, headers={"User-Agent": "subcollector/2.4"})
            if resp.status_code != 200 or not resp.text.strip():
                print(f"[SKIP] {src_name}: HTTP {resp.status_code}")
                continue

            text = resp.text.strip()
            if "://" not in text[:200]:
                decoded = decode_base64_safe(text)
                if "://" in decoded:
                    text = decoded

            found = 0
            for line in text.splitlines():
                line = line.strip()
                if line.startswith(SUPPORTED_SCHEMES):
                    base_link = line.split("#", 1)[0]
                    unique_configs.setdefault(base_link, src_name)
                    found += 1
            print(f"[OK] {src_name}: +{found} конфигов")
        except Exception as e:
            print(f"[FAIL] {src_name}: {e}")

    return list(unique_configs.items())


def resolve_ip(host: str) -> str:
    host = host.strip("[]")
    if not host:
        return ""
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except Exception:
        try:
            return socket.getaddrinfo(host, None, socket.AF_INET6)[0][4][0]
        except Exception:
            return ""


def detect_country(server_host: str) -> str:
    ip = resolve_ip(server_host)
    if not ip:
        return "XX"
    if ip in geo_cache:
        return geo_cache[ip]

    country = "XX"
    if geo_reader:
        try:
            resp = geo_reader.country(ip)
            if resp.country.iso_code:
                country = resp.country.iso_code.upper()
        except Exception:
            pass

    geo_cache[ip] = country
    return country


def _apply_transport(stream: dict, net: str, path: str, host: str, service_name: str):
    net = (net or "tcp").lower()
    if net in ("ws", "websocket"):
        stream["network"] = "ws"
        ws = {"path": path or "/"}
        if host:
            ws["headers"] = {"Host": host}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["network"] = "grpc"
        if service_name:
            stream["grpcSettings"] = {"serviceName": service_name}
    elif net in ("xhttp", "splithttp"):
        stream["network"] = "xhttp"
        xh = {"path": path or "/"}
        if host:
            xh["host"] = host
        stream["xhttpSettings"] = xh
    else:
        stream["network"] = "tcp"


def _normalize_short_id(sid: str) -> str | None:
    sid = (sid or "").strip()
    if not sid:
        return None
    if len(sid) > 16 or len(sid) % 2 != 0 or not HEX_RE.match(sid):
        return None
    return sid.lower()


def build_xray_outbound(link: str) -> tuple[dict | None, str]:
    try:
        if link.startswith("vmess://"):
            raw = decode_base64_safe(link[8:])
            if not raw:
                return None, ""
            data = json.loads(raw)
            host = str(data.get("add", "")).strip()
            port = int(data.get("port", 0))
            uuid = str(data.get("id", "")).strip()
            if not host or not (1 <= port <= 65535) or not UUID_RE.match(uuid):
                return None, ""

            security = str(data.get("scy") or "auto").strip()
            out = {
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{
                            "id": uuid,
                            "alterId": int(data.get("aid", 0) or 0),
                            "security": security,
                        }],
                    }]
                },
            }
            stream: dict = {}
            net = str(data.get("net") or "tcp")
            host_hdr = str(data.get("host") or "").strip()
            path = str(data.get("path") or "/").strip()
            sni = str(data.get("sni") or host_hdr or host).strip()

            _apply_transport(stream, net, path, host_hdr, path)
            if str(data.get("tls") or "").lower() == "tls":
                stream["security"] = "tls"
                stream["tlsSettings"] = {"serverName": sni, "allowInsecure": True}
            else:
                stream["security"] = "none"
            out["streamSettings"] = stream
            return out, host

        clean_link = link.split("?", 1)[0]
        parsed = urlparse(link)
        params = parse_qs(parsed.query)
        get_p = lambda k, d="": (params.get(k, [d])[0] or "").strip()
        host = (parsed.hostname or "").strip()
        port = parsed.port
        if not host or not port or not (1 <= int(port) <= 65535):
            return None, ""

        if link.startswith("vless://"):
            uuid = unquote(parsed.username or "").strip()
            if not UUID_RE.match(uuid):
                return None, ""

            sec = get_p("security", "none").lower()
            if sec not in ("none", "tls", "reality"):
                return None, ""

            enc = get_p("encryption", "none").lower() or "none"
            if enc != "none":
                enc = "none"

            user: dict = {"id": uuid, "encryption": enc}
            flow = get_p("flow")
            if flow and flow.lower() != "none" and sec != "none":
                user["flow"] = flow

            out = {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": int(port), "users": [user]}]},
            }

            net = get_p("type", "tcp")
            sni = get_p("sni") or host
            path = unquote(get_p("path", "/"))
            host_hdr = get_p("host")
            service_name = get_p("serviceName")

            stream = {}
            _apply_transport(stream, net, path, host_hdr, service_name)

            if sec == "reality":
                pbk = get_p("pbk")
                if not pbk:
                    return None, ""
                fp = get_p("fp", "chrome") or "chrome"
                spx = unquote(get_p("spx", "/")) or "/"
                reality_settings: dict = {
                    "serverName": sni,
                    "fingerprint": fp,
                    "publicKey": pbk,
                    "spiderX": spx,
                }
                sid = _normalize_short_id(get_p("sid"))
                if sid:
                    reality_settings["shortId"] = sid
                stream["security"] = "reality"
                stream["realitySettings"] = reality_settings
            elif sec == "tls":
                stream["security"] = "tls"
                stream["tlsSettings"] = {"serverName": sni, "allowInsecure": True}
            else:
                stream["security"] = "none"

            out["streamSettings"] = stream
            return out, host

        if link.startswith("trojan://"):
            password = unquote(parsed.username or "").strip()
            if not password:
                return None, ""

            net = get_p("type", "tcp")
            sni = get_p("sni") or host
            path = unquote(get_p("path", "/"))
            host_hdr = get_p("host")
            service_name = get_p("serviceName")

            stream = {"security": "tls", "tlsSettings": {"serverName": sni, "allowInsecure": True}}
            _apply_transport(stream, net, path, host_hdr, service_name)

            out = {
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": int(port), "password": password}]},
                "streamSettings": stream,
            }
            return out, host

        if link.startswith("ss://"):
            no_query = clean_link[5:]
            if "@" in no_query:
                userinfo, server_part = no_query.rsplit("@", 1)
                if ":" in userinfo:
                    decoded_user = unquote(userinfo)
                else:
                    decoded_user = decode_base64_safe(userinfo)
                if ":" not in decoded_user:
                    return None, ""
                method, password = decoded_user.split(":", 1)
                ss_host, ss_port = server_part.rsplit(":", 1)
            else:
                decoded = decode_base64_safe(no_query)
                if "@" not in decoded:
                    return None, ""
                creds, server_part = decoded.rsplit("@", 1)
                method, password = creds.split(":", 1)
                ss_host, ss_port = server_part.rsplit(":", 1)

            method = method.strip().lower()
            ss_host = ss_host.strip("[]")
            ss_port_int = int(ss_port)
            if (
                method not in SUPPORTED_SS_METHODS
                or not password
                or not ss_host
                or not (1 <= ss_port_int <= 65535)
            ):
                return None, ""

            out = {
                "tag": "proxy",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": ss_host,
                        "port": ss_port_int,
                        "method": method,
                        "password": password,
                    }]
                },
            }
            return out, ss_host
    except Exception:
        return None, ""
    return None, ""


def rename_config(link: str, label: str) -> str:
    if link.startswith("vmess://"):
        try:
            data = json.loads(decode_base64_safe(link[8:]))
            data["ps"] = label
            encoded = base64.b64encode(json.dumps(data, ensure_ascii=False).encode("utf-8")).decode("utf-8")
            return "vmess://" + encoded
        except Exception:
            pass
    return f"{link}#{quote(label)}"


def _extract_xray_error(output: str) -> str:
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    tail = " | ".join(lines[-3:]) if lines else "unknown error"
    return tail[-260:]


def test_config(item: tuple[str, str]) -> tuple[str, int, str] | None:
    link, src_name = item
    outbound, host = build_xray_outbound(link)
    if not outbound:
        return None
    inc_stat("built")

    port = port_queue.get()
    config = {
        "log": {"loglevel": "error"},
        "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "http"}],
        "outbounds": [outbound],
    }

    proc = None
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(config, tf)
            tmp_path = tf.name

        chk = subprocess.run(
            [XRAY_BIN, "run", "-test", "-c", tmp_path],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if chk.returncode != 0:
            err_msg = _extract_xray_error((chk.stderr or "") + "\n" + (chk.stdout or ""))
            log_debug_error(f"invalid config ({src_name}): {err_msg}")
            return None
        inc_stat("valid_json")

        proc = subprocess.Popen(
            [XRAY_BIN, "run", "-c", tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.6)

        if proc.poll() is not None:
            err = _extract_xray_error(proc.stderr.read() or "")
            log_debug_error(f"xray exit ({src_name}): {err}")
            return None

        proxies = {"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}
        t0 = time.monotonic()
        resp = requests.get(TEST_URL, proxies=proxies, timeout=TIMEOUT_SEC)
        ping_ms = int((time.monotonic() - t0) * 1000)

        if resp.status_code in (200, 204):
            country = detect_country(host)
            label = f"{country} | {src_name} | {ping_ms}ms"
            inc_stat("alive")
            return (rename_config(link, label), ping_ms, label)
    except Exception as e:
        log_debug_error(f"req err ({src_name}): {type(e).__name__}")
        return None
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)
        port_queue.put(port)
    return None


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    if not geo_reader:
        print(f"[WARN] Файл {MMDB_PATH} не найден — страны будут XX.")

    configs = fetch_sources()
    print(f"\nУникальных конфигов: {len(configs)}")

    random.shuffle(configs)
    if MAX_CONFIGS_TO_CHECK is not None and len(configs) > MAX_CONFIGS_TO_CHECK:
        configs = configs[:MAX_CONFIGS_TO_CHECK]
        print(f"Случайно выбрано для проверки: {MAX_CONFIGS_TO_CHECK}")
    else:
        print(f"Проверяем все конфиги: {len(configs)}")

    alive = []
    with ThreadPoolExecutor(max_workers=NUM_WORKERS) as pool:
        futures = [pool.submit(test_config, cfg) for cfg in configs]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                renamed_link, ping_ms, label = res
                alive.append((ping_ms, renamed_link))
                print(f"[ALIVE] {label}")

    print(
        f"\nСтатистика: собрано={stats['built']}, "
        f"валидных_json={stats['valid_json']}, живых={stats['alive']}"
    )

    if not alive:
        print("[WARN] Живых конфигов не найдено — старые файлы output/ не перезаписаны.")
        if geo_reader:
            geo_reader.close()
        return

    alive.sort(key=lambda x: x[0])
    plain = "\n".join(link for _, link in alive)
    b64 = base64.b64encode(plain.encode("utf-8")).decode("utf-8")

    with open(os.path.join(OUTPUT_DIR, "sub.txt"), "w", encoding="utf-8") as f:
        f.write(plain)
    with open(os.path.join(OUTPUT_DIR, "sub_base64.txt"), "w", encoding="utf-8") as f:
        f.write(b64)

    if geo_reader:
        geo_reader.close()

    print(f"Готово. Рабочих конфигов: {len(alive)}")


if __name__ == "__main__":
    main()
