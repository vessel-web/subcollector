import base64
import json
import os
import random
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
TIMEOUT_SEC = 10
MAX_CONFIGS_TO_CHECK = 300
TEST_URL = "http://www.gstatic.com/generate_204"
MAX_DEBUG_ERRORS = 10

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://")
port_queue = Queue()
for p in range(30800, 30800 + NUM_WORKERS):
    port_queue.put(p)

geo_cache: dict[str, str] = {}
geo_reader = geoip2.database.Reader(MMDB_PATH) if os.path.exists(MMDB_PATH) else None

debug_lock = threading.Lock()
debug_errors_printed = 0


def log_debug_error(msg: str):
    global debug_errors_printed
    with debug_lock:
        if debug_errors_printed < MAX_DEBUG_ERRORS:
            print(f"[DEBUG] {msg}")
            debug_errors_printed += 1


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
    """Вычисляет имя репозитория/подписки из URL источника."""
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
            resp = requests.get(url, timeout=12, headers={"User-Agent": "subcollector/2.1"})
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


def build_xray_outbound(link: str) -> tuple[dict | None, str]:
    try:
        if link.startswith("vmess://"):
            data = json.loads(decode_base64_safe(link[8:]))
            host = str(data.get("add", "")).strip()
            port = int(data.get("port", 0))
            if not host or not port:
                return None, ""

            out = {
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{
                            "id": data["id"],
                            "alterId": int(data.get("aid", 0)),
                            "security": data.get("scy", "auto"),
                        }],
                    }]
                },
            }
            stream = {"network": data.get("net", "tcp")}
            if data.get("tls") == "tls":
                stream["security"] = "tls"
                stream["tlsSettings"] = {
                    "serverName": data.get("sni") or data.get("host") or host,
                    "allowInsecure": True,
                }
            if data.get("net") == "ws":
                stream["wsSettings"] = {
                    "path": data.get("path", "/"),
                    "headers": {"Host": data.get("host", "")},
                }
            out["streamSettings"] = stream
            return out, host

        parsed = urlparse(link)
        params = parse_qs(parsed.query)
        get_p = lambda k, d="": params.get(k, [d])[0]
        host = (parsed.hostname or "").strip()
        port = parsed.port

        if link.startswith("vless://"):
            if not host or not port:
                return None, ""

            user = {
                "id": unquote(parsed.username or ""),
                "encryption": get_p("encryption", "none"),
            }
            flow = get_p("flow")
            if flow:
                user["flow"] = flow

            out = {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
            }
            net = get_p("type", "tcp")
            sec = get_p("security", "none")

            # Пропускаем reality без publicKey, чтобы xray не падал
            if sec == "reality" and not get_p("pbk"):
                return None, ""

            stream = {"network": net, "security": sec if sec in ("tls", "reality") else "none"}

            if sec == "tls":
                stream["tlsSettings"] = {
                    "serverName": get_p("sni") or host,
                    "allowInsecure": True,
                }
            elif sec == "reality":
                stream["realitySettings"] = {
                    "serverName": get_p("sni") or host,
                    "fingerprint": get_p("fp", "chrome"),
                    "publicKey": get_p("pbk"),
                    "shortId": get_p("sid"),
                    "spiderX": get_p("spx", "/"),
                }
            if net == "ws":
                stream["wsSettings"] = {
                    "path": unquote(get_p("path", "/")),
                    "headers": {"Host": get_p("host", "")},
                }
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": get_p("serviceName", "")}
            elif net in ("xhttp", "splithttp"):
                stream["network"] = "xhttp"
                stream["xhttpSettings"] = {
                    "path": unquote(get_p("path", "/")),
                    "host": get_p("host", ""),
                }
            out["streamSettings"] = stream
            return out, host

        if link.startswith("trojan://"):
            if not host or not port:
                return None, ""

            out = {
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": host,
                        "port": port,
                        "password": unquote(parsed.username or ""),
                    }]
                },
                "streamSettings": {
                    "network": get_p("type", "tcp"),
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": get_p("sni") or host,
                        "allowInsecure": True,
                    },
                },
            }
            return out, host

        if link.startswith("ss://"):
            if "@" in parsed.netloc:
                userinfo, server_part = parsed.netloc.rsplit("@", 1)
                decoded_user = decode_base64_safe(userinfo) if ":" not in userinfo else unquote(userinfo)
                method, password = decoded_user.split(":", 1)
                ss_host, ss_port = server_part.rsplit(":", 1)
            else:
                decoded = decode_base64_safe(parsed.netloc)
                creds, server_part = decoded.rsplit("@", 1)
                method, password = creds.split(":", 1)
                ss_host, ss_port = server_part.rsplit(":", 1)
            ss_host = ss_host.strip("[]")
            out = {
                "tag": "proxy",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": ss_host,
                        "port": int(ss_port),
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


def test_config(item: tuple[str, str]) -> tuple[str, int, str] | None:
    link, src_name = item
    outbound, host = build_xray_outbound(link)
    if not outbound:
        return None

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

        proc = subprocess.Popen(
            [XRAY_BIN, "run", "-c", tmp_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.8)

        if proc.poll() is not None:
            err = (proc.stderr.read() or proc.stdout.read() or "").strip().splitlines()
            short_err = err[-1] if err else f"exit code {proc.returncode}"
            log_debug_error(f"xray упал ({src_name}): {short_err[:120]}")
            return None

        proxies = {"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}
        t0 = time.monotonic()
        resp = requests.get(TEST_URL, proxies=proxies, timeout=TIMEOUT_SEC)
        ping_ms = int((time.monotonic() - t0) * 1000)

        if resp.status_code in (200, 204):
            country = detect_country(host)
            label = f"{country} | {src_name} | {ping_ms}ms"
            return (rename_config(link, label), ping_ms, label)
    except Exception as e:
        log_debug_error(f"прокси ошибка ({src_name}): {type(e).__name__}")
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
    if len(configs) > MAX_CONFIGS_TO_CHECK:
        configs = configs[:MAX_CONFIGS_TO_CHECK]
        print(f"Случайно выбрано для проверки: {MAX_CONFIGS_TO_CHECK}")

    alive = []
    with ThreadPoolExecutor(max_workers=NUM_WORKERS) as pool:
        futures = [pool.submit(test_config, cfg) for cfg in configs]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                renamed_link, ping_ms, label = res
                alive.append((ping_ms, renamed_link))
                print(f"[ALIVE] {label}")

    if not alive:
        print("\n[WARN] Живых конфигов не найдено — старые файлы output/ не перезаписаны.")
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

    print(f"\nГотово. Рабочих конфигов: {len(alive)}")


if __name__ == "__main__":
    main()
