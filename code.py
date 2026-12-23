import base64
import json
import os
import re
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from queue import Queue
from urllib.parse import parse_qs, unquote, urlparse

import requests

SOURCES_FILE = "freesources.txt"
OUTPUT_DIR = "output"
SINGBOX_BIN = "sing-box"
NUM_WORKERS = 5
TIMEOUT_SEC = 5
MAX_CONFIGS_TO_CHECK = 300  # Ограничение, чтобы не упереться в лимиты GitHub Actions
TEST_URL = "http://www.gstatic.com/generate_204"

SUPPORTED_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://")
port_queue = Queue()
for p in range(20800, 20800 + NUM_WORKERS):
    port_queue.put(p)


def decode_base64_safe(data: str) -> str:
    data = data.strip()
    padding = len(data) % 4
    if padding:
        data += "=" * (4 - padding)
    try:
        return base64.b64decode(data).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def fetch_sources() -> list[str]:
    if not os.path.exists(SOURCES_FILE):
        print(f"Файл {SOURCES_FILE} не найден.")
        return []

    with open(SOURCES_FILE, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    configs = set()
    for url in urls:
        try:
            resp = requests.get(url, timeout=10, headers={"User-Agent": "subcollector/1.0"})
            if resp.status_code != 200 or not resp.text.strip():
                print(f"[SKIP] Нерабочий источник: {url} (HTTP {resp.status_code})")
                continue

            text = resp.text.strip()
            # Если ответ похож на Base64 — декодируем
            if "://" not in text[:200]:
                decoded = decode_base64_safe(text)
                if "://" in decoded:
                    text = decoded

            found = 0
            for line in text.splitlines():
                line = line.strip()
                if line.startswith(SUPPORTED_SCHEMES):
                    configs.add(line)
                    found += 1
            print(f"[OK] {url} -> найдено {found} конфигов")
        except Exception as e:
            print(f"[FAIL] {url} -> {e}")

    return list(configs)


def build_outbound(link: str) -> dict | None:
    """Конвертирует популярные URI-схемы в outbound-объект для sing-box."""
    try:
        if link.startswith("vmess://"):
            raw = decode_base64_safe(link[8:])
            data = json.loads(raw)
            out = {
                "type": "vmess",
                "tag": "proxy",
                "server": data["add"],
                "server_port": int(data["port"]),
                "uuid": data["id"],
                "security": data.get("scy", "auto"),
                "alter_id": int(data.get("aid", 0)),
            }
            if data.get("tls") == "tls":
                out["tls"] = {"enabled": True, "server_name": data.get("sni") or data.get("host") or data["add"], "insecure": True}
            if data.get("net") == "ws":
                out["transport"] = {"type": "ws", "path": data.get("path", "/"), "headers": {"Host": data.get("host", "")}}
            return out

        parsed = urlparse(link)
        params = parse_qs(parsed.query)
        get_p = lambda k, d="": params.get(k, [d])[0]

        if link.startswith("vless://"):
            out = {
                "type": "vless",
                "tag": "proxy",
                "server": parsed.hostname,
                "server_port": parsed.port,
                "uuid": unquote(parsed.username or ""),
            }
            if get_p("security") in ("tls", "reality"):
                tls = {"enabled": True, "server_name": get_p("sni") or parsed.hostname, "insecure": True}
                if get_p("security") == "reality":
                    tls["reality"] = {"enabled": True, "public_key": get_p("pbk"), "short_id": get_p("sid")}
                    tls["utls"] = {"enabled": True, "fingerprint": get_p("fp", "chrome")}
                out["tls"] = tls
            if get_p("type") == "ws":
                out["transport"] = {"type": "ws", "path": unquote(get_p("path", "/")), "headers": {"Host": get_p("host", "")}}
            elif get_p("type") == "grpc":
                out["transport"] = {"type": "grpc", "service_name": get_p("serviceName", "")}
            return out

        if link.startswith("trojan://"):
            out = {
                "type": "trojan",
                "tag": "proxy",
                "server": parsed.hostname,
                "server_port": parsed.port,
                "password": unquote(parsed.username or ""),
                "tls": {"enabled": True, "server_name": get_p("sni") or parsed.hostname, "insecure": True},
            }
            if get_p("type") == "ws":
                out["transport"] = {"type": "ws", "path": unquote(get_p("path", "/")), "headers": {"Host": get_p("host", "")}}
            return out

        if link.startswith("ss://"):
            if "@" in parsed.netloc:
                userinfo, server_part = parsed.netloc.rsplit("@", 1)
                decoded_user = decode_base64_safe(userinfo) if ":" not in userinfo else unquote(userinfo)
                method, password = decoded_user.split(":", 1)
                host, port = server_part.rsplit(":", 1)
            else:
                decoded = decode_base64_safe(parsed.netloc)
                creds, server_part = decoded.rsplit("@", 1)
                method, password = creds.split(":", 1)
                host, port = server_part.rsplit(":", 1)
            return {
                "type": "shadowsocks",
                "tag": "proxy",
                "server": host.strip("[]"),
                "server_port": int(port),
                "method": method,
                "password": password,
            }
    except Exception:
        return None
    return None


def test_config(link: str) -> tuple[str, int] | None:
    outbound = build_outbound(link)
    if not outbound:
        return None

    port = port_queue.get()
    config = {
        "log": {"level": "error"},
        "inbounds": [{"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [outbound],
    }

    proc = None
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(config, tf)
            tmp_path = tf.name

        proc = subprocess.Popen(
            [SINGBOX_BIN, "run", "-c", tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.35)  # Короткая пауза на старт ядра

        proxies = {"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}
        t0 = time.monotonic()
        r = requests.get(TEST_URL, proxies=proxies, timeout=TIMEOUT_SEC)
        latency_ms = int((time.monotonic() - t0) * 1000)

        if r.status_code in (200, 204):
            return (link, latency_ms)
    except Exception:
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
    configs = fetch_sources()
    print(f"\nВсего уникальных конфигов: {len(configs)}")

    if len(configs) > MAX_CONFIGS_TO_CHECK:
        configs = configs[:MAX_CONFIGS_TO_CHECK]
        print(f"Ограничено для проверки: {MAX_CONFIGS_TO_CHECK}")

    working = []
    with ThreadPoolExecutor(max_workers=NUM_WORKERS) as executor:
        futures = {executor.submit(test_config, cfg): cfg for cfg in configs}
        for future in as_completed(futures):
            res = future.result()
            if res:
                link, ping = res
                working.append((ping, link))
                print(f"[ALIVE] {ping} ms | {link[:45]}...")

    working.sort(key=lambda x: x[0])
    plain_text = "\n".join(link for _, link in working)
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("utf-8")

    with open(os.path.join(OUTPUT_DIR, "sub.txt"), "w", encoding="utf-8") as f:
        f.write(plain_text)

    with open(os.path.join(OUTPUT_DIR, "sub_base64.txt"), "w", encoding="utf-8") as f:
        f.write(b64_text)

    print(f"\nГотово! Рабочих конфигов: {len(working)}")


if __name__ == "__main__":
    main()
