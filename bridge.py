import asyncio
import os
import random
import ssl
import subprocess
import time
import aiohttp
from python_socks.async_.asyncio import Proxy

LOCAL_PORT = 443
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "bridge.log")
CACHE_FILE = os.path.join(BASE_DIR, "proxies_cache.txt")
ALIVE_FILE = os.path.join(BASE_DIR, "alive_cache.txt")

TARGET_DISPATCH = "dispatchosglobal." + "yuanshen.com"
H_JSD = "https://cdn." + "jsdelivr.net/gh/"
PROXY_SOURCES = [
    H_JSD + "TheSpeedX/PROXY-List@master/socks5.txt",
    H_JSD + "monosans/proxy-list@main/proxies/socks5.txt",
    H_JSD + "hookzof/socks5_list@master/proxy.txt",
]

active_connections = 0
last_activity_time = 0.0
bytes_received_from_server = 0
dispatch_seen = False
proxy_pool = []
alive_proxies = []
pinned_proxy = None

def log(msg):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(msg + "\n")

def extract_sni(data):
    try:
        if len(data) < 43 or data[0] != 0x16:
            return None
        pos = 43
        pos += 1 + data[pos]
        pos += 2 + int.from_bytes(data[pos:pos+2], "big")
        pos += 1 + data[pos]
        end = pos + 2 + int.from_bytes(data[pos:pos+2], "big")
        pos += 2
        while pos + 4 <= end:
            ext_type = int.from_bytes(data[pos:pos+2], "big")
            ext_len = int.from_bytes(data[pos+2:pos+4], "big")
            pos += 4
            if ext_type == 0x0000:
                name_len = int.from_bytes(data[pos+3:pos+5], "big")
                return data[pos+5:pos+5+name_len].decode("ascii")
            pos += ext_len
    except Exception:
        pass
    return None

def is_any_target_running():
    output = subprocess.check_output(
        'tasklist /nh',
        shell=True,
        creationflags=0x08000000
    ).decode('cp866', errors='ignore')
    return ("GenshinImpact.exe" in output) or ("launcher.exe" in output)

def is_game_running():
    output = subprocess.check_output(
        'tasklist /fi "imagename eq GenshinImpact.exe" /nh',
        shell=True,
        creationflags=0x08000000
    ).decode('cp866', errors='ignore')
    return "GenshinImpact.exe" in output

def save_alive():
    with open(ALIVE_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(alive_proxies[:10]))

async def load_proxies():
    global proxy_pool, alive_proxies
    if os.path.exists(ALIVE_FILE) and (time.time() - os.path.getmtime(ALIVE_FILE) < 1200):
        with open(ALIVE_FILE, "r", encoding="utf-8") as f:
            alive_proxies = [line.strip() for line in f if line.strip()]
        if alive_proxies:
            log(f"Загружены свежие прокси: {len(alive_proxies)}")

    if os.path.exists(CACHE_FILE) and (time.time() - os.path.getmtime(CACHE_FILE) < 21600):
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            proxy_pool = [line.strip() for line in f if line.strip()]
        if proxy_pool:
            return

    proxies = []
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=6)) as session:
        for url in PROXY_SOURCES:
            try:
                async with session.get(url) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        for line in text.splitlines():
                            line = line.strip()
                            if ":" in line and not line.startswith("#"):
                                proxies.append(f"socks5://{line}")
            except Exception:
                continue
    proxy_pool = list(dict.fromkeys(proxies))
    if proxy_pool:
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(proxy_pool))

async def verify_tls_proxy(proxy_url):
    proxy = Proxy.from_url(proxy_url)
    sock = await asyncio.wait_for(
        proxy.connect(dest_host=TARGET_DISPATCH, dest_port=443),
        timeout=2.5
    )
    ssl_ctx = ssl.create_default_context()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            sock=sock,
            ssl=ssl_ctx,
            server_hostname=TARGET_DISPATCH
        ),
        timeout=2.5
    )
    writer.write(f"GET / HTTP/1.1\r\nHost: {TARGET_DISPATCH}\r\nConnection: close\r\n\r\n".encode())
    await writer.drain()
    resp = await asyncio.wait_for(reader.read(64), timeout=2.5)
    writer.close()
    if not resp.startswith(b"HTTP/"):
        raise ValueError("No HTTP")

async def warmup_worker():
    if len(alive_proxies) >= 5:
        return
    while not proxy_pool:
        await asyncio.sleep(0.1)
    sem = asyncio.Semaphore(100)
    sample = random.sample(proxy_pool, min(800, len(proxy_pool)))

    async def probe(p):
        if len(alive_proxies) >= 6:
            return
        async with sem:
            if len(alive_proxies) >= 6:
                return
            try:
                await verify_tls_proxy(p)
                if p not in alive_proxies:
                    alive_proxies.append(p)
                    save_alive()
                    log(f"Найден рабочий TLS-прокси: {p}")
            except Exception:
                pass

    await asyncio.gather(*(probe(p) for p in sample))

async def connect_via_proxy(proxy_url, target_host):
    proxy = Proxy.from_url(proxy_url)
    sock = await asyncio.wait_for(
        proxy.connect(dest_host=target_host, dest_port=443),
        timeout=3.0
    )
    return proxy_url, sock

async def race_connect(target_host):
    global pinned_proxy
    if pinned_proxy:
        try:
            return await connect_via_proxy(pinned_proxy, target_host)
        except Exception:
            if pinned_proxy in alive_proxies:
                alive_proxies.remove(pinned_proxy)
                save_alive()
            pinned_proxy = None

    while not proxy_pool and not alive_proxies:
        await asyncio.sleep(0.1)

    candidates = list(alive_proxies[:6])
    if proxy_pool:
        candidates.extend(random.sample(proxy_pool, min(35, len(proxy_pool))))

    tasks = [asyncio.create_task(connect_via_proxy(p, target_host)) for p in candidates]
    for task in asyncio.as_completed(tasks):
        try:
            proxy_url, sock = await task
            for t in tasks:
                if t is not task:
                    t.cancel()
            pinned_proxy = proxy_url
            if proxy_url not in alive_proxies:
                alive_proxies.insert(0, proxy_url)
                save_alive()
            return proxy_url, sock
        except Exception:
            continue
    return None, None

async def watch_completion():
    miss_count = 0
    seen_target = False
    start_time = time.time()
    game_started = False

    while True:
        await asyncio.sleep(2.0)
        if is_game_running():
            game_started = True

        if not game_started and (time.time() - start_time >= 180.0):
            log("Игра не запущена за 3 минуты, автовыход.")
            os._exit(0)

        if is_any_target_running():
            seen_target = True
            miss_count = 0
        elif seen_target:
            miss_count += 1
            if miss_count >= 3:
                log("Лаунчер и игра закрыты, выход.")
                os._exit(0)

        if dispatch_seen and active_connections == 0:
            if time.time() - last_activity_time >= 2.0:
                log("Авторизация и загрузка завершены (2 сек тишины), выход.")
                os._exit(0)

async def handle_client(reader, writer):
    global active_connections, last_activity_time, bytes_received_from_server, dispatch_seen, pinned_proxy
    active_connections += 1
    last_activity_time = time.time()
    used_proxy = None
    session_rx = 0

    try:
        first_chunk = await asyncio.wait_for(reader.read(8192), timeout=4.0)
        if not first_chunk:
            writer.close()
            return

        target_host = extract_sni(first_chunk) or TARGET_DISPATCH
        if "yuanshen.com" in target_host:
            dispatch_seen = True
        log(f"Запрос -> {target_host}")

        used_proxy, sock = await race_connect(target_host)
        if not sock:
            log(f"Не удалось пробить {target_host}")
            writer.close()
            return

        log(f"Канал открыт через {used_proxy}")
        remote_reader, remote_writer = await asyncio.open_connection(sock=sock)
        remote_writer.write(first_chunk)
        await remote_writer.drain()

        async def pipe_c2s():
            try:
                while True:
                    data = await reader.read(8192)
                    if not data:
                        break
                    remote_writer.write(data)
                    await remote_writer.drain()
            except Exception:
                pass
            finally:
                try:
                    remote_writer.close()
                except Exception:
                    pass

        async def pipe_s2c():
            nonlocal session_rx
            global bytes_received_from_server
            try:
                while True:
                    data = await remote_reader.read(8192)
                    if not data:
                        break
                    session_rx += len(data)
                    bytes_received_from_server += len(data)
                    writer.write(data)
                    await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        await asyncio.gather(pipe_c2s(), pipe_s2c())

        if session_rx == 0 and used_proxy:
            log(f"Прокси {used_proxy} пустой, сбрасываю.")
            if used_proxy == pinned_proxy:
                pinned_proxy = None
            if used_proxy in alive_proxies:
                alive_proxies.remove(used_proxy)
                save_alive()
    except Exception as e:
        log(f"Сбой: {repr(e)}")
        if used_proxy == pinned_proxy:
            pinned_proxy = None
        if used_proxy and used_proxy in alive_proxies:
            alive_proxies.remove(used_proxy)
            save_alive()
    finally:
        active_connections -= 1
        last_activity_time = time.time()
        try:
            writer.close()
        except Exception:
            pass

async def main():
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write("=== Старт стабильного моста ===\n")
    try:
        server = await asyncio.start_server(handle_client, "127.0.0.1", LOCAL_PORT)
        await load_proxies()
        asyncio.create_task(warmup_worker())
        asyncio.create_task(watch_completion())
        async with server:
            await server.serve_forever()
    except Exception as e:
        log(f"Ошибка старта: {repr(e)}")

if __name__ == "__main__":
    asyncio.run(main())
