import asyncio
import os
import random
import re
import ssl
import struct
import sys
import time
import urllib.request

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 443
TARGET_PORT = 443
ALIVE_CACHE_FILE = "alive_cache.txt"
TARGET_LIMIT = 6
EMERGENCY_SCAN_LIMIT = 1500
CHECK_TIMEOUT = 5.0
CONNECT_TIMEOUT = 6.0

PROXY_SOURCES = [
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all",
]

TEST_HOST = "dispatchosglobal.yuanshen.com"
EXIT_AFTER_SUCCESS_SECONDS = 3.0


def silence_socket_errors(loop, context):
    exc = context.get("exception")
    if isinstance(exc, (ConnectionResetError, BrokenPipeError, OSError)):
        return
    loop.default_exception_handler(context)


def parse_proxy_line(line: str):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    line = re.sub(r"^socks5h?://", "", line, flags=re.IGNORECASE)
    if "@" in line:
        line = line.split("@", 1)[1]
    match = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$", line)
    if not match:
        return None
    host, port = match.group(1), int(match.group(2))
    if not (1 <= port <= 65535):
        return None
    return host, port


def load_alive_cache():
    if not os.path.exists(ALIVE_CACHE_FILE):
        return []
    proxies = []
    seen = set()
    with open(ALIVE_CACHE_FILE, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parsed = parse_proxy_line(line)
            if parsed and parsed not in seen:
                seen.add(parsed)
                proxies.append(parsed)
    return proxies


def save_alive_cache(proxies):
    with open(ALIVE_CACHE_FILE, "w", encoding="utf-8") as f:
        for host, port in proxies[:TARGET_LIMIT]:
            f.write(f"socks5://{host}:{port}\n")


def fetch_public_proxies(max_candidates: int = 0):
    proxies = []
    seen = set()
    headers = {"User-Agent": "Mozilla/5.0"}
    for url in PROXY_SOURCES:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=8) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
            for line in raw.splitlines():
                parsed = parse_proxy_line(line)
                if parsed and parsed not in seen:
                    seen.add(parsed)
                    proxies.append(parsed)
        except Exception:
            continue
    if max_candidates > 0 and len(proxies) > max_candidates:
        random.shuffle(proxies)
        return proxies[:max_candidates]
    return proxies


async def socks5_connect(proxy_host: str, proxy_port: int, target_host: str, target_port: int, timeout: float):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port),
        timeout=timeout,
    )
    try:
        writer.write(b"\x05\x01\x00")
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if resp != b"\x05\x00":
            raise ConnectionError("SOCKS5 auth rejected")

        host_bytes = target_host.encode("idna")
        req = (
            b"\x05\x01\x00\x03"
            + bytes([len(host_bytes)])
            + host_bytes
            + struct.pack("!H", target_port)
        )
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        header = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if header[0] != 0x05 or header[1] != 0x00:
            raise ConnectionError(f"SOCKS5 connect failed: {header[1]}")

        atyp = header[3]
        if atyp == 0x01:
            await asyncio.wait_for(reader.readexactly(4 + 2), timeout=timeout)
        elif atyp == 0x03:
            addr_len = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
            await asyncio.wait_for(reader.readexactly(addr_len + 2), timeout=timeout)
        elif atyp == 0x04:
            await asyncio.wait_for(reader.readexactly(16 + 2), timeout=timeout)
        else:
            raise ConnectionError("Unsupported SOCKS5 ATYP")

        return reader, writer
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        raise


async def verify_tls_proxy(proxy_host: str, proxy_port: int, timeout: float = CHECK_TIMEOUT):
    start = time.perf_counter()
    writer = None
    try:
        reader, writer = await socks5_connect(proxy_host, proxy_port, TEST_HOST, TARGET_PORT, timeout)
        ctx = ssl.create_default_context()
        loop = asyncio.get_running_loop()
        transport = writer.transport
        protocol = transport.get_protocol()
        ssl_transport = await asyncio.wait_for(
            loop.start_tls(transport, protocol, ctx, server_hostname=TEST_HOST),
            timeout=timeout,
        )
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        try:
            ssl_transport.close()
        except Exception:
            pass
        return elapsed_ms
    except Exception:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass
        return None


async def revalidate_alive(existing_proxies):
    if not existing_proxies:
        return []
    print(f"[*] Проверка сохранённых прокси из {ALIVE_CACHE_FILE} ({len(existing_proxies)} шт.)...")
    tasks = [verify_tls_proxy(h, p, CHECK_TIMEOUT) for h, p in existing_proxies]
    results = await asyncio.gather(*tasks)
    valid = []
    for (h, p), ping in zip(existing_proxies, results):
        if ping is not None:
            valid.append((ping, h, p))
            print(f"   [ЖИВОЙ] {ping} мс | socks5://{h}:{p}")
        else:
            print(f"   [МЁРТВ] удалён | socks5://{h}:{p}")
    valid.sort(key=lambda x: x[0])
    return [(h, p) for _, h, p in valid]


async def update_proxies(max_candidates: int = 0, skip_revalidation: bool = False):
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(silence_socket_errors)

    if skip_revalidation:
        alive_kept = []
    else:
        existing = load_alive_cache()
        alive_kept = await revalidate_alive(existing)
    kept_set = set(alive_kept)

    if len(alive_kept) >= TARGET_LIMIT:
        save_alive_cache(alive_kept)
        print(f"\n[+] Достаточно живых прокси ({len(alive_kept)}/{TARGET_LIMIT}). Список обновлён!")
        return alive_kept

    needed = TARGET_LIMIT - len(alive_kept)
    limit_note = f" (выборка до {max_candidates} шт.)" if max_candidates > 0 else ""
    print(f"\n[*] Загрузка публичных списков SOCKS5{limit_note}, нужно добрать {needed} шт....")

    candidates = await asyncio.to_thread(fetch_public_proxies, max_candidates)
    candidates = [p for p in candidates if p not in kept_set]
    print(f"[*] Получено кандидатов: {len(candidates)}. Начинаю поиск быстрых серверов...\n")

    sem = asyncio.Semaphore(150)
    found_new = []
    stop_event = asyncio.Event()
    counter = 0

    async def worker(host, port):
        nonlocal counter
        if stop_event.is_set():
            return
        async with sem:
            if stop_event.is_set():
                return
            ping = await verify_tls_proxy(host, port, CHECK_TIMEOUT)
            if ping is not None and not stop_event.is_set():
                found_new.append((ping, host, port))
                counter += 1
                print(f"   [НОВЫЙ {counter:03d}] {ping} мс | socks5://{host}:{port}")
                if len(found_new) >= needed:
                    stop_event.set()

    tasks = [asyncio.create_task(worker(h, p)) for h, p in candidates]
    for fut in asyncio.as_completed(tasks):
        await fut
        if stop_event.is_set():
            for t in tasks:
                if not t.done():
                    t.cancel()
            break

    found_new.sort(key=lambda x: x[0])
    final_list = alive_kept + [(h, p) for _, h, p in found_new[:needed]]
    save_alive_cache(final_list)
    print(f"\n[+] Готово! Сохранено {len(final_list)} рабочих прокси в {ALIVE_CACHE_FILE}.")
    return final_list


def extract_sni(data: bytes):
    try:
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return None
        pos = 43
        session_id_len = data[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(data):
            return None
        cipher_suites_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2 + cipher_suites_len
        if pos + 1 > len(data):
            return None
        comp_methods_len = data[pos]
        pos += 1 + comp_methods_len
        if pos + 2 > len(data):
            return None
        ext_total_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2
        end = pos + ext_total_len
        while pos + 4 <= end and pos + 4 <= len(data):
            ext_type, ext_len = struct.unpack("!HH", data[pos:pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= len(data):
                name_len = struct.unpack("!H", data[pos + 3:pos + 5])[0]
                if pos + 5 + name_len <= len(data):
                    return data[pos + 5:pos + 5 + name_len].decode("ascii", errors="ignore")
            pos += ext_len
    except Exception:
        return None
    return None


async def pipe_data(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        while True:
            chunk = await reader.read(16384)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


class BridgeState:
    def __init__(self, proxies):
        self.proxies = list(proxies)
        self.pinned_proxy = None
        self.exit_scheduled = False
        self.refresh_lock = asyncio.Lock()


async def schedule_clean_exit():
    await asyncio.sleep(EXIT_AFTER_SUCCESS_SECONDS)
    print("[+] Авторизация пройдена. Завершаю работу моста для очистки hosts...")
    sys.stdout.flush()
    os._exit(0)


async def try_connect_from_pool(state: BridgeState, sni: str):
    candidates = []
    if state.pinned_proxy and state.pinned_proxy in state.proxies:
        candidates.append(state.pinned_proxy)
    for p in state.proxies:
        if p not in candidates:
            candidates.append(p)

    for proxy in list(candidates):
        ph, pp = proxy
        try:
            remote_reader, remote_writer = await socks5_connect(ph, pp, sni, TARGET_PORT, CONNECT_TIMEOUT)
            state.pinned_proxy = proxy
            return remote_reader, remote_writer, proxy
        except Exception:
            if state.pinned_proxy == proxy:
                state.pinned_proxy = None
            if proxy in state.proxies:
                state.proxies.remove(proxy)
                save_alive_cache(state.proxies)

    return None, None, None


async def handle_client(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter, state: BridgeState):
    try:
        first_chunk = await asyncio.wait_for(client_reader.read(4096), timeout=5.0)
        if not first_chunk:
            client_writer.close()
            return

        sni = extract_sni(first_chunk)
        if not sni:
            client_writer.close()
            return

        remote_reader, remote_writer, used_proxy = await try_connect_from_pool(state, sni)

        # Emergency fast refill (up to 1500 random candidates) if all cached proxies died mid-session
        if remote_writer is None and not state.proxies:
            async with state.refresh_lock:
                if not state.proxies:
                    print(f"[!] Все прокси из {ALIVE_CACHE_FILE} оказались неактивны. Запускаю аварийный добор (пул до {EMERGENCY_SCAN_LIMIT})...")
                    new_proxies = await update_proxies(max_candidates=EMERGENCY_SCAN_LIMIT, skip_revalidation=True)
                    state.proxies = list(new_proxies)
            if state.proxies:
                remote_reader, remote_writer, used_proxy = await try_connect_from_pool(state, sni)

        if remote_writer is None:
            print(f"[!] Не удалось подключиться к {sni} ни через один прокси.")
            client_writer.close()
            return

        print(f"[->] {sni} через socks5://{used_proxy[0]}:{used_proxy[1]}")
        remote_writer.write(first_chunk)
        await remote_writer.drain()

        if "yuanshen.com" in sni and not state.exit_scheduled:
            state.exit_scheduled = True
            asyncio.create_task(schedule_clean_exit())

        await asyncio.gather(
            pipe_data(client_reader, remote_writer),
            pipe_data(remote_reader, client_writer),
        )
    except Exception:
        try:
            client_writer.close()
        except Exception:
            pass


async def run_bridge():
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(silence_socket_errors)

    proxies = load_alive_cache()
    if not proxies:
        print(f"[!] Файл {ALIVE_CACHE_FILE} пуст или не найден. Запускаю быстрый поиск (пул до {EMERGENCY_SCAN_LIMIT})...")
        proxies = await update_proxies(max_candidates=EMERGENCY_SCAN_LIMIT, skip_revalidation=True)

    if not proxies:
        print("[!] Не удалось найти рабочие прокси. Проверьте интернет и запустите update_proxies.bat.")
        return

    state = BridgeState(proxies)
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, state),
        LISTEN_HOST,
        LISTEN_PORT,
    )
    print(f"[+] SNI-мост запущен на {LISTEN_HOST}:{LISTEN_PORT} | Загружено прокси: {len(proxies)}")
    print("[*] Ожидание запуска игры и запросов авторизации...")
    async with server:
        await server.serve_forever()


async def run_manual_update():
    await update_proxies(max_candidates=0, skip_revalidation=False)
    sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    if "--update-only" in sys.argv:
        asyncio.run(run_manual_update())
    else:
        asyncio.run(run_bridge())
