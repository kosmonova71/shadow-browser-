import ipaddress
import os
import re
import socket
import threading
import time
from urllib.parse import quote, urlparse

# Matches the 64 KiB ceiling enforced on navigation actions; real-world
# URLs (OAuth callbacks, signed links, long search queries) routinely
# exceed 2 KB and must not be silently dropped by policy checks.
MAX_URL_LENGTH = 65536
# WebKit/WHATWG treats "\" as "/" for special schemes and strips ASCII
# tab/newline, while urllib.parse keeps them verbatim — a parser
# differential that can hide an internal host from these checks.
_URL_HOSTILE_CHARS = re.compile(r"[\\\x00-\x1f\x7f]")
_LOCAL_HOSTNAMES = {"localhost", "localhost.localdomain"}
_LOCAL_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".corp",
    ".intranet",
    ".localdomain",
)
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::1/128",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
)


def _input_is_ip_literal(text):
    head = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    head = head.rsplit("@", 1)[-1]
    if head.startswith("["):
        host = head[1:].split("]", 1)[0]
    elif ":" in head and head.count(":") > 1:
        return False
    elif head.count(":") == 1:
        host = head.rsplit(":", 1)[0]
    else:
        host = head
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def normalize_navigation_url(raw_url, search_engine=None):
    if not raw_url or not isinstance(raw_url, str):
        return None
    url = raw_url.strip()
    if not url or len(url) > MAX_URL_LENGTH or _URL_HOSTILE_CHARS.search(url):
        return None
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        try:
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                return None
            if parsed.username is not None or parsed.password is not None:
                return None
        except ValueError:
            return None
    elif re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url):
        return None
    else:
        if (
            _input_is_ip_literal(url)
            or re.match(
                r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(:\d{1,5})?([/?#].*)?$", url
            )
        ):
            url = "https://" + url
        else:
            search_engine = search_engine or "https://duckduckgo.com/?q={}"
            if "{}" in search_engine:
                url = search_engine.replace("{}", quote(url))
            elif search_engine.rstrip().endswith(("q=", "query=", "p=")):
                url = search_engine + quote(url)
            else:
                separator = "&" if "?" in search_engine else "?"
                url = search_engine + separator + "q=" + quote(url)
    try:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return None
        if parsed.username is not None or parsed.password is not None:
            return None
    except ValueError:
        return None
    return url


def _address_is_internal(address):
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None and any(mapped in network for network in _PRIVATE_NETWORKS):
        return True
    return any(address in network for network in _PRIVATE_NETWORKS)


def _is_internal_host(hostname):
    if not hostname:
        return True
    host = hostname.lower().rstrip(".")
    if host in _LOCAL_HOSTNAMES or host.endswith(_LOCAL_HOST_SUFFIXES):
        return True
    addresses = []
    for candidate in (host, host.strip("[]"), host.replace("%25", "%")):
        try:
            addresses.append(ipaddress.ip_address(candidate))
            break
        except ValueError:
            continue
    if not addresses and re.fullmatch(r"[0-9a-fA-FxX.]+", host):
        try:
            addresses.append(ipaddress.IPv4Address(socket.inet_aton(host)))
        except (OSError, ValueError):
            pass
    if not addresses:
        return "." not in host
    return any(_address_is_internal(address) for address in addresses)


def is_safe_http_url(url, *, block_internal=False):
    if (
        not url
        or not isinstance(url, str)
        or len(url) > MAX_URL_LENGTH
        or _URL_HOSTILE_CHARS.search(url)
    ):
        return False
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return not block_internal or not _is_internal_host(parsed.hostname)


_RESOLUTION_CACHE_TTL = 15.0
_resolution_cache = {}
_resolution_cache_lock = threading.Lock()
_DNS_RESOLVE_TIMEOUT = 2.0


def _resolve_hostname_infos(hostname, timeout=_DNS_RESOLVE_TIMEOUT):
    """Run getaddrinfo off the calling thread with a bounded wait.

    Policy decisions run on the GTK main loop, so an unbounded
    getaddrinfo (slow/dead resolver) would freeze the UI. The lookup
    itself continues on a daemon thread; on timeout we raise
    TimeoutError so callers can fail closed.
    """
    outcome = {}

    def _worker():
        try:
            outcome["infos"] = socket.getaddrinfo(hostname, None)
        except Exception as exc:
            outcome["error"] = exc

    worker = threading.Thread(
        target=_worker, daemon=True, name="dns-resolve"
    )
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise TimeoutError("DNS resolution timed out")
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("infos", [])


def _hostname_resolves_to_private(hostname):
    # AUDIT: TOCTOU / DNS-rebinding gap — this verdict is checked at
    # policy-decision time, but WebKit resolves the hostname again when
    # it actually connects. A hostile DNS server can answer "public" for
    # the check and "private" for the connect. The 15s cache also serves
    # a stale verdict across TTL expiry of the attacker's record. Fully
    # closing this needs enforcement at the network layer (e.g. forcing
    # all traffic through a proxy that re-validates, or pinning the
    # resolved address). Also: the getaddrinfo runs on a helper thread
    # but callers still block up to _DNS_RESOLVE_TIMEOUT (2s) on the
    # GTK thread per uncached hostname.
    if not hostname:
        return False
    now = time.monotonic()
    with _resolution_cache_lock:
        cached = _resolution_cache.get(hostname)
        if cached is not None and now - cached[1] < _RESOLUTION_CACHE_TTL:
            return cached[0]
    literal = None
    try:
        literal = ipaddress.ip_address(hostname.strip("[]").split("%", 1)[0])
    except ValueError:
        pass
    if literal is not None:
        result = _address_is_internal(literal)
    else:
        result = False
        try:
            infos = _resolve_hostname_infos(hostname)
        except TimeoutError:
            result = True
            infos = []
        except OSError:
            result = True
            infos = []
        for info in infos:
            try:
                address = ipaddress.ip_address(info[4][0])
            except (ValueError, IndexError):
                continue
            if _address_is_internal(address):
                result = True
                break
    with _resolution_cache_lock:
        if len(_resolution_cache) >= 4096:
            _resolution_cache.clear()
        _resolution_cache[hostname] = (result, now)
    return result


def is_safe_download_url(url):
    if not is_safe_http_url(url, block_internal=True):
        return False
    try:
        hostname = urlparse(url).hostname
    except ValueError:
        return False
    return not _hostname_resolves_to_private(hostname)


def safe_filename(filename):
    filename = os.path.basename(filename or "")
    filename = filename.split("?", 1)[0].split("#", 1)[0]
    filename = re.sub(r"[^\w\-_. ]", "_", filename, flags=re.UNICODE).strip(" .")
    if filename in {".", ".."}:
        filename = ""
    return filename[:255] or "download"


# Serializes download destination selection across every download path
# (manual requests-based downloads and WebKit decide-destination
# callbacks) so two downloads cannot pick the same target path.
FILEPATH_LOCK = threading.Lock()


def unique_filepath(directory, filename):
    filename = safe_filename(filename)
    base_name, extension = os.path.splitext(filename)
    candidate = os.path.join(str(directory), filename)
    counter = 1
    while os.path.exists(candidate) or os.path.exists(candidate + ".part"):
        candidate = os.path.join(directory, f"{base_name}_{counter}{extension}")
        counter += 1
    return candidate
