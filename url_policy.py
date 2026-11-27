import ipaddress
import os
import re
import socket
from urllib.parse import quote, urlparse

MAX_URL_LENGTH = 2048
_LOCAL_HOSTNAMES = {"localhost", "localhost.localdomain"}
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
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


def normalize_navigation_url(raw_url, search_engine=None):
    if not raw_url or not isinstance(raw_url, str):
        return None
    url = raw_url.strip()
    if not url or len(url) > MAX_URL_LENGTH:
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
        if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}([/?#].*)?$", url) or url.startswith("."):
            url = "https://" + url
        else:
            search_engine = search_engine or "https://duckduckgo.com/?q={}"
            if "{}" in search_engine:
                url = search_engine.replace("{}", quote(url))
            else:
                url = search_engine + quote(url)
    try:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return None
        if parsed.username is not None or parsed.password is not None:
            return None
    except ValueError:
        return None
    return url


def _is_internal_host(hostname):
    if not hostname:
        return True
    host = hostname.lower().rstrip(".")
    if host in _LOCAL_HOSTNAMES:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            address = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return False
    return any(address in network for network in _PRIVATE_NETWORKS)


def is_safe_http_url(url, *, block_internal=False):
    if not url or not isinstance(url, str) or len(url) > MAX_URL_LENGTH:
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


def _hostname_resolves_to_private(hostname):
    if not hostname:
        return False
    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError:
        return False
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except (ValueError, IndexError):
            continue
        if any(address in network for network in _PRIVATE_NETWORKS):
            return True
    return False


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


def unique_filepath(directory, filename):
    filename = safe_filename(filename)
    base_name, extension = os.path.splitext(filename)
    candidate = os.path.join(str(directory), filename)
    counter = 1
    while os.path.exists(candidate):
        candidate = os.path.join(directory, f"{base_name}_{counter}{extension}")
        counter += 1
    return candidate
