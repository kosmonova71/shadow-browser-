"""Shared GTK/WebKit imports and small URL/media helpers.

Centralizes the ``gi`` boilerplate so mixin modules do not each repeat it.
"""
import sys
from urllib.parse import unquote, urlparse

import gi

try:
    gi.require_version("Gtk", "4.0")
    gi.require_version("WebKit", "6.0")
    gi.require_version("Gdk", "4.0")
    from gi.repository import (
        Gdk,
        GdkPixbuf,
        Gio,
        GLib,
        Gtk,
        Pango,
        WebKit,
    )
except (ValueError, ImportError) as exc:
    print(
        "Shadow Browser requires GTK 4 and WebKitGTK 6.0 "
        f"typelib libraries: {exc}",
        file=sys.stderr,
    )
    sys.exit(1)

try:
    gi.require_version("Gst", "1.0")
    from gi.repository import Gst
    GST_AVAILABLE = True
except (ValueError, ImportError):
    Gst = None
    GST_AVAILABLE = False

__all__ = [
    "GST_AVAILABLE",
    "_MASKED_LOCATION_CITIES",
    "_MEDIA_URL_EXTENSIONS",
    "GLib",
    "Gdk",
    "GdkPixbuf",
    "Gio",
    "Gst",
    "Gtk",
    "Pango",
    "WebKit",
    "_has_download_extension",
    "_is_media_url",
    "_url_path",
]

from browser_config import DOWNLOAD_EXTENSIONS

_MEDIA_URL_EXTENSIONS = (
    ".mp4", ".webm", ".m3u8", ".mpd", ".m3u",
    ".mp3", ".ogg", ".m4a", ".m4v",
)

_MASKED_LOCATION_CITIES = (
    ("New York", 40.7128, -74.0060),
    ("Los Angeles", 34.0522, -118.2437),
    ("Chicago", 41.8781, -87.6298),
    ("Toronto", 43.6532, -79.3832),
    ("Mexico City", 19.4326, -99.1332),
    ("Sao Paulo", -23.5505, -46.6333),
    ("Buenos Aires", -34.6037, -58.3816),
    ("Santiago", -33.4489, -70.6693),
    ("Lima", -12.0464, -77.0428),
    ("Bogota", 4.7110, -74.0721),
    ("London", 51.5074, -0.1278),
    ("Paris", 48.8566, 2.3522),
    ("Berlin", 52.5200, 13.4050),
    ("Madrid", 40.4168, -3.7038),
    ("Rome", 41.9028, 12.4964),
    ("Amsterdam", 52.3676, 4.9041),
    ("Stockholm", 59.3293, 18.0686),
    ("Oslo", 59.9139, 10.7522),
    ("Helsinki", 60.1699, 24.9384),
    ("Copenhagen", 55.6761, 12.5683),
    ("Dublin", 53.3498, -6.2603),
    ("Lisbon", 38.7223, -9.1393),
    ("Athens", 37.9838, 23.7275),
    ("Prague", 50.0755, 14.4378),
    ("Warsaw", 52.2297, 21.0122),
    ("Vienna", 48.2082, 16.3738),
    ("Zurich", 47.3769, 8.5417),
    ("Moscow", 55.7558, 37.6173),
    ("Istanbul", 41.0082, 28.9784),
    ("Cairo", 30.0444, 31.2357),
    ("Lagos", 6.5244, 3.3792),
    ("Nairobi", -1.2921, 36.8219),
    ("Dubai", 25.2048, 55.2708),
    ("Mumbai", 19.0760, 72.8777),
    ("Delhi", 28.6139, 77.2090),
    ("Bangkok", 13.7563, 100.5018),
    ("Singapore", 1.3521, 103.8198),
    ("Jakarta", -6.2088, 106.8456),
    ("Manila", 14.5995, 120.9842),
    ("Seoul", 37.5665, 126.9780),
    ("Tokyo", 35.6762, 139.6503),
    ("Sydney", -33.8688, 151.2093),
    ("Auckland", -36.8485, 174.7633),
)


def _url_path(url):
    try:
        return unquote(urlparse(url).path).lower()
    except (TypeError, ValueError):
        return ""


def _is_media_url(url):
    if not isinstance(url, str):
        return False
    path = _url_path(url).rstrip("/")
    return path.endswith(_MEDIA_URL_EXTENSIONS)


def _has_download_extension(url):
    return _url_path(url).endswith(tuple(DOWNLOAD_EXTENSIONS))
