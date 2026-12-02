"""Favicon fetching, caching, and tab/bookmark icon updates.

Methods in this module are mixed into ``ShadowBrowser`` (see
``shadowbrowser.py``); they share its instance state via ``self``.
"""
import base64
import hashlib
import os
import threading
import time
import urllib.parse

from browser_common import (
    Gdk,
    GdkPixbuf,
    Gio,
    GLib,
    Gtk,
)
from browser_config import (
    BROWSER_USER_AGENT,
    DATA_DIR,
    log,
)
from url_policy import (
    is_safe_http_url,
)

_FAVICON_DISK_CACHE_LIMIT = 5000


class FaviconsMixin:
    def _texture_from_favicon_data(self, favicon):
        if not favicon:
            return None
        cache_key = favicon if isinstance(favicon, str) else None
        with self.favicon_lock:
            if cache_key is not None:
                cached = self._bookmark_icon_cache.get(cache_key)
                if cached is not None:
                    self._bookmark_icon_cache.move_to_end(cache_key)
                    return cached
        try:
            if isinstance(favicon, str) and favicon.startswith("data:image/"):
                encoded = favicon.split(",", 1)[1]
            else:
                encoded = favicon
            if not isinstance(encoded, str):
                return None
            padding = len(encoded) % 4
            if padding:
                encoded += "=" * (4 - padding)
            image_data = base64.b64decode(encoded)
            bytes_data = GLib.Bytes.new(image_data)
            stream = Gio.MemoryInputStream.new_from_bytes(bytes_data)
            try:
                pixbuf = GdkPixbuf.Pixbuf.new_from_stream(stream, None)
            finally:
                stream.close()
            if not pixbuf:
                return None
            if pixbuf.get_width() != 16 or pixbuf.get_height() != 16:
                pixbuf = pixbuf.scale_simple(
                    16, 16, GdkPixbuf.InterpType.BILINEAR
                )
            n_channels = pixbuf.get_n_channels()
            if pixbuf.get_bits_per_sample() != 8:
                return None
            if n_channels == 4:
                fmt = (
                    Gdk.MemoryFormat.R8G8B8A8
                    if pixbuf.get_has_alpha()
                    else Gdk.MemoryFormat.R8G8B8X8
                )
            elif n_channels == 3:
                fmt = Gdk.MemoryFormat.R8G8B8
            else:
                return None
            texture = Gdk.MemoryTexture.new(
                pixbuf.get_width(),
                pixbuf.get_height(),
                fmt,
                GLib.Bytes.new(pixbuf.get_pixels()),
                pixbuf.get_rowstride(),
            )
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
            return None
        if cache_key is not None:
            with self.favicon_lock:
                self._bookmark_icon_cache[cache_key] = texture
                self._bookmark_icon_cache.move_to_end(cache_key)
                while len(self._bookmark_icon_cache) > 256:
                    self._bookmark_icon_cache.popitem(last=False)
        return texture
    def _on_favicon_changed(self, webview, param):
        if not webview or not hasattr(webview, 'get_uri'):
            return
        url = webview.get_uri()
        if not url:
            return
        favicon = webview.get_property("favicon")
        if not favicon:
            return
        self._store_favicon(url.lower().strip(), favicon)
        current_tab = self.webview_to_tab.get(webview)
        if current_tab:
            GLib.idle_add(self._update_tab_favicon, current_tab, favicon)
        if hasattr(self, 'bookmarks'):
            self._update_bookmark_favicon(url, favicon)
    def set_tab_favicon_from_fetch(self, webview, favicon):
        current_tab = self.webview_to_tab.get(webview)
        if current_tab and favicon:
            GLib.idle_add(self._update_tab_favicon, current_tab, favicon)
    def set_tab_favicon(self, tab, paintable):
        if getattr(tab, "label_box", None) is None:
            return
        if paintable:
            if not hasattr(tab, "favicon_widget") or not tab.favicon_widget:
                tab.favicon_widget = Gtk.Image()
                tab.favicon_widget.set_size_request(16, 16)
                tab.label_box.prepend(tab.favicon_widget)
            tab.favicon_widget.set_from_paintable(paintable)
            tab.favicon = paintable
            tab.favicon_widget.set_visible(True)
        else:
            self._set_fallback_favicon(tab)
    def _update_bookmark_favicon(self, url, favicon):
        if not url or not favicon or not hasattr(self, 'bookmarks'):
            return
        url_key = url.lower().strip()
        bookmark_index = next(
            (
                i for i, bookmark in enumerate(self.bookmarks)
                if isinstance(bookmark, dict)
                and str(bookmark.get('url') or '').lower().strip() == url_key
            ),
            None,
        )
        if bookmark_index is None:
            return
        try:
            if isinstance(favicon, (bytes, bytearray)):
                bytes_data = bytes(favicon)
            elif isinstance(favicon, GLib.Bytes):
                bytes_data = favicon.get_data()
            else:
                bytes_data = self._paintable_to_png_bytes(favicon)
            if not bytes_data:
                return
            base64_data = base64.b64encode(bytes_data).decode('utf-8')
            if not base64_data:
                return
            self.bookmarks[bookmark_index]['favicon'] = base64_data
            self._save_bookmarks()
            if hasattr(self, 'bookmark_menu'):
                GLib.idle_add(self.update_bookmarks_menu, self.bookmark_menu)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def _update_tab_favicon(self, tab, favicon):
        if not favicon or getattr(tab, "label_box", None) is None:
            return
        try:
            if not hasattr(tab, "favicon_widget") or not tab.favicon_widget:
                tab.favicon_widget = Gtk.Image()
                tab.favicon_widget.set_size_request(16, 16)
                tab.label_box.prepend(tab.favicon_widget)
                tab.favicon_widget.set_visible(True)
            tab.favicon_widget.set_visible(True)
            if isinstance(favicon, (Gdk.Texture, Gdk.Paintable)):
                tab.favicon_widget.set_from_paintable(favicon)
                tab.favicon = favicon
            elif isinstance(favicon, (bytes, bytearray, GLib.Bytes)):
                try:
                    data = favicon.get_data() if hasattr(favicon, "get_data") else favicon
                    gbytes = GLib.Bytes.new(data)
                    texture = Gdk.Texture.new_from_bytes(gbytes)
                    tab.favicon_widget.set_from_paintable(texture)
                    tab.favicon = texture
                except Exception:
                    self._set_fallback_favicon(tab)
            elif isinstance(favicon, GdkPixbuf.Pixbuf):
                tab.favicon_widget.set_from_pixbuf(favicon)
                tab.favicon = favicon
            else:
                try:
                    if hasattr(favicon, 'get_paintable'):
                        paintable = favicon.get_paintable()
                        tab.favicon_widget.set_from_paintable(paintable)
                        tab.favicon = paintable
                    else:
                        tab.favicon_widget.set_from_paintable(favicon)
                        tab.favicon = favicon
                except Exception:
                    self._set_fallback_favicon(tab)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def _get_favicon_cache_path(self, url):
        cache_dir = os.path.join(DATA_DIR, "favicons")
        os.makedirs(cache_dir, exist_ok=True)
        filename = hashlib.sha1(url.encode("utf-8")).hexdigest() + ".png"
        return os.path.join(cache_dir, filename)
    def _note_favicon_disk_write(self):
        self._favicon_disk_writes = getattr(self, "_favicon_disk_writes", 0) + 1
        if self._favicon_disk_writes % 100 == 0:
            self._prune_favicon_disk_cache()
    def _prune_favicon_disk_cache(self):
        try:
            cache_dir = os.path.join(DATA_DIR, "favicons")
            entries = []
            with os.scandir(cache_dir) as it:
                for entry in it:
                    if not entry.name.endswith(".png"):
                        continue
                    try:
                        entries.append((entry.stat().st_mtime, entry.path))
                    except OSError:
                        continue
            excess = len(entries) - _FAVICON_DISK_CACHE_LIMIT
            if excess <= 0:
                return
            entries.sort(key=lambda item: item[0])
            for _mtime, path in entries[:excess]:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        except OSError:
            pass
    def _read_cached_favicon_bytes(self, url):
        if getattr(self, "incognito_mode", False):
            return None
        cache_path = self._get_favicon_cache_path(url)
        try:
            if os.path.exists(cache_path):
                with open(cache_path, "rb") as f:
                    return f.read()
        except (FileNotFoundError, PermissionError, OSError):
            return None
        return None
    def _texture_from_bytes(self, data):
        if not data:
            return None
        if not isinstance(data, GLib.Bytes):
            data = GLib.Bytes.new(data)
        try:
            return Gdk.Texture.new_from_bytes(data)
        except Exception:
            log.debug("PNG texture decode failed, trying pixbuf", exc_info=True)
        try:
            stream = Gio.MemoryInputStream.new_from_bytes(data)
            try:
                pixbuf = GdkPixbuf.Pixbuf.new_from_stream(stream, None)
            finally:
                stream.close()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
            return None
        if pixbuf is None:
            return None
        try:
            success, buffer = pixbuf.save_to_bufferv("png", [], [])
            if success and buffer:
                return Gdk.Texture.new_from_bytes(GLib.Bytes.new(buffer))
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        return None
    def _save_favicon_to_cache(self, url, texture_or_data):
        cache_path = self._get_favicon_cache_path(url)
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        try:
            if isinstance(texture_or_data, (bytes, bytearray)):
                with open(cache_path, "wb") as f:
                    f.write(texture_or_data)
                os.chmod(cache_path, 0o600)
                return True
            elif hasattr(texture_or_data, "get_bytes"):
                gbytes = texture_or_data.get_bytes()
                if gbytes:
                    with open(cache_path, "wb") as f:
                        f.write(gbytes.get_data())
                    os.chmod(cache_path, 0o600)
                    return True
        except Exception:
            return False
    def _store_favicon(self, cache_key, texture):
        with self.favicon_lock:
            self.favicon_cache[cache_key] = texture
            self.favicon_cache.move_to_end(cache_key)
            while len(self.favicon_cache) > 512:
                self.favicon_cache.popitem(last=False)
    def _finish_favicon(self, cache_key, texture):
        if getattr(self, "_shutting_down", False):
            with self.favicon_lock:
                self._favicon_pending.pop(cache_key, None)
            return
        if texture is not None:
            self._store_favicon(cache_key, texture)
        with self.favicon_lock:
            callbacks = self._favicon_pending.pop(cache_key, [])
        for callback in callbacks:
            GLib.idle_add(callback, texture)
    def get_favicon(self, url, callback=None):
        if not url or not isinstance(url, str):
            if callback:
                GLib.idle_add(callback, None)
            return None
        cache_key = url.lower().strip()
        with self.favicon_lock:
            cached = self.favicon_cache.get(cache_key)
            if cached is not None:
                self.favicon_cache.move_to_end(cache_key)
        if cached is not None:
            if callback:
                GLib.idle_add(callback, cached)
            return cached
        with self.favicon_lock:
            pending = self._favicon_pending.setdefault(cache_key, [])
            already_pending = bool(pending)
            if callback:
                pending.append(callback)
        if not already_pending:
            def load_favicon_async():
                if getattr(self, "_shutting_down", False):
                    self._finish_favicon(cache_key, None)
                    return
                try:
                    from_disk_cache = False
                    data = self._read_cached_favicon_bytes(cache_key)
                    if data:
                        from_disk_cache = True
                    else:
                        data = self._fetch_favicon_bytes(url)
                    def deliver():
                        texture = self._texture_from_bytes(data) if data else None
                        if (
                            texture is not None
                            and data
                            and not from_disk_cache
                            and not getattr(self, "incognito_mode", False)
                        ):
                            try:
                                cache_path = self._get_favicon_cache_path(cache_key)
                                os.makedirs(
                                    os.path.dirname(cache_path), exist_ok=True
                                )
                                with open(cache_path, "wb") as f:
                                    f.write(data)
                                os.chmod(cache_path, 0o600)
                            except Exception:
                                log.debug("Exception suppressed", exc_info=True)
                            self._note_favicon_disk_write()
                        self._finish_favicon(cache_key, texture)
                    GLib.idle_add(deliver)
                except Exception:
                    log.debug("Favicon fetch crashed for %s", url, exc_info=True)
                    GLib.idle_add(
                        self._finish_favicon, cache_key, None
                    )
                finally:
                    try:
                        with self._http_session_lock:
                            entry = self._http_sessions.get(
                                threading.get_ident(), None
                            )
                        if entry is not None:
                            entry[1].cookies.clear()
                    except Exception:
                        log.debug("Exception suppressed", exc_info=True)
            executor = getattr(self, "_favicon_executor", None)
            try:
                if executor is not None:
                    executor.submit(load_favicon_async)
                else:
                    threading.Thread(
                        target=load_favicon_async, daemon=True
                    ).start()
            except Exception:
                with self.favicon_lock:
                    callbacks = self._favicon_pending.pop(cache_key, [])
                for pending_callback in callbacks:
                    GLib.idle_add(pending_callback, None)
        return None
    def _fetch_favicon_bytes(self, url):
        try:
            if self._tor_or_pending() and not self._traffic_via_tor():
                # Tor is desired but unverified: the SOCKS proxy may not be
                # listening yet, so fetching now just produces connection-
                # refused retries. Skip; the tab keeps its fallback icon.
                return None
        except Exception:
            return None
        if not is_safe_http_url(url, block_internal=True):
            return None
        try:
            parsed = urllib.parse.urlparse(url)
        except ValueError:
            return None
        if not parsed.scheme or not parsed.netloc:
            return None
        domain = parsed.netloc.removeprefix("www.")
        favicon_urls = [
            f"{parsed.scheme}://{domain}/favicon.ico",
            f"{parsed.scheme}://{domain}/favicon.png",
            f"{parsed.scheme}://{domain}/apple-touch-icon.png",
        ]
        if parsed.scheme == "https":
            favicon_urls.extend([
                f"https://{domain}/favicon.ico",
                f"https://{domain}/favicon.png",
            ])
        favicon_urls = list(dict.fromkeys(favicon_urls))
        valid_content_types = {
            "image/webp", "image/png",
            "image/x-icon", "image/vnd.microsoft.icon", "image/icon",
            "image/ico", "image/jpeg", "image/jpg", "image/gif",
            "application/ico", "application/x-ico", "application/octet-stream"
        }
        image_magic = (
            b"\x89PNG\r\n\x1a\n", b"GIF87a", b"GIF89a", b"\xff\xd8\xff",
            b"\x00\x00\x01\x00",
        )
        headers = {
            "User-Agent": BROWSER_USER_AGENT,
            "Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        }
        try:
            session = self._create_http_session(retry_total=0)
        except Exception:
            return None
        deadline = time.monotonic() + 10.0
        for favicon_url in favicon_urls:
            if time.monotonic() >= deadline:
                break
            try:
                response = self._open_safe_get_stream(
                    session, favicon_url, timeout=4, headers=headers,
                    max_redirects=2,
                )
                if response is None:
                    continue
                with response:
                    if response.status_code != 200:
                        continue
                    chunks = []
                    total = 0
                    for chunk in response.iter_content(chunk_size=65536):
                        if not chunk:
                            continue
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= 512 * 1024:
                            break
                    data = b"".join(chunks)
                    if not data:
                        continue
                    content_type = response.headers.get("content-type", "").lower()
                if not any(
                    x in content_type for x in valid_content_types
                ) and not data.startswith(image_magic):
                    continue
                return data
            except Exception:
                log.debug(
                    "Favicon fetch failed for %s", favicon_url, exc_info=True
                )
                continue
        return None
    def _set_fallback_favicon(self, tab):
        try:
            widget = getattr(tab, "favicon_widget", None)
            if widget is None:
                return
            widget.set_from_icon_name("web-browser-symbolic")
            tab.favicon = None
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
