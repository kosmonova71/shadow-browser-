"""Bookmarks, history, JSON persistence, session restore, and data clearing.

Methods in this module are mixed into ``ShadowBrowser`` (see
``shadowbrowser.py``); they share its instance state via ``self``.
"""
import base64
import json
import os
import shutil
import tempfile
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from browser_common import (
    GdkPixbuf,
    GLib,
    Gtk,
    WebKit,
)
from browser_config import (
    BOOKMARKS_FILE,
    DATA_DIR,
    HISTORY_FILE,
    HISTORY_LIMIT,
    SESSION_FILE,
    TABS_FILE,
    atomic_write_file,
    log,
)
from url_policy import (
    is_safe_http_url,
)

# Query parameters that commonly carry credentials or session tokens
# (OAuth flows, signed URLs, SSO callbacks). They are stripped before a
# URL is persisted to history.json.
_SENSITIVE_QUERY_PARAMS = frozenset({
    "access_token", "id_token", "refresh_token", "token",
    "code", "state", "session", "sessionid", "session_id",
    "auth", "authorization", "key", "api_key", "apikey",
    "sig", "signature", "oauth", "code_verifier", "nonce",
    "samlresponse", "relaystate", "password", "passwd", "pwd",
    "secret", "client_secret", "jwt", "assertion", "sid",
    "phpsessid", "jsessionid", "ticket", "st", "id_token_hint",
    "oauth_token", "oauth_verifier", "oauth_signature",
})


def _strip_sensitive_query_params(url):
    try:
        parts = urlparse(url)
    except ValueError:
        return url
    # Fragments are never sent to the server but often carry tokens
    # (OAuth implicit flow, session state); don't persist them either.
    parts = parts._replace(fragment="")
    if not parts.query:
        return urlunparse(parts)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    kept = [
        (key, value) for key, value in pairs
        if key.lower() not in _SENSITIVE_QUERY_PARAMS
    ]
    if len(kept) == len(pairs):
        return urlunparse(parts)
    return urlunparse(parts._replace(query=urlencode(kept)))


class DataMixin:
    def _save_bookmarks(self):
        # Incognito sessions keep bookmarks in memory only.
        if getattr(self, "incognito_mode", False):
            return
        persisted = []
        for bookmark in self.bookmarks:
            if isinstance(bookmark, dict):
                if bookmark.get("session_only"):
                    continue
                persisted.append(
                    {k: v for k, v in bookmark.items() if k != "session_only"}
                )
            else:
                persisted.append(bookmark)
        self.save_json(BOOKMARKS_FILE, persisted)

    def update_history(self, url, title=None):
        if getattr(self, "incognito_mode", False):
            return
        if not url or not isinstance(url, str):
            return
        # Fragments are never sent to the server but often carry tokens
        # (OAuth implicit flow, session state); don't persist them.
        url = url.split("#", 1)[0]
        url = _strip_sensitive_query_params(url)
        if url.startswith(("http://", "https://")):
            try:
                parsed = urlparse(url)
                if parsed.netloc:
                    self.history = [
                        entry for entry in self.history
                        if not (isinstance(entry, dict) and entry.get("url") == url)
                    ]
                    history_entry = {
                        "url": url,
                        "title": title or self.extract_tab_title(url),
                        "timestamp": time.time()
                    }
                    self.history.append(history_entry)
                    if len(self.history) > HISTORY_LIMIT:
                        self.history = self.history[-HISTORY_LIMIT:]
                    now = time.monotonic()
                    if now - self._last_history_save >= 10:
                        self._last_history_save = now
                        self.save_json(HISTORY_FILE, self.history)
            except (ValueError, AttributeError):
                pass
    def on_add_bookmark_clicked(self, button):
        current_webview = self.get_current_webview()
        if current_webview:
            url = current_webview.get_uri()
            if url:
                favicon = None
                with self.favicon_lock:
                    favicon = self.favicon_cache.get(url.lower().strip())
                    if favicon is not None:
                        self.favicon_cache.move_to_end(url.lower().strip())
                if favicon is not None:
                    self.add_bookmark(url, favicon=favicon)
                else:
                    self.add_bookmark(url)
    def add_bookmark(self, url, title=None, favicon=None):
        if not url or not url.startswith(("http://", "https://")):
            return False

        def pixbuf_to_base64(pixbuf):
            if not pixbuf or not hasattr(pixbuf, 'save_to_bufferv'):
                return None
            try:
                success, buffer = pixbuf.save_to_bufferv('png', [], [])
                if success and buffer:
                    png_bytes = buffer.get_data() if hasattr(buffer, 'get_data') else bytes(buffer)
                    return base64.b64encode(png_bytes).decode('utf-8')
            except Exception:
                return None

        def process_favicon(icon):
            if icon is None:
                return None
            if isinstance(icon, str):
                return icon
            if hasattr(icon, 'save_to_bufferv'):
                return pixbuf_to_base64(icon)
            if isinstance(icon, bytes):
                try:
                    return base64.b64encode(icon).decode('utf-8')
                except Exception:
                    return None
            png_bytes = self._paintable_to_png_bytes(icon)
            if png_bytes:
                return base64.b64encode(png_bytes).decode('utf-8')
            return None
        favicon_data = process_favicon(favicon)
        session_only = getattr(self, "incognito_mode", False)
        for i, bookmark in enumerate(self.bookmarks):
            if isinstance(bookmark, dict) and bookmark.get('url') == url:
                if title is not None:
                    self.bookmarks[i]['title'] = title
                if favicon_data is not None:
                    self.bookmarks[i]['favicon'] = favicon_data
                if session_only:
                    self.bookmarks[i]['session_only'] = True
                else:
                    self.bookmarks[i].pop('session_only', None)
                self._save_bookmarks()
                GLib.idle_add(self.update_bookmarks_menu, self.bookmark_menu)
                return True
            elif isinstance(bookmark, str) and bookmark == url:
                self.bookmarks[i] = {
                    'url': url,
                    'title': title or url,
                    'favicon': favicon_data,
                    **({'session_only': True} if session_only else {})
                }
                self._save_bookmarks()
                GLib.idle_add(self.update_bookmarks_menu, self.bookmark_menu)
                return True
        if title is None:
            webview = self.get_current_webview()
            title = webview.get_title() if webview else url
        self.bookmarks.append({
            'url': url,
            'title': title,
            'favicon': favicon_data,
            **({'session_only': True} if session_only else {})
        })
        self._save_bookmarks()
        GLib.idle_add(self.update_bookmarks_menu, self.bookmark_menu)
        if favicon is None:
            self.get_favicon(url, callback=self._on_bookmark_favicon_ready(url))
        return True
    def _paintable_to_png_bytes(self, paintable):
        if paintable is None:
            return None
        if isinstance(paintable, GdkPixbuf.Pixbuf):
            try:
                success, buffer = paintable.save_to_bufferv('png', [], [])
                if success and buffer:
                    return bytes(buffer)
            except Exception:
                log.debug("Pixbuf favicon encode failed", exc_info=True)
            return None
        try:
            if hasattr(paintable, "save_to_png_bytes"):
                result = paintable.save_to_png_bytes()
                if result:
                    return (
                        result.get_data()
                        if hasattr(result, "get_data")
                        else bytes(result)
                    )
        except Exception:
            log.debug("save_to_png_bytes failed", exc_info=True)
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(suffix=".png")
            os.close(fd)
            if paintable.save_to_png(tmp_path):
                with open(tmp_path, "rb") as f:
                    return f.read()
        except Exception:
            return None
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        return None
    def _on_bookmark_favicon_ready(self, url):
        def _ready(texture):
            if texture is None:
                return
            data = self._paintable_to_png_bytes(texture)
            if not data:
                return
            favicon_data = base64.b64encode(data).decode("utf-8")
            for bookmark in self.bookmarks:
                if isinstance(bookmark, dict) and bookmark.get("url") == url:
                    bookmark["favicon"] = favicon_data
                    self._save_bookmarks()
                    GLib.idle_add(self.update_bookmarks_menu, self.bookmark_menu)
                    break
        return _ready
    def _on_delete_bookmark_clicked(self, button, url):
        for i, bookmark in enumerate(self.bookmarks):
            bookmark_url = (
                bookmark.get('url') if isinstance(bookmark, dict) else bookmark
            )
            if bookmark_url == url:
                del self.bookmarks[i]
                self._save_bookmarks()
                self._close_bookmark_popover()
                self.update_bookmarks_menu(self.bookmark_menu)
                break
    def _clear_all_bookmarks(self, button=None):
        self.bookmarks.clear()
        self._save_bookmarks()
        self._close_bookmark_popover()
        self.update_bookmarks_menu(self.bookmark_menu)
    def load_json(self, filename, default=None):
        if not filename:
            return default
        try:
            dirname = os.path.dirname(filename)
            if dirname:
                os.makedirs(dirname, exist_ok=True)
            if not os.path.exists(filename):
                if default is None:
                    return None
                fd, tmp_path = tempfile.mkstemp(
                    dir=dirname or ".", prefix=".tmp_", suffix=".json"
                )
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        json.dump(default, f, indent=2)
                    os.chmod(tmp_path, 0o600)
                    os.replace(tmp_path, filename)
                except Exception:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                    raise
                return default
            try:
                os.chmod(filename, 0o600)
            except OSError:
                pass
            with open(filename, 'r', encoding='utf-8') as f:
                try:
                    return json.load(f)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    try:
                        backup_file = f"{filename}.corrupted.{int(time.time())}"
                        shutil.copy2(filename, backup_file)
                    except Exception:
                        log.debug("Exception suppressed", exc_info=True)
                    return default
        except (FileNotFoundError, PermissionError, OSError):
            return default
    def save_json(self, filename, data):
        try:
            atomic_write_file(
                filename,
                lambda f: json.dump(data, f),
                suffix=".json",
                mode=0o600,
            )
        except Exception:
            log.warning("Failed to save %s", filename, exc_info=True)
    def save_session(self):
        if getattr(self, "incognito_mode", False):
            return
        if getattr(self, "_session_cleared", False):
            return
        session_data = []
        for tab in self.tabs:
            title = ""
            webview = getattr(tab, 'webview', None)
            if webview is not None:
                try:
                    title = webview.get_title() or ""
                except Exception:
                    title = ""
            if not title and getattr(tab, 'label_widget', None) is not None:
                try:
                    title = tab.label_widget.get_text() or ""
                except Exception:
                    title = ""
            session_data.append({
                "url": _strip_sensitive_query_params(tab.url),
                "title": title,
            })
        self.save_json(SESSION_FILE, session_data)
    def save_tabs(self):
        if getattr(self, "incognito_mode", False):
            return
        if getattr(self, "_session_cleared", False):
            return
        tabs_data = [
            _strip_sensitive_query_params(tab.url) for tab in self.tabs if tab.url
        ]
        self.save_json(TABS_FILE, tabs_data)
    def restore_session(self):
        session_data = self.load_json(SESSION_FILE, default=None)
        if not isinstance(session_data, list):
            session_data = self.load_json(TABS_FILE, default=None)
            if isinstance(session_data, list):
                session_data = [
                    {"url": entry} for entry in session_data if isinstance(entry, str)
                ]
        if not isinstance(session_data, list):
            return
        urls = []
        for tab_data in session_data[:20]:
            if isinstance(tab_data, dict) and "url" in tab_data:
                url = tab_data["url"]
            elif isinstance(tab_data, str):
                url = tab_data
            else:
                continue
            if not isinstance(url, str):
                continue
            try:
                scheme = urlparse(url).scheme.lower()
            except ValueError:
                continue
            if scheme in ("http", "https"):
                if not is_safe_http_url(url, block_internal=True):
                    continue
            elif scheme == "about":
                if url.lower() != "about:blank":
                    continue
            else:
                continue
            urls.append(url)
        if not urls:
            return
        self._restoring_session = True
        try:
            for url in urls:
                self.add_new_tab(url, defer_load=True)
        finally:
            self._restoring_session = False
        current_page = self.notebook.get_current_page()
        if current_page >= 0:
            page = self.notebook.get_nth_page(current_page)
            if page is not None:
                self._load_pending_tab(page)
    def create_clear_data_dialog(self):
        dialog = Gtk.Dialog(
            title="Clear Browsing Data",
            transient_for=self.window,
            modal=True,
            destroy_with_parent=True
        )
        main_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        main_box.set_margin_top(12)
        main_box.set_margin_bottom(12)
        main_box.set_margin_start(12)
        main_box.set_margin_end(12)
        content_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        content_box.append(Gtk.Label(label="Select the types of data to clear:"))
        self.cookies_check = Gtk.CheckButton(label="Cookies and other site data")
        self.cookies_check.set_active(True)
        content_box.append(self.cookies_check)
        self.cache_check = Gtk.CheckButton(label="Cached images and files")
        self.cache_check.set_active(True)
        content_box.append(self.cache_check)
        self.history_check = Gtk.CheckButton(label="Browsing history")
        content_box.append(self.history_check)
        self.local_storage_check = Gtk.CheckButton(label="Local storage and site data")
        self.local_storage_check.set_active(True)
        content_box.append(self.local_storage_check)
        main_box.append(content_box)
        button_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        button_box.set_halign(Gtk.Align.END)
        cancel_button = Gtk.Button(label="_Cancel", use_underline=True)
        cancel_button.connect("clicked", lambda btn: dialog.destroy())
        button_box.append(cancel_button)
        clear_button = Gtk.Button(label="_Clear Data", use_underline=True)
        clear_button.connect("clicked", lambda btn: self.on_clear_data_confirm(dialog))
        button_box.append(clear_button)
        main_box.append(button_box)
        dialog.set_child(main_box)

        def _on_dialog_destroy(_d):
            # Clear references so clear_all_data() never calls get_active()
            # on destroyed widgets if the dialog is closed another way.
            self.cookies_check = None
            self.cache_check = None
            self.history_check = None
            self.local_storage_check = None
        dialog.connect("destroy", _on_dialog_destroy)
        return dialog
    def _iter_website_data_managers(self):
        managers = []
        seen = set()
        try:
            with self.tabs_lock:
                webviews = [getattr(tab, "webview", None) for tab in self.tabs]
        except Exception:
            webviews = [getattr(tab, "webview", None) for tab in getattr(self, 'tabs', []) or []]
        webviews.append(getattr(self, "webview", None))
        for webview in webviews:
            if not webview:
                continue
            try:
                session = webview.get_network_session()
                manager = session.get_website_data_manager() if session else None
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
                continue
            if manager is not None and id(manager) not in seen:
                seen.add(id(manager))
                managers.append(manager)
        return managers
    @staticmethod
    def _clear_manager_data(manager, data_types):
        def finish_clear(_manager, result, _data):
            try:
                manager.clear_finish(result)
            except Exception:
                log.debug("Website data clear_finish failed", exc_info=True)
        manager.clear(data_types, 0, None, finish_clear, None)

    def clear_cookies(self):
        cleared = False
        for manager in self._iter_website_data_managers():
            try:
                self._clear_manager_data(manager, WebKit.WebsiteDataTypes.COOKIES)
                cleared = True
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        return cleared
    def clear_cache(self):
        try:
            webview = self.get_current_webview()
            data_types = (
                WebKit.WebsiteDataTypes.DISK_CACHE
                | WebKit.WebsiteDataTypes.MEMORY_CACHE
            )
            cleared = False
            for manager in self._iter_website_data_managers():
                try:
                    self._clear_manager_data(manager, data_types)
                    cleared = True
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            current_uri = webview.get_uri() if webview else None
            if current_uri:
                webview.load_uri(current_uri)
            return cleared
        except Exception:
            return False
    def clear_history(self):
        self.history = []
        self.save_json(HISTORY_FILE, self.history)
    def on_clear_data_confirm(self, dialog):
        self.clear_all_data()
        if dialog is not None:
            try:
                dialog.destroy()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
    def clear_all_data(self):
        data_types = 0
        websql = getattr(WebKit.WebsiteDataTypes, "WEBSQL_DATABASES", 0)
        indexeddb = getattr(WebKit.WebsiteDataTypes, "INDEXEDDB_DATABASES", 0)
        service_workers = getattr(WebKit.WebsiteDataTypes, "SERVICE_WORKER_REGISTRATIONS", 0)
        dom_cache = getattr(WebKit.WebsiteDataTypes, "DOM_CACHE", 0)
        hsts_cache = getattr(WebKit.WebsiteDataTypes, "HSTS_CACHE", 0)
        device_id = getattr(WebKit.WebsiteDataTypes, "DEVICE_ID_HASH_SALT", 0)
        cookies_check = getattr(self, 'cookies_check', None)
        cache_check = getattr(self, 'cache_check', None)
        history_check = getattr(self, 'history_check', None)
        local_storage_check = getattr(self, 'local_storage_check', None)
        cookies_selected = cookies_check is not None and cookies_check.get_active()
        if cookies_selected:
            data_types |= WebKit.WebsiteDataTypes.COOKIES
            data_types |= websql
            data_types |= indexeddb
            data_types |= service_workers
            data_types |= dom_cache
            data_types |= hsts_cache
            data_types |= device_id
        if cache_check is not None and cache_check.get_active():
            data_types |= WebKit.WebsiteDataTypes.DISK_CACHE
            data_types |= WebKit.WebsiteDataTypes.MEMORY_CACHE
        if history_check is not None and history_check.get_active():
            self.history = []
            self.save_json(HISTORY_FILE, self.history)
        local_storage_selected = local_storage_check is not None and local_storage_check.get_active()
        if local_storage_selected:
            data_types |= WebKit.WebsiteDataTypes.LOCAL_STORAGE
            data_types |= WebKit.WebsiteDataTypes.SESSION_STORAGE
            data_types |= websql
            data_types |= indexeddb
            data_types |= dom_cache
            data_types |= getattr(WebKit.WebsiteDataTypes, "FILE_SYSTEM", 0)
        history_selected = history_check is not None and history_check.get_active()
        if data_types == 0 and not history_selected:
            return False
        cleared = False
        for manager in self._iter_website_data_managers():
            if data_types == 0:
                break
            try:
                self._clear_manager_data(manager, data_types)
                cleared = True
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        # session.json/tabs.json/favicons all contain visited URLs; they
        # must go even when only "Browsing history" was selected, which
        # contributes no WebsiteDataTypes bits.
        if history_selected or cookies_selected or local_storage_selected:
            self._clear_local_browsing_artifacts()
        return cleared or history_selected or data_types != 0

    def _clear_local_browsing_artifacts(self):
        """Remove persisted URLs and cached images that survive data clearing."""
        self._session_cleared = True
        for path in (SESSION_FILE, TABS_FILE):
            try:
                os.unlink(path)
            except OSError:
                pass
        try:
            shutil.rmtree(os.path.join(DATA_DIR, "favicons"), ignore_errors=True)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        favicon_lock = getattr(self, "favicon_lock", None)
        if favicon_lock is None:
            return
        with favicon_lock:
            for cache in (
                getattr(self, "favicon_cache", None),
                getattr(self, "_bookmark_icon_cache", None),
            ):
                if cache is not None:
                    cache.clear()
            pending = getattr(self, "_favicon_pending", None)
            if pending is not None:
                pending.clear()
