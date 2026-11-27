import base64
import gc
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

import gi
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from url_policy import (
    is_safe_download_url,
    is_safe_http_url,
    normalize_navigation_url,
    safe_filename,
)

try:
    gi.require_version("Gtk", "4.0")
    gi.require_version("WebKit", "6.0")
    gi.require_version("Adw", "1")
    gi.require_version("Gdk", "4.0")
    gi.require_version('Gst', '1.0')
    gi.require_version('GstVideo', '1.0')
    from gi.repository import (
        Gdk,
        GdkPixbuf,
        Gio,
        GLib,
        Gst,
        Gtk,
        Pango,
        WebKit,
    )
except (ValueError, ImportError):
    sys.exit(1)

from adblocker import AdBlocker
from browser_config import (
    BOOKMARKS_FILE,
    BROWSER_USER_AGENT,
    DOWNLOAD_EXTENSIONS,
    GST_AVAILABLE,
    HISTORY_FILE,
    HISTORY_LIMIT,
    SESSION_FILE,
    SETTINGS_FILE,
    TABS_FILE,
    _get_extension_from_content_type,
    _get_filename_from_download_url,
    _migrate_legacy_data_files,
    log,
    safe_widget_append,
)
from download_manager import DownloadManager
from tab import Tab
from tor_manager import TorManager

_MEDIA_URL_EXTENSIONS = (
    ".mp4", ".webm", ".m3u8", ".mpd", ".m3u",
    ".mp3", ".ogg", ".m4a", ".m4v",
)


def _is_media_url(url):
    return isinstance(url, str) and any(
        ext in url.lower() for ext in _MEDIA_URL_EXTENSIONS
    )


class SocialTrackerBlocker:
    def __init__(self):
        self.blocklist = [
            "facebook.com",
            "facebook.net",
            "fbcdn.net",
            "instagram.com",
            "t.co",
            "twitter.com",
            "x.com",
            "linkedin.com",
            "doubleclick.net",
            "google-analytics.com",
            "googletagmanager.com",
            "snapchat.com",
            "pixel.wp.com",
        ]

    def is_tracker(self, url):
        try:
            host = (urlparse(url).hostname or "").lower().rstrip(".")
        except ValueError:
            return False
        return any(
            host == domain or host.endswith("." + domain)
            for domain in self.blocklist
        )


class ShadowBrowser(Gtk.Application):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        _migrate_legacy_data_files()
        self.favicon_lock = threading.Lock()
        self.favicon_cache = {}
        self._favicon_pending = {}
        self._http_sessions = {}
        self._http_session_generation = 0
        self._http_session_lock = threading.Lock()
        self.settings_dialog = None
        self.cookies_check = None
        self.webview = WebKit.WebView()
        self.content_manager = WebKit.UserContentManager()
        self.adblocker = AdBlocker()
        self.adblocker.session_provider = self._create_http_session
        self.social_tracker_blocker = SocialTrackerBlocker()
        self.setup_webview_settings(self.webview)
        try:
            if hasattr(self.webview, 'connect'):
                self.webview.connect('context-menu', self.on_webview_context_menu)
                try:
                    key_controller = Gtk.EventControllerKey()
                    key_controller.connect('key-pressed', self.on_webview_key_press)
                    self.webview.add_controller(key_controller)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        self.webview.connect("create", self.on_webview_create)
        bookmarks_data = self.load_json(BOOKMARKS_FILE, default=[])
        self.bookmarks = bookmarks_data if isinstance(bookmarks_data, list) else []
        self.history = self.load_json(HISTORY_FILE, default=[])
        self.tabs = []
        self.tabs_lock = threading.Lock()
        self.webview_to_tab = {}
        self.tab_to_index = {}
        self.blocked_urls = []
        self.window = None
        self.notebook = Gtk.Notebook()
        self.notebook.set_size_request(-1, 200)
        self.url_entry = Gtk.Entry()
        self._settings = self.load_json(SETTINGS_FILE, {})
        self.tor_enabled = bool(self._settings.get('tor_enabled', False))
        self.tor_manager = None
        self.tor_status = "disabled"
        self._tor_init_started = False
        self.incognito_mode = bool(self._settings.get('incognito_mode', False))
        self.anti_fingerprinting_enabled = self._settings.get(
            'anti_fingerprinting_enabled', True
        )
        self.search_engine = (
            self._settings.get('search_engine')
            or 'https://duckduckgo.com/?q={}'
        )
        self.tab_title_max_length = 30
        self.block_cross_origin_frames = bool(
            self._settings.get('block_cross_origin_frames', True)
        )
        if 'adblock_enabled' in self._settings:
            self.adblocker.enabled = bool(self._settings['adblock_enabled'])
        self.download_manager = DownloadManager(None)
        self.active_downloads = 0
        self.error_handlers = {}
        self.register_error_handlers()
        self.download_spinner = Gtk.Spinner()
        self.download_spinner.set_visible(False)
        self.bookmark_menu = None
        self.home_url = self._settings.get('home_url') or "https://duckduckgo.com/"
        self.setup_security_policies()
        self.download_manager.on_download_start_callback = self.on_download_start
        self.download_manager.on_download_finish_callback = self.on_download_finish
        self.wake_lock_active = False
        self._shutting_down = False
        try:
            self.adblocker.inject_to_webview(self.content_manager)
            self.inject_remove_malicious_links()
            self.inject_adware_cleaner()
            self.disable_biometrics_in_webview(self.content_manager)
            self.content_manager.register_script_message_handler("voidLinkClicked")
            self.content_manager.connect(
                "script-message-received::voidLinkClicked", self.on_void_link_clicked
            )
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def _tor_init_worker(self):
        try:
            self.initialize_tor()
        except Exception:
            log.debug("Tor initialization failed", exc_info=True)
            self.tor_status = "error"
        GLib.idle_add(self._on_tor_init_done)

    def _on_tor_init_done(self):
        try:
            self.update_tor_button()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        if self.tor_status == "running" and self.tor_manager:
            self._invalidate_http_session()
            with self.tabs_lock:
                for tab in self.tabs:
                    webview = getattr(tab, 'webview', None)
                    if webview:
                        self.update_webview_tor_proxy(webview)

    def initialize_tor(self, retry_count=0, max_retries=2):
        if not self.tor_enabled:
            self.tor_manager = None
            self.tor_status = "disabled"
            return False
        try:
            if not self.tor_manager:
                self.tor_manager = TorManager()
            if self.tor_manager.is_running():
                self.tor_status = "running"
                return True
            if retry_count >= max_retries:
                self.tor_status = "failed"
                return False
            if self.tor_manager.start():
                self.tor_status = "running"
                tor_port = getattr(self.tor_manager, 'tor_port', 9050)
                proxies = {
                    'http': f'socks5h://127.0.0.1:{tor_port}',
                    'https': f'socks5h://127.0.0.1:{tor_port}'
                }
                session = requests.Session()
                session.headers.update({"User-Agent": BROWSER_USER_AGENT})
                session.proxies = proxies
                try:
                    response = session.get('https://check.torproject.org/api/ip', timeout=30)
                    response.raise_for_status()
                    result = response.json()
                    if result.get('IsTor', False):
                        self.tor_status = "running"
                        return True
                    else:
                        self.tor_status = "misconfigured"
                        return False
                except requests.exceptions.RequestException as e:
                    if hasattr(e, 'response') and e.response is not None:
                        return self.initialize_tor(retry_count + 1, max_retries)
                    return self.initialize_tor(retry_count + 1, max_retries)
            else:
                if retry_count < max_retries:
                    if self.tor_manager:
                        self.tor_manager.stop()
                        self.tor_manager = None
                    return self.initialize_tor(retry_count + 1, max_retries)
                return False
        except Exception:
            self.tor_status = "error"
            if retry_count < max_retries:
                if hasattr(self, 'tor_manager') and self.tor_manager:
                    self.tor_manager.stop()
                    self.tor_manager = None
                return self.initialize_tor(retry_count + 1, max_retries)
            return False

    def create_secure_webview(self):
        webview = None
        try:
            content_manager = WebKit.UserContentManager()
            kwargs = {"user_content_manager": content_manager}
            if getattr(self, "incognito_mode", False):
                try:
                    kwargs["network_session"] = WebKit.NetworkSession.new_ephemeral()
                except Exception:
                    log.debug("Ephemeral network session unavailable", exc_info=True)
            webview = WebKit.WebView(**kwargs)
            webview.set_hexpand(True)
            webview.set_vexpand(True)
            webview._content_manager = content_manager
            webview.connect('load-changed', self._on_webview_load_changed)
            self.setup_webview_settings(webview)
            context = webview.get_context()
            if hasattr(context, 'get_soup_session'):
                soup_session = context.get_soup_session()
                if hasattr(soup_session, 'trust_env'):
                    soup_session.trust_env = True
        except Exception:
            return None
        if self.tor_enabled:
            if self.tor_manager and self.tor_manager.is_running():
                self.tor_manager.setup_proxy(webview)
            elif not getattr(self, '_tor_init_started', False):
                self._tor_init_started = True
                threading.Thread(
                    target=self._tor_init_worker,
                    daemon=True,
                    name="tor-init",
                ).start()
        self._register_webview_message_handlers(webview)
        self.adblocker.inject_to_webview(content_manager)
        self.inject_remove_malicious_links(content_manager)
        self.inject_adware_cleaner(content_manager)
        self.inject_wau_tracker_removal_script(content_manager)
        self.disable_biometrics_in_webview(webview)
        self.inject_anti_fingerprinting_script(content_manager)
        try:
            self._setup_webview_handlers(webview)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        webview.connect("create", self.on_webview_create)
        return webview

    def cleanup_webview(self, webview):
        if not webview:
            return
        try:
            for handler_id in getattr(webview, '_signal_handlers', []):
                try:
                    webview.handler_disconnect(handler_id)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            if hasattr(webview, '_content_manager'):
                try:
                    content_manager = webview._content_manager
                    if hasattr(content_manager, 'remove_all_scripts'):
                        content_manager.remove_all_scripts()
                    if hasattr(webview, '_handler_ids'):
                        for content_mgr, handler_id in webview._handler_ids:
                            if handler_id > 0 and content_mgr:
                                try:
                                    content_mgr.disconnect(handler_id)
                                except Exception:
                                    log.debug("Exception suppressed", exc_info=True)
                        del webview._handler_ids
                    del webview._content_manager
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            try:
                webview.load_uri('about:blank')
                if hasattr(webview, 'stop_loading'):
                    webview.stop_loading()
                if hasattr(webview, 'load_html_string'):
                    webview.load_html_string('', 'about:blank')
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            parent = webview.get_parent()
            if parent:
                parent.remove(webview)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        finally:
            gc.collect()

    def _register_webview_message_handlers(self, webview):
        content_manager = webview._content_manager
        content_manager.register_script_message_handler("voidLinkClicked")
        handler_id = content_manager.connect(
            "script-message-received::voidLinkClicked",
            self.on_void_link_clicked
        )
        content_manager.register_script_message_handler("windowOpenHandler")
        handler_id2 = content_manager.connect(
            "script-message-received::windowOpenHandler",
            self.on_window_open_handler
        )
        if not hasattr(webview, '_handler_ids'):
            webview._handler_ids = []
        webview._handler_ids.append((content_manager, handler_id))
        webview._handler_ids.append((content_manager, handler_id2))

    def inject_wau_tracker_removal_script(self, user_content_manager=None):
        try:
            content_manager = user_content_manager or self.content_manager
            wau_removal_script = WebKit.UserScript.new(
                """
                (function() {
                    var wauScript = document.getElementById('_wau3wa');
                    if (wauScript) {
                        var parentDiv = wauScript.parentElement;
                        if (parentDiv && parentDiv.style && parentDiv.style.display === 'none') {
                            parentDiv.remove();
                        } else {
                            wauScript.remove();
                        }
                    }
                    var scripts = document.getElementsByTagName('script');
                    for (var i = scripts.length - 1; i >= 0; i--) {
                        var src = scripts[i].getAttribute('src');
                        if (src && src.indexOf('waust.at') !== -1) {
                            scripts[i].remove();
                        }
                    }
                })();
                """,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.START,
            )
            content_manager.add_script(wau_removal_script)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def on_download_start(self):
        try:
            if not self.download_spinner:
                return
            self.active_downloads += 1
            if self.active_downloads == 1:
                GLib.idle_add(self.download_spinner.start)
                GLib.idle_add(lambda: self.download_spinner.set_visible(True))
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def on_download_finish(self):
        try:
            if not self.download_spinner:
                return
            if self.active_downloads > 0:
                self.active_downloads -= 1
            if self.active_downloads == 0:
                GLib.idle_add(self.download_spinner.stop)
                GLib.idle_add(lambda: self.download_spinner.set_visible(False))
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def setup_security_policies(self):
        self.blocked_urls.extend(
            [
                "accounts.google.com/gsi/client",
                "facebook.com/connect",
                "twitter.com/widgets",
                "youtube.com/player_api",
                "doubleclick.net",
                "googletagmanager.com",
            ]
        )

    def inject_security_headers(self, webview, load_event):
        if load_event != WebKit.LoadEvent.STARTED:
            return False
        uri = webview.get_uri()
        if not uri:
            return False
        if not (uri.startswith(('http:', 'https:', 'blob:'))):
            return False
        if any(blocked_url in uri.lower() for blocked_url in self.blocked_urls):
            return True
        settings = webview.get_settings()
        core_settings = {
            "enable-javascript": True,
            "enable-page-cache": True,
            "enable-smooth-scrolling": True,
            "enable-fullscreen": True,
            "auto-load-images": True,
            "enable-media": True,
            "enable-media-stream": True,
            "enable-webaudio": True,
            "enable-webgl": True,
            "enable-java": False,
            "enable-plugins": False,
            "enable-html5-database": False,
            "enable-html5-local-storage": True,
            "enable-site-specific-quirks": False,
            "enable-universal-access-from-file-uris": False,
            "allow-file-access-from-file-urls": False,
            "allow-universal-access-from-file-urls": False,
            "enable-developer-extras": False,
            "enable-write-console-messages-to-stdout": False,
        }
        for k, v in core_settings.items():
            try:
                settings.set_property(k, v)
            except (TypeError, ValueError):
                pass
        if hasattr(settings, "set_hardware_acceleration_policy") and hasattr(WebKit, "HardwareAccelerationPolicy"):
            settings.set_hardware_acceleration_policy(
                WebKit.HardwareAccelerationPolicy.ALWAYS
            )
        accel_settings = [
            "enable-accelerated-compositing",
            "enable-accelerated-video",
            "enable-accelerated-video-decode",
            "enable-accelerated-webgl",
            "enable-webrtc-hw-decoding",
            "enable-webrtc-hw-encoding"
        ]
        for accel_flag in accel_settings:
            try:
                settings.set_property(accel_flag, True)
            except (TypeError, ValueError):
                pass
        if hasattr(settings, "set_auto_play_policy"):
            settings.set_auto_play_policy(WebKit.AutoPlayPolicy.ALLOW)
        if hasattr(settings, "set_webrtc_ip_handling_policy"):
            if getattr(self, "tor_enabled", False):
                relay_only = getattr(
                    getattr(WebKit, "WebRTCIPHandlingPolicy", None),
                    "RELAY_ONLY",
                    None,
                )
                if relay_only is not None:
                    settings.set_webrtc_ip_handling_policy(relay_only)
            else:
                settings.set_webrtc_ip_handling_policy(
                    WebKit.WebRTCIPHandlingPolicy.DEFAULT_PUBLIC_AND_PRIVATE_INTERFACES
                )
        if hasattr(settings, "set_media_playback_requires_user_gesture"):
            settings.set_media_playback_requires_user_gesture(False)
        if hasattr(settings, "set_media_playback_allows_inline"):
            settings.set_media_playback_allows_inline(True)
        if hasattr(settings, "set_enable_media"):
            settings.set_enable_media(True)
        if hasattr(settings, "set_enable_mediasource"):
            settings.set_enable_mediasource(True)
        if hasattr(settings, "set_enable_media_capabilities"):
            settings.set_enable_media_capabilities(True)
        if hasattr(settings, "set_enable_encrypted_media"):
            settings.set_enable_encrypted_media(True)
        if hasattr(settings, "set_media_content_types_requiring_hardware_support"):
            settings.set_media_content_types_requiring_hardware_support("video/.*")
        webview.set_settings(settings)
        return False

    def _inject_videojs_support(self, webview):
        videojs_init_script = """
        function initVideoJS() {
            if (typeof videojs !== 'function') return;
            const videos = document.querySelectorAll('video.video-js:not(.vjs-has-started)');
            videos.forEach(video => {
                try {
                    if (!video.classList.contains('vjs-has-started')) {
                        const player = videojs(video, {
                            controls: true,
                            autoplay: 'muted',
                            preload: 'auto'
                        });
                        video.classList.add('vjs-has-started');
                    }
                } catch (e) {
                    console.error('Video.js initialization error:', e);
                }
            });
        }
        function unmuteOnGesture() {
            function handler() {
                try {
                    document.querySelectorAll('video').forEach(v => {
                        try { v.muted = false; if (v.volume === 0) v.volume = 0.5; } catch(e) {}
                    });
                    if (window.videojs && typeof videojs.getAllPlayers === 'function') {
                        try {
                            const players = videojs.getAllPlayers();
                            Object.keys(players).forEach(k => {
                                try { players[k].muted(false); players[k].volume(0.5); } catch(e) {}
                            });
                        } catch(e) {}
                    }
                } catch(e) {}
                window.removeEventListener('click', handler);
                window.removeEventListener('touchstart', handler);
            }
            window.addEventListener('click', handler, {once: true});
            window.addEventListener('touchstart', handler, {once: true});
        }
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', function() { initVideoJS(); unmuteOnGesture(); });
        } else {
            initVideoJS(); unmuteOnGesture();
        }
        const observer = new MutationObserver((mutations) => {
            initVideoJS();
        });
        observer.observe(document.body, {
            childList: true,
            subtree: true
        });
        """
        webview.evaluate_javascript(videojs_init_script, -1, None, None, None)

    def on_window_open_handler(self, user_content_manager, js_message):
        data = js_message.get_js_value() if hasattr(js_message, 'get_js_value') else js_message
        url = None
        if isinstance(data, dict):
            url = data.get('url')
        elif isinstance(data, str):
            url = data
        if url is None:
            return
        if not isinstance(url, str):
            url = str(url)
        url = url.strip()
        if url:
            self.open_url_in_new_tab(url)

    def get_current_webview(self):
        current_page = self.notebook.get_current_page()
        if current_page == -1:
            return None
        child = self.notebook.get_nth_page(current_page)
        if child is None:
            return None
        if isinstance(child, Gtk.ScrolledWindow):
            inner_child = child.get_child()
            if isinstance(inner_child, Gtk.Viewport):
                webview = inner_child.get_child()
                return webview
            return inner_child

    def _handle_syntax_error(self, webview, source_id, message):
        recovery_script = """
        (function() {
            console.log('[WebKitGTK Recovery] Attempting to fix syntax errors...');
            if (typeof window.fixSyntaxErrors === 'undefined') {
                window.fixSyntaxErrors = function() {
                    try {
                        var scripts = document.querySelectorAll('script');
                        scripts.forEach(function(script) {
                            if (script.src && script.src.includes('xnxx.header.static.js')) {
                                console.log('[WebKitGTK Recovery] Detected problematic script, attempting recovery...');
                            }
                        });
                    } catch(e) {
                        console.log('[WebKitGTK Recovery] Fix attempt failed:', e);
                    }
                };
                if (document.readyState === 'loading') {
                    document.addEventListener('DOMContentLoaded', window.fixSyntaxErrors);
                } else {
                    setTimeout(window.fixSyntaxErrors, 100);
                }
            }
        })();
        """ 
        webview.evaluate_javascript(recovery_script, -1, None, None, None)

    def _handle_reference_error(self, webview, message, source_id):
        match = re.search(r'ReferenceError:\s*(\w+)\s+is not defined', message)
        if match:
            var_name = match.group(1)
            polyfill_script = f"""
            (function() {{
                console.log('[WebKitGTK Recovery] Providing missing variable: {var_name}');
                if (typeof {var_name} === 'undefined') {{
                    {self._get_polyfill_for_variable(var_name)}
                }}
            }})();
            """
            webview.evaluate_javascript(polyfill_script, -1, None, None, None)

    def _handle_storage_warning(self, webview, message):
        storage_polyfill = """
        (function() {
            console.log('[WebKitGTK Recovery] Applying storage polyfills...');
            if (typeof document.originalCookie === 'undefined') {
                document.originalCookie = document.cookie || '';
                Object.defineProperty(document, 'cookie', {
                    get: function() {
                        return document.originalCookie;
                    },
                    set: function(value) {
                        try {
                            document.originalCookie = value;
                            if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.setCookie) {
                                window.webkit.messageHandlers.setCookie.postMessage(value);
                            }
                        } catch(e) {
                            console.log('[Cookie Polyfill] Warning:', e);
                        }
                    }
                });
            }
            if (typeof window.localStorage === 'undefined') {
                window.localStorage = {
                    _data: {},
                    setItem: function(key, value) {
                        try {
                            this._data[key] = String(value);
                            if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.localStorage) {
                                window.webkit.messageHandlers.localStorage.postMessage({action: 'setItem', key: key, value: value});
                            }
                        } catch(e) { console.log('[localStorage] Warning:', e); }
                    },
                    getItem: function(key) {
                        try {
                            return this._data.hasOwnProperty(key) ? this._data[key] : null;
                        } catch(e) { return null; }
                    },
                    removeItem: function(key) {
                        try {
                            delete this._data[key];
                            if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.localStorage) {
                                window.webkit.messageHandlers.localStorage.postMessage({action: 'removeItem', key: key});
                            }
                        } catch(e) { console.log('[localStorage] Warning:', e); }
                    },
                    clear: function() {
                        try {
                            this._data = {};
                            if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.localStorage) {
                                window.webkit.messageHandlers.localStorage.postMessage({action: 'clear'});
                            }
                        } catch(e) { console.log('[localStorage] Warning:', e); }
                    },
                    get length() {
                        return Object.keys(this._data).length;
                    },
                    key: function(index) {
                        try {
                            return Object.keys(this._data)[index] || null;
                        } catch(e) { return null; }
                    }
                };
            }
            if (typeof window.sessionStorage === 'undefined') {
                window.sessionStorage = {
                    _data: {},
                    setItem: function(key, value) {
                        try { this._data[key] = String(value); } catch(e) { console.log('[sessionStorage] Warning:', e); }
                    },
                    getItem: function(key) {
                        try { return this._data.hasOwnProperty(key) ? this._data[key] : null; } catch(e) { return null; }
                    },
                    removeItem: function(key) {
                        try { delete this._data[key]; } catch(e) { console.log('[sessionStorage] Warning:', e); }
                    },
                    clear: function() {
                        try { this._data = {}; } catch(e) { console.log('[sessionStorage] Warning:', e); }
                    },
                    get length() {
                        return Object.keys(this._data).length;
                    },
                    key: function(index) {
                        try { return Object.keys(this._data)[index] || null; } catch(e) { return null; }
                    }
                };
            }
        })();
        """
        webview.evaluate_javascript(storage_polyfill, -1, None, None, None)

    def _get_polyfill_for_variable(self, var_name):
        polyfills = {
            'agego_aver': 'window.agego_aver = "true";',
            'dbneg': '''window.dbneg = function(id) {
                console.log('[Polyfill] dbneg called with id:', id);
                try {
                    var elements = document.querySelectorAll('[data-id="' + id + '"], [onclick*="' + id + '"]');
                    if (elements.length > 0) {
                        var onclick = elements[0].getAttribute('onclick') || '';
                        var match = onclick.match(/['"]([^'"]+)['"]/);
                        return match ? match[1] : 'about:blank';
                    }
                } catch(e) { console.log('[dbneg] Error:', e); }
                return 'about:blank';
            };''',
            'pl_': 'window.pl_ = {};',
            'ex_': 'window.ex_ = {};',
            'videoPlayer': '''window.videoPlayer = {
                play: function() { console.log('[Polyfill] videoPlayer.play() called'); },
                pause: function() { console.log('[Polyfill] videoPlayer.pause() called'); },
                load: function() { console.log('[Polyfill] videoPlayer.load() called'); }
            };''',
        }
        return polyfills.get(var_name, f'window.{var_name} = {{}};')

    def on_webview_console_message(self, webview, console_message):
        try:
            if hasattr(console_message, 'get_text'):
                message = console_message.get_text()
            else:
                message = str(console_message)
            if hasattr(console_message, 'get_source_id'):
                source_id = console_message.get_source_id()
            else:
                source_id = "unknown"
            if hasattr(console_message, 'get_line'):
                line = console_message.get_line()
            else:
                line = 0
            if hasattr(console_message, 'get_level'):
                level = console_message.get_level()
            else:
                level = 1
            if any(msg in message for msg in [
                'Unknown logging channel:',
                'The resource was preloaded using link preload',
                'was preloaded using link preload',
                'DevTools listening on',
                'Document was loaded from',
                'Consider using',
                'Third-party cookie'
            ]):
                return True
            if any(error in message for error in [
                'SyntaxError:',
                'ReferenceError:',
                'TypeError:',
                'Unexpected EOF',
                'Unexpected token',
                'Unexpected identifier',
                'Unexpected end of input'
            ]):
                log.debug("[WebKitGTK JS Error] %s: %s at %s:%s", level, message, source_id, line)
                if 'Unexpected EOF' in message or 'Unexpected end of input' in message:
                    self._handle_syntax_error(webview, source_id, message)
                if 'ReferenceError:' in message:
                    self._handle_reference_error(webview, message, source_id)
                return False
            if any(warning in message for warning in [
                'cookie',
                'localStorage',
                'sessionStorage',
                'document.cookie'
            ]):
                return True
        except Exception:
            return False

    def _create_user_script(self, js_code, injection_time=WebKit.UserScriptInjectionTime.START,
                           frames=WebKit.UserContentInjectedFrames.ALL_FRAMES):
        return WebKit.UserScript.new(
            js_code,
            frames,
            injection_time,
        )

    def on_webview_create(self, webview, navigation_action):
        try:
            return
        except Exception:
            return

    def _setup_webview_handlers(self, webview):
        if hasattr(webview, 'connect'):
            webview.connect('context-menu', self.on_webview_context_menu)
            key_controller = Gtk.EventControllerKey()
            key_controller.connect('key-pressed', self.on_webview_key_press)
            webview.add_controller(key_controller)
            try:
                webview.connect('permission-request', self.on_permission_request)
            except (TypeError, ValueError):
                log.debug("permission-request signal unavailable")
        webview.connect('console-message', self.on_webview_console_message)
        webview.connect('load-changed', self.inject_security_headers)

    def on_permission_request(self, webview, request):
        try:
            request.deny()
        except Exception:
            log.debug("Failed to deny permission request", exc_info=True)
        return True

    def _configure_common_webview_settings(self, settings, webview):
        settings.set_enable_javascript(True)
        if hasattr(settings, 'set_enable_html5_local_storage'):
            settings.set_enable_html5_local_storage(True)
        if hasattr(settings, 'set_enable_html5_database'):
            settings.set_enable_html5_database(True)
        if hasattr(settings, 'set_auto_load_images'):
            settings.set_auto_load_images(True)
        if hasattr(settings, 'set_enable_smooth_scrolling'):
            settings.set_enable_smooth_scrolling(True)
        if hasattr(settings, 'set_enable_fullscreen'):
            settings.set_enable_fullscreen(True)
        if hasattr(settings, 'set_enable_developer_extras'):
            settings.set_enable_developer_extras(False)
        if hasattr(settings, 'set_enable_private_browsing'):
            settings.set_enable_private_browsing(False)
        if hasattr(settings, 'set_enable_write_console_messages_to_stdout'):
            settings.set_enable_write_console_messages_to_stdout(False)

    def inject_video_ad_skipper(self, webview):
        js_code = """
        (function() {
            console.log('Video Ad Skipper script injected');
            function clickSkip() {
                const skipBtn = document.querySelector('.ytp-ad-skip-button');
                if (skipBtn) {
                    skipBtn.click();
                    console.log('Ad skipped');
                }
            }
            const observer = new MutationObserver(() => {
                clickSkip();
            });
            observer.observe(document.body, { childList: true, subtree: true });
            setInterval(clickSkip, 1000);
        })();
        """
        script = WebKit.UserScript.new(
            js_code,
            WebKit.UserContentInjectedFrames.ALL_FRAMES,
            WebKit.UserScriptInjectionTime.END,
        )
        webview.get_user_content_manager().add_script(script)

    def _process_clicked_url(self, url, metadata):
        if not url:
            return
        try:
            if url.startswith('/'):
                source_webview = self.get_current_webview() or getattr(self, 'webview', None)
                current_uri = source_webview.get_uri() if source_webview else None
                if current_uri:
                    from urllib.parse import urljoin
                    url = urljoin(current_uri, url)
            if url.startswith('javascript:'):
                return
            self.open_url_in_new_tab(url)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def _extract_url_from_message(self, message_data):
        if message_data is None:
            return None, {}
        if hasattr(message_data, 'is_string') and message_data.is_string():
            return message_data.to_string(), {'url': message_data.to_string()}
        if isinstance(message_data, str):
            try:
                parsed = json.loads(message_data)
                if isinstance(parsed, dict):
                    return self._extract_url_from_dict(parsed)
                return str(parsed), {'url': str(parsed)}
            except (json.JSONDecodeError, TypeError):
                return message_data, {'url': message_data}
        if isinstance(message_data, dict):
            return self._extract_url_from_dict(message_data)
        return None, {}

    def _extract_url_from_dict(self, data):
        if not isinstance(data, dict):
            return None, {}
        url = data.get('url', '')
        if not url and 'message' in data:
            url = data.get('message', '')
        return url, data.copy()

    def on_void_link_clicked(self, user_content_manager, js_message):
        if hasattr(js_message, 'get_js_value'):
            message_data = js_message.get_js_value()
            if hasattr(message_data, 'to_dict') and callable(message_data.to_dict):
                message_data = message_data.to_dict()
        else:
            message_data = js_message
        url, metadata = self._extract_url_from_message(message_data)
        if url and url != "about:blank":
            GLib.idle_add(self._process_clicked_url, url, metadata)

    def setup_webview_settings(self, webview):
        try:
            settings = webview.get_settings()
            self.last_video_url = None
            settings.set_enable_write_console_messages_to_stdout(False)

            def on_console_message(webview, console_message):
                message = console_message.get_text()
                return any(msg in message for msg in [
                    'Unknown logging channel:',
                    'The resource was preloaded using link preload',
                    'was preloaded using link preload'
                ])
            os.environ['WEBKIT_DISABLE_COMPOSITING_MODE'] = '1'
            core_settings = {
                "enable-javascript": True,
                "enable-javascript-markup": True,
                "enable-html5-local-storage": True,
                "enable-page-cache": True,
                "media-playback-allows-inline": True,
                "media-playback-requires-user-gesture": False,
                "auto-load-images": True,
                "enable-caret-browsing": False,
                "enable-webaudio": True,
                "enable-webgl": True,
                "enable-mediasource": True,
                "enable-encrypted-media": True,
                "enable-media-stream": True,
                "enable-webrtc": True,
                "enable-developer-extras": False,
                "enable-site-specific-quirks": False,
                "enable-write-console-messages-to-stdout": False,
            }
            try:
                if hasattr(settings, "set_user_agent"):
                    settings.set_user_agent(BROWSER_USER_AGENT)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            for key, value in core_settings.items():
                try:
                    if hasattr(settings, f"set_{key.replace('-', '_')}"):
                        getattr(settings, f"set_{key.replace('-', '_')}")(value)
                    else:
                        settings.set_property(key, value)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            try:
                if hasattr(settings, 'set_hardware_acceleration_policy'):
                    policy = getattr(WebKit, 'HardwareAccelerationPolicy', None)
                    if policy:
                        settings.set_hardware_acceleration_policy(policy.ALWAYS)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            try:
                context = webview.get_context()
                if hasattr(context, 'get_website_data_manager'):
                    manager = context.get_website_data_manager()
                    if hasattr(manager, 'set_cache_model'):
                        manager.set_cache_model(WebKit.CacheModel.DOCUMENT_BROWSER)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            self._init_gstreamer()
            try:
                if hasattr(settings, 'set_enable_webrtc_hardware_acceleration'):
                    settings.set_enable_webrtc_hardware_acceleration(True)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            try:
                settings.set_enable_mediasource(True)
                settings.set_enable_media_capabilities(True)
                settings.set_enable_media_stream(True)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            try:
                context = webview.get_context()
                if context:
                    if hasattr(context, "set_process_model"):
                        context.set_process_model(WebKit.ProcessModel.MULTIPLE_SECONDARY_PROCESSES)
                    if hasattr(context, "set_media_playback_requires_user_gesture"):
                        context.set_media_playback_requires_user_gesture(False)
                    if hasattr(settings, "set_auto_play_policy"):
                        settings.set_auto_play_policy(WebKit.AutoPlayPolicy.ALLOW)
                    if hasattr(context, "set_webrtc_ice_transport_policy"):
                        context.set_webrtc_ice_transport_policy(WebKit.WebRTCIceTransportPolicy.ALL)
                    if hasattr(context, "set_cache_model"):
                        context.set_cache_model(WebKit.CacheModel.DOCUMENT_BROWSER)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            if getattr(self, "tor_enabled", False):
                try:
                    ip_policy = getattr(
                        getattr(WebKit, "WebRTCIPHandlingPolicy", None),
                        "RELAY_ONLY",
                        None,
                    )
                    if ip_policy is not None and hasattr(
                        settings, "set_webrtc_ip_handling_policy"
                    ):
                        settings.set_webrtc_ip_handling_policy(ip_policy)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
                try:
                    ice_policy = getattr(
                        getattr(WebKit, "WebRTCIceTransportPolicy", None),
                        "RELAY",
                        None,
                    )
                    if ice_policy is not None and hasattr(
                        settings, "set_webrtc_ice_transport_policy"
                    ):
                        settings.set_webrtc_ice_transport_policy(ice_policy)
                    elif ice_policy is not None and hasattr(
                        context, "set_webrtc_ice_transport_policy"
                    ):
                        context.set_webrtc_ice_transport_policy(ice_policy)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        return webview

    def register_error_handlers(self):
        self.error_handlers = {}
        if hasattr(self, 'webview') and hasattr(self.webview, 'connect'):
            self.webview.connect('load-failed', self.on_load_failed)
        self.error_handlers["gtk_warning"] = self.handle_gtk_warning
        self.error_handlers["network_error"] = self.handle_network_error
        self.error_handlers["webview_error"] = self.handle_webview_error
        self.error_handlers["memory_error"] = self.handle_memory_error

    def on_load_failed(self, webview, load_event, failing_uri, error):
        error_message = self.error_handlers.get(error.code, f"Unknown error: {error.message}")
        safe_uri = html.escape(failing_uri or "", quote=True)
        safe_message = html.escape(str(error_message), quote=True)
        error_html = f"""
        <html>
        <head><title>Error loading page</title></head>
        <body style="font-family: sans-serif; padding: 20px;">
            <h2>Error loading page</h2>
            <p>Could not load the page: <strong>{safe_uri}</strong></p>
            <p><em>{safe_message}</em></p>
            <p><a href="{safe_uri}">Try again</a> or <a href="about:blank">go to home page</a></p>
        </body>
        </html>
        """
        webview.load_alternate_html(error_html, failing_uri, None)
        return True

    def _create_icon_button(self, icon_name, callback, tooltip_text=None):
        image = Gtk.Image.new_from_icon_name(icon_name)
        button = Gtk.Button()
        button.set_child(image)
        button.set_has_frame(False)
        button.set_margin_start(2)
        button.set_margin_end(2)
        if tooltip_text:
            button.set_tooltip_text(tooltip_text)
        button.connect("clicked", callback)
        return button

    def on_zoom_in_clicked(self, button):
        self.zoom_in()

    def on_zoom_out_clicked(self, button):
        self.zoom_out()

    def on_zoom_reset_clicked(self, button):
        self.zoom_reset()

    def on_tor_status_clicked(self, button):
        self.toggle_tor(not self.tor_enabled)
        self.update_tor_status_indicator()

    def create_toolbar(self):
        if getattr(self, "toolbar", None) and self.toolbar.get_parent():
            return self.toolbar
        self.toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        self.toolbar.set_margin_start(4)
        self.toolbar.set_margin_end(4)
        self.toolbar.set_margin_top(2)
        self.toolbar.set_margin_bottom(2)
        self.toolbar.add_css_class("toolbar")
        try:
            self.toolbar.set_hexpand(True)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        nav_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        nav_box.add_css_class("linked")
        nav_box.append(self._create_icon_button("go-previous-symbolic",
                                             self.on_back_clicked,
                                             "Back"))
        nav_box.append(self._create_icon_button("go-next-symbolic",
                                             self.on_forward_clicked,
                                             "Forward"))
        nav_box.append(self._create_icon_button("view-refresh-symbolic",
                                             self.on_refresh_clicked,
                                             "Reload"))
        nav_box.append(self._create_icon_button("go-home-symbolic",
                                             lambda b: self.load_url(self.home_url),
                                             "Home"))
        self.toolbar.append(nav_box)
        url_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        url_box.add_css_class("linked")
        self.url_entry = Gtk.Entry(placeholder_text="Enter URL or search terms")
        self.url_entry.set_hexpand(True)
        self.url_entry.connect("activate", self.on_go_clicked)
        url_box.append(self.url_entry)
        go_button = Gtk.Button(label="Go")
        go_button.connect("clicked", self.on_go_clicked)
        url_box.append(go_button)
        self.toolbar.append(url_box)
        action_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        action_box.add_css_class("linked")
        action_box.append(self._create_icon_button("bookmark-new-symbolic",
                                                self.on_add_bookmark_clicked,
                                                "Add Bookmark"))
        action_box.append(self._create_icon_button("tab-new-symbolic",
                                                self.on_new_tab_clicked,
                                                "New Tab"))
        action_box.append(self._create_icon_button("camera-photo-symbolic",
                                                self.on_screenshot_clicked,
                                                "Take Screenshot"))
        zoom_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        zoom_box.add_css_class("linked")
        zoom_box.append(self._create_icon_button("zoom-out-symbolic",
                                              self.on_zoom_out_clicked,
                                              "Zoom Out"))
        zoom_box.append(self._create_icon_button("zoom-fit-best-symbolic",
                                              self.on_zoom_reset_clicked,
                                              "Reset Zoom"))
        zoom_box.append(self._create_icon_button("zoom-in-symbolic",
                                              self.on_zoom_in_clicked,
                                              "Zoom In"))
        self.toolbar.append(action_box)
        self.toolbar.append(zoom_box)
        try:
            dev_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
            dev_box.add_css_class("linked")
            inspect_button = Gtk.Button(label="Inspect")
            inspect_button.set_tooltip_text("Open Web Inspector")
            inspect_button.connect("clicked", self.on_inspect_clicked)
            dev_box.append(inspect_button)
            self.toolbar.append(dev_box)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        if hasattr(self, 'download_spinner') and self.download_spinner:
            self.download_spinner.set_halign(Gtk.Align.END)
            self.download_spinner.set_valign(Gtk.Align.CENTER)
            self.download_spinner.set_margin_start(6)
            self.download_spinner.set_margin_end(6)
            self.download_spinner.set_visible(False)
            self.toolbar.append(self.download_spinner)
        return self.toolbar

    def on_inspect_clicked(self, button=None):
        webview = self.get_current_webview() or getattr(self, 'webview', None)
        if not webview:
            return
        settings = getattr(webview, 'get_settings', lambda: None)()
        dev_enabled = False
        if settings:
            try:
                dev_enabled = bool(
                    getattr(settings, 'get_enable_developer_extras', lambda: None)()
                )
            except Exception:
                try:
                    dev_enabled = bool(settings.get_property('enable-developer-extras'))
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            if not dev_enabled:
                try:
                    if hasattr(settings, 'set_enable_developer_extras'):
                        settings.set_enable_developer_extras(True)
                    else:
                        settings.set_property('enable-developer-extras', True)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
        inspector = getattr(webview, 'get_inspector', lambda: None)()
        if inspector and hasattr(inspector, 'show'):
            inspector.show()
        elif hasattr(webview, 'run_javascript'):
            js = "console.log('[Inspector] Requested via toolbar'); debugger;"
            try:
                webview.run_javascript(js, None, None, None)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)

    def safe_show_popover(self, popover):
        if not popover:
            return
        try:
            if not popover.get_child():
                return
            if popover.get_visible():
                return
            child = popover.get_child()
            if (
                child
                and child.get_parent() is not None
                and child.get_parent() != popover
            ):
                try:
                    if hasattr(child, 'get_parent') and child.get_parent() is not None:
                        parent = child.get_parent()
                        if parent and hasattr(parent, "remove") and child.get_parent() == parent:
                            parent.remove(child)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            parent = popover.get_parent()
            if parent is None:
                pass
            popover.popup()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def _show_bookmarks_menu(self, button=None):
        if hasattr(self, "toolbar") and self.toolbar is not None:
            child = self.toolbar.get_first_child()
            while child:
                if (
                    isinstance(child, Gtk.MenuButton)
                    and child.get_label() == "Bookmarks"
                ):
                    popover = child.get_popover()
                    if popover:
                        self.safe_show_popover(popover)
                        break
                child = child.get_next_sibling()

    def update_bookmarks_menu(self, menu_container):
        if not menu_container:
            return
        try:
            while True:
                child = menu_container.get_first_child()
                if not child:
                    break
                menu_container.remove(child)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        if menu_container == self.bookmark_menu:
            scrolled = Gtk.ScrolledWindow()
            scrolled.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
            scrolled.set_property("height-request", 700)
            scrolled.set_property("width-request", 300)
            bookmarks_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            bookmarks_box.set_margin_top(6)
            bookmarks_box.set_margin_bottom(6)
            bookmarks_box.set_margin_start(6)
            bookmarks_box.set_margin_end(6)
            scrolled.set_child(bookmarks_box)
            menu_container.append(scrolled)
            menu_container = bookmarks_box
        if not hasattr(self, 'bookmarks') or not self.bookmarks:
            empty_label = Gtk.Label(label="No bookmarks yet")
            empty_label.set_margin_top(12)
            empty_label.set_margin_bottom(12)
            menu_container.append(empty_label)
        else:
            for bookmark in self.bookmarks:
                if isinstance(bookmark, str):
                    bookmark = {"url": bookmark, "title": None, "favicon": None}
                url = bookmark.get("url")
                if not url:
                    continue
                title = bookmark.get("title") or url
                display_text = (title[:30] + "...") if len(title) > 30 else title
                menu_item = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
                menu_item.set_hexpand(True)
                menu_item.set_halign(Gtk.Align.FILL)
                menu_item.set_margin_start(6)
                menu_item.set_margin_end(6)
                bookmark_btn = Gtk.Button()
                bookmark_btn.set_hexpand(True)
                bookmark_btn.set_halign(Gtk.Align.FILL)
                bookmark_btn.set_has_frame(False)
                bookmark_btn.set_can_focus(False)
                content_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
                content_box.set_hexpand(True)
                favicon = bookmark.get("favicon")
                favicon_img = Gtk.Image.new_from_icon_name("bookmark-new-symbolic")
                if favicon:
                    try:
                        if isinstance(favicon, str) and favicon.startswith("data:image/"):
                            encoded = favicon.split(",", 1)[1]
                        else:
                            encoded = favicon
                        if isinstance(encoded, str):
                            padding = len(encoded) % 4
                            if padding:
                                encoded += "=" * (4 - padding)
                            try:
                                image_data = base64.b64decode(encoded)
                                bytes_data = GLib.Bytes.new(image_data)
                                stream = Gio.MemoryInputStream.new_from_bytes(bytes_data)
                                try:
                                    pixbuf = GdkPixbuf.Pixbuf.new_from_stream(stream, None)
                                    if pixbuf:
                                        if pixbuf.get_width() != 16 or pixbuf.get_height() != 16:
                                            pixbuf = pixbuf.scale_simple(16, 16, GdkPixbuf.InterpType.BILINEAR)
                                        n_channels = pixbuf.get_n_channels()
                                        if pixbuf.get_bits_per_sample() != 8:
                                            raise ValueError("unsupported pixbuf depth")
                                        if n_channels == 4:
                                            fmt = Gdk.MemoryFormat.R8G8B8A8 if pixbuf.get_has_alpha() else Gdk.MemoryFormat.R8G8B8X8
                                        elif n_channels == 3:
                                            fmt = Gdk.MemoryFormat.R8G8B8
                                        else:
                                            raise ValueError("unsupported pixbuf channels")
                                        texture = Gdk.MemoryTexture.new(
                                            pixbuf.get_width(),
                                            pixbuf.get_height(),
                                            fmt,
                                            GLib.Bytes.new(pixbuf.get_pixels()),
                                            pixbuf.get_rowstride(),
                                        )
                                        favicon_img = Gtk.Picture.new_for_paintable(texture)
                                        favicon_img.set_size_request(16, 16)
                                except Exception:
                                    log.debug("Exception suppressed", exc_info=True)
                                finally:
                                    stream.close()
                            except Exception:
                                log.debug("Exception suppressed", exc_info=True)
                    except Exception:
                        log.debug("Exception suppressed", exc_info=True)
                favicon_img.set_margin_end(6)
                content_box.append(favicon_img)
                label = Gtk.Label(label=display_text)
                label.set_halign(Gtk.Align.START)
                label.set_ellipsize(3)
                content_box.append(label)
                bookmark_btn.set_child(content_box)
                bookmark_btn.set_tooltip_text(url)
                bookmark_btn.connect("clicked", lambda _, u=url: self.load_url(u))
                delete_btn = Gtk.Button()
                delete_btn.set_icon_name("edit-delete-symbolic")
                delete_btn.add_css_class("flat")
                delete_btn.set_tooltip_text("Delete bookmark")
                delete_btn.connect("clicked", self._on_delete_bookmark_clicked, url)
                menu_item.append(bookmark_btn)
                menu_item.append(delete_btn)
                menu_container.append(menu_item)
        if hasattr(self, 'bookmarks') and self.bookmarks:
            separator = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
            separator.set_margin_top(6)
            separator.set_margin_bottom(6)
            menu_container.append(separator)
            btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            btn_box.set_halign(Gtk.Align.CENTER)
            clear_btn = Gtk.Button(label="Clear All Bookmarks")
            clear_btn.set_halign(Gtk.Align.CENTER)
            clear_btn.connect("clicked", self._clear_all_bookmarks)
            btn_box.append(clear_btn)
            menu_container.append(btn_box)

    def do_startup(self):
        Gtk.Application.do_startup(self)

    def do_activate(self):
        if not self.wake_lock_active:
            self.wake_lock = self.inhibit(None, Gtk.ApplicationInhibitFlags.SUSPEND, "Prevent system suspend while browser is running")
            self.wake_lock_active = True
        if hasattr(self, "window") and self.window:
            try:
                self.window.present()
                return
            except Exception:
                self.window = None
        self.window = Gtk.ApplicationWindow(application=self)
        self.window.set_title("Shadow Browser")
        self.window.set_default_size(1200, 800)
        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        menubar = self.create_menubar()
        safe_widget_append(vbox, menubar)
        toolbar = self.create_toolbar()
        safe_widget_append(vbox, toolbar)
        safe_widget_append(vbox, self.notebook)
        self.download_manager.parent_window = self.window
        self.download_manager.show()
        safe_widget_append(vbox, self.download_manager.box)
        if not self.window.get_child():
            self.window.set_child(vbox)
        if not hasattr(self, '_window_signals_connected'):
            self.window.connect("close-request", self.on_window_destroy)
            self._window_signals_connected = True
        if self.tor_enabled and not self._tor_init_started:
            self._tor_init_started = True
            threading.Thread(
                target=self._tor_init_worker, daemon=True, name="tor-init"
            ).start()
        if len(self.tabs) == 0:
            self.restore_session()
            if len(self.tabs) == 0:
                self.add_new_tab(self.home_url)
        self.window.present()

    def do_shutdown(self):
        self._shutting_down = True
        try:
            if self.wake_lock_active and hasattr(self, 'wake_lock'):
                self.uninhibit(self.wake_lock)
                self.wake_lock_active = False
            self.save_session()
            self.save_tabs()
            if hasattr(self, '_popup_windows'):
                try:
                    for popup in self._popup_windows:
                        try:
                            popup.destroy()
                        except Exception:
                            log.debug("Exception suppressed", exc_info=True)
                    self._popup_windows = []
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            if hasattr(self, 'tor_manager') and self.tor_manager:
                try:
                    self.tor_manager.stop()
                    self.tor_manager = None
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            if hasattr(self, 'download_manager') and self.download_manager:
                try:
                    if hasattr(self.download_manager, 'box') and self.download_manager.box:
                        self.download_manager.clear_all()
                        try:
                            if hasattr(self.download_manager.box, 'get_parent') and self.download_manager.box.get_parent() is not None:
                                parent = self.download_manager.box.get_parent()
                                if parent and hasattr(parent, "remove") and self.download_manager.box.get_parent() == parent:
                                    parent.remove(self.download_manager.box)
                        except Exception:
                            log.debug("Exception suppressed", exc_info=True)
                        self.download_manager.box = None
                    if hasattr(self.download_manager, 'download_area') and self.download_manager.download_area:
                        try:
                            if hasattr(self.download_manager.download_area, 'get_parent') and self.download_manager.download_area.get_parent() is not None:
                                parent = self.download_manager.download_area.get_parent()
                                if parent and hasattr(parent, "remove") and self.download_manager.download_area.get_parent() == parent:
                                    parent.remove(self.download_manager.download_area)
                        except Exception:
                            log.debug("Exception suppressed", exc_info=True)
                        self.download_manager.download_area = None
                    if hasattr(self.download_manager, 'download_spinner') and self.download_manager.download_spinner:
                        try:
                            self.download_manager.download_spinner.stop()
                            self.download_manager.download_spinner.set_visible(False)
                        except Exception:
                            log.debug("Exception suppressed", exc_info=True)
                        self.download_manager.download_spinner = None
                    self.download_manager = None
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        Gtk.Application.do_shutdown(self)

    def handle_gtk_warning(self, message):
        return True

    def handle_network_error(self, url, error):
        return True

    def handle_webview_error(self, webview, error):
        return True

    def handle_memory_error(self, error):
        return True

    def _show_bookmarks_popover(self):
        popover = getattr(self, 'bookmark_popover', None)
        if popover is None:
            return
        if popover.get_visible():
            popover.popdown()
        else:
            popover.popup()

    def _close_bookmark_popover(self):
        if hasattr(self, 'bookmark_popover') and self.bookmark_popover and self.bookmark_popover.get_visible():
            self.bookmark_popover.popdown()

    def _on_key_pressed(self, controller, keyval, keycode, state):
        ctrl = (state & Gdk.ModifierType.CONTROL_MASK)
        shift = (state & Gdk.ModifierType.SHIFT_MASK)
        if ctrl and shift and keyval == Gdk.KEY_b:
            self._show_bookmarks_popover()
            return True
        if ctrl and keyval == Gdk.KEY_t:
            self.add_new_tab(self.home_url)
            return True
        elif ctrl and keyval == Gdk.KEY_w:
            current_page = self.notebook.get_current_page()
            if current_page >= 0 and current_page < len(self.tabs):
                self.on_tab_close_clicked(None, current_page)
            return True
        elif ctrl and keyval == Gdk.KEY_Tab:
            self.switch_to_next_tab()
            return True
        elif ctrl and shift and keyval == Gdk.KEY_Tab:
            self.switch_to_previous_tab()
            return True
        elif ctrl and keyval >= Gdk.KEY_1 and keyval <= Gdk.KEY_9:
            tab_index = keyval - Gdk.KEY_1
            if tab_index < len(self.tabs):
                self.notebook.set_current_page(tab_index)
            return True
        elif ctrl and keyval == Gdk.KEY_f:
            self.show_tab_search_dialog()
            return True
        return False

    def switch_to_next_tab(self):
        current_page = self.notebook.get_current_page()
        next_page = (current_page + 1) % len(self.tabs) if len(self.tabs) > 0 else current_page
        self.notebook.set_current_page(next_page)

    def switch_to_previous_tab(self):
        current_page = self.notebook.get_current_page()
        prev_page = (current_page - 1) % len(self.tabs) if len(self.tabs) > 0 else current_page
        self.notebook.set_current_page(prev_page)

    def show_tab_search_dialog(self):
        dialog = Gtk.Dialog(title="Search Tabs", parent=self.window)
        dialog.set_default_size(400, 300)
        search_entry = Gtk.Entry()
        search_entry.set_placeholder_text("Type to search tabs...")
        listbox = Gtk.ListBox()
        listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.update_tab_search_list(listbox, "")

        def on_search_changed(entry):
            search_text = entry.get_text().lower()
            self.update_tab_search_list(listbox, search_text)
        search_entry.connect("changed", on_search_changed)

        def on_row_activated(listbox, row):
            tab_index = getattr(row, 'tab_index', row.get_index())
            if 0 <= tab_index < len(self.tabs):
                self.notebook.set_current_page(tab_index)
                dialog.close()
        listbox.connect("row-activated", on_row_activated)
        content_area = dialog.get_content_area()
        content_area.append(search_entry)
        content_area.append(listbox)
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        dialog.connect("response", lambda dialog, response: dialog.close())
        dialog.show_all()
        search_entry.grab_focus()

    def update_tab_search_list(self, listbox, search_text=""):
        child = listbox.get_first_child()
        while child:
            next_child = child.get_next_sibling()
            listbox.remove(child)
            child = next_child
        for i, tab in enumerate(self.tabs):
            tab_title = ""
            tab_url = ""
            if hasattr(tab, 'webview') and tab.webview:
                if tab.webview.get_title():
                    tab_title = tab.webview.get_title()
                if tab.webview.get_uri():
                    tab_url = tab.webview.get_uri()
            display_text = f"{tab_title} - {tab_url}" if tab_title else tab_url
            if search_text == "" or search_text in display_text.lower():
                row = Gtk.ListBoxRow()
                row.tab_index = i
                label = Gtk.Label(label=display_text)
                label.set_halign(Gtk.Align.START)
                label.set_ellipsize(Pango.EllipsizeMode.END)
                label.set_max_width_chars(50)
                row.set_child(label)
                listbox.append(row)

    def _on_delete_bookmark_clicked(self, button, url):
        for i, bookmark in enumerate(self.bookmarks):
            if isinstance(bookmark, dict) and bookmark.get('url') == url:
                del self.bookmarks[i]
                self.save_json(BOOKMARKS_FILE, self.bookmarks)
                self._close_bookmark_popover()
                self.update_bookmarks_menu(self.bookmark_menu)
                break

    def _clear_all_bookmarks(self, button=None):
        self.bookmarks.clear()
        self.save_json(BOOKMARKS_FILE, self.bookmarks)
        self._close_bookmark_popover()
        self.update_bookmarks_menu(self.bookmark_menu)

    def create_menubar(self):
        menubar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        try:
            if hasattr(self, 'bookmark_menu_button') and self.bookmark_menu_button and hasattr(self.bookmark_menu_button, 'get_parent') and self.bookmark_menu_button.get_parent() is not None:
                try:
                    parent = self.bookmark_menu_button.get_parent()
                    if parent and hasattr(parent, "remove") and self.bookmark_menu_button.get_parent() == parent:
                        parent.remove(self.bookmark_menu_button)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            if not hasattr(self, 'bookmark_menu_button') or not self.bookmark_menu_button:
                self.bookmark_menu_button = Gtk.MenuButton(label="Bookmarks")
            self.bookmark_menu_button.set_tooltip_text("Show bookmarks")
            if not hasattr(self, 'bookmark_popover') or not self.bookmark_popover:
                self.bookmark_popover = Gtk.Popover()
            self.bookmark_popover.set_size_request(300, -1)
            if not hasattr(self, 'bookmark_menu') or self.bookmark_menu is None:
                self.bookmark_menu = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=5)
            else:
                try:
                    child = self.bookmark_menu.get_first_child()
                    while child:
                        next_child = child.get_next_sibling()
                        try:
                            if hasattr(child, 'get_parent') and child.get_parent() is not None:
                                parent = child.get_parent()
                                if parent and hasattr(parent, "remove") and child.get_parent() == parent:
                                    parent.remove(child)
                        except Exception:
                            log.debug("Exception suppressed", exc_info=True)
                        child = next_child
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            self.update_bookmarks_menu(self.bookmark_menu)
            self.bookmark_popover.set_child(self.bookmark_menu)
            self.bookmark_menu_button.set_popover(self.bookmark_popover)
            safe_widget_append(menubar, self.bookmark_menu_button)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        try:
            if hasattr(self, 'window') and self.window:
                shortcut_controller = Gtk.EventControllerKey()
                shortcut_controller.connect("key-pressed", self._on_key_pressed)
                self.window.add_controller(shortcut_controller)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        try:
            download_button = Gtk.Button(label="Downloads")
            download_button.set_tooltip_text("Open Downloads Folder")
            download_button.connect("clicked", self.on_downloads_clicked)
            safe_widget_append(menubar, download_button)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        try:
            settings_button = Gtk.Button(label="Settings")
            settings_button.set_tooltip_text("Open settings dialog")
            settings_button.connect("clicked", lambda x: self.on_settings_clicked(x))
            safe_widget_append(menubar, settings_button)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        try:
            self.tor_button = Gtk.Button()
            self.tor_button.add_css_class("tor-button")
            self.tor_button.set_tooltip_text("Toggle Tor connection")
            self.update_tor_button()
            self.tor_button.connect("clicked", self.on_tor_button_clicked)
            safe_widget_append(menubar, self.tor_button)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        try:
            clear_data_button = Gtk.Button(label="Clear Data")
            clear_data_button.set_tooltip_text("Clear browsing data")
            clear_data_button.connect("clicked", lambda x: self.create_clear_data_dialog().present())
            safe_widget_append(menubar, clear_data_button)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        try:
            about_button = Gtk.Button(label="About")
            about_button.connect("clicked", self.on_about)
            safe_widget_append(menubar, about_button)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        return menubar

    def _on_settings_save(self, button):
        self.adblocker.enabled = self.adblock_toggle.get_active()
        self.block_cross_origin_frames = self.cross_origin_toggle.get_active()
        self.incognito_mode = self.incognito_toggle.get_active()
        self.anti_fingerprinting_enabled = self.anti_fp_toggle.get_active()
        self.search_engine = self.search_engine_entry.get_text().strip()
        self.home_url = self.home_page_entry.get_text().strip()
        if self.home_url and not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', self.home_url):
            self.home_url = 'https://' + self.home_url
        new_settings = {
            'tor_enabled': bool(getattr(self, 'tor_enabled', False)),
            'adblock_enabled': bool(self.adblocker.enabled),
            'incognito_mode': bool(self.incognito_mode),
            'anti_fingerprinting_enabled': bool(self.anti_fingerprinting_enabled),
            'search_engine': self.search_engine,
            'home_url': self.home_url,
            'block_cross_origin_frames': bool(
                getattr(self, 'block_cross_origin_frames', True)
            ),
        }
        anti_fp_changed = (
            self._settings.get('anti_fingerprinting_enabled', True)
            != self.anti_fingerprinting_enabled
        )
        self._settings = new_settings
        self.save_json(SETTINGS_FILE, new_settings)
        if anti_fp_changed:
            with self.tabs_lock:
                for tab in self.tabs:
                    if hasattr(tab, 'webview') and tab.webview:
                        GLib.idle_add(tab.webview.reload)
        if hasattr(self, 'settings_dialog') and self.settings_dialog is not None:
            self.settings_dialog.emit("response", Gtk.ResponseType.APPLY)

    def _on_settings_dialog_response(self, dialog, response_id):
        if response_id == Gtk.ResponseType.ACCEPT or response_id == Gtk.ResponseType.OK:
            self._on_settings_save(None)
        if dialog:
            dialog.destroy()
        if hasattr(self, 'settings_dialog') and self.settings_dialog == dialog:
            self.settings_dialog = None

    def on_settings_clicked(self, button):
        if hasattr(self, "settings_dialog") and self.settings_dialog:
            self.settings_dialog.present()
            return
        self.settings_dialog = Gtk.Dialog(
            title="Settings",
            transient_for=self.window,
            modal=True,
            destroy_with_parent=False,
        )
        content_area = self.settings_dialog.get_child()
        grid = Gtk.Grid(column_spacing=10, row_spacing=10)
        content_area.append(grid)
        grid.set_margin_top(10)
        grid.set_margin_bottom(10)
        grid.set_margin_start(10)
        grid.set_margin_end(10)
        self.adblock_toggle = Gtk.CheckButton(label="Enable AdBlocker")
        self.adblock_toggle.set_active(getattr(self.adblocker, "enabled", True))
        grid.attach(self.adblock_toggle, 0, 0, 1, 1)
        self.incognito_toggle = Gtk.CheckButton(label="Enable Incognito Mode")
        self.incognito_toggle.set_active(getattr(self, "incognito_mode", False))
        grid.attach(self.incognito_toggle, 0, 1, 1, 1)
        self.anti_fp_toggle = Gtk.CheckButton(label="Enable Anti-Fingerprinting")
        self.anti_fp_toggle.set_active(getattr(self, "anti_fingerprinting_enabled", True))
        grid.attach(self.anti_fp_toggle, 0, 2, 1, 1)
        self.tor_toggle = Gtk.CheckButton(label="Enable Tor (Requires Tor to be installed)")
        self.tor_toggle.set_active(getattr(self, "tor_enabled", False))
        self.tor_toggle.connect("toggled", self.on_tor_toggled)
        grid.attach(self.tor_toggle, 0, 3, 2, 1)
        search_label = Gtk.Label(label="Default Search Engine URL:")
        search_label.set_halign(Gtk.Align.START)
        grid.attach(search_label, 0, 4, 1, 1)
        self.search_engine_entry = Gtk.Entry()
        self.search_engine_entry.set_text(getattr(self, "search_engine", "https://duckduckgo.com/?q={}"))
        grid.attach(self.search_engine_entry, 1, 4, 1, 1)
        home_label = Gtk.Label(label="Home Page URL:")
        home_label.set_halign(Gtk.Align.START)
        grid.attach(home_label, 0, 5, 1, 1)
        self.home_page_entry = Gtk.Entry()
        self.home_page_entry.set_text(getattr(self, "home_url", "https://duckduckgo.com/").replace("https://", "").replace("http://", ""))
        grid.attach(self.home_page_entry, 1, 5, 1, 1)
        self.cross_origin_toggle = Gtk.CheckButton(
            label="Block cross-origin subframes (iframes)"
        )
        self.cross_origin_toggle.set_active(
            getattr(self, "block_cross_origin_frames", True)
        )
        grid.attach(self.cross_origin_toggle, 0, 6, 2, 1)
        button_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        save_button = Gtk.Button(label="Save")
        cancel_button = Gtk.Button(label="Cancel")
        button_box.append(save_button)
        button_box.append(cancel_button)
        grid.attach(button_box, 0, 7, 2, 1)
        save_button.connect("clicked", self._on_settings_save)
        cancel_button.connect("clicked", lambda btn: self.settings_dialog.emit("response", Gtk.ResponseType.CANCEL))
        self.settings_dialog.connect("response", self._on_settings_dialog_response)
        self.settings_dialog.present()

    def toggle_tor(self, enabled):
        try:
            if not hasattr(self, 'tor_manager') or not self.tor_manager:
                self.tor_manager = TorManager()
            if enabled:
                if not self.tor_manager.is_running() and not self.tor_manager.start():
                    self.tor_status = "failed"
                    return False
                self.tor_enabled = True
                self.tor_status = "enabled"
                self._settings['tor_enabled'] = True
                self.save_json(SETTINGS_FILE, self._settings)
                self._invalidate_http_session()
                return True
            else:
                if hasattr(self, 'tor_manager') and self.tor_manager and not self.tor_manager.stop():
                    return False
                for tab in self.tabs:
                    if hasattr(tab, 'webview') and tab.webview:
                        session = self.tor_manager._get_network_session(tab.webview)
                        if session:
                            try:
                                session.set_proxy_settings(
                                    WebKit.NetworkProxyMode.NO_PROXY,
                                    None
                                )
                            except Exception:
                                log.debug("Exception suppressed", exc_info=True)
                for var in ['http_proxy', 'https_proxy', 'ftp_proxy', 'all_proxy']:
                    os.environ.pop(var, None)
                self.tor_enabled = False
                self.tor_status = "disabled"
                self._settings['tor_enabled'] = False
                self.save_json(SETTINGS_FILE, self._settings)
                self._invalidate_http_session()
                return True
        except Exception:
            self.tor_status = "error"
            return False

    def on_tor_toggled(self, toggle_button):
        enabled = toggle_button.get_active()
        if self.toggle_tor(enabled):
            with self.tabs_lock:
                for tab in self.tabs:
                    if hasattr(tab, 'webview'):
                        self.update_webview_tor_proxy(tab.webview)
                        GLib.idle_add(tab.webview.reload)
            if enabled:
                GLib.timeout_add(1000, self.update_tor_status_indicator)
        else:
            toggle_button.set_active(not enabled)
            self.show_error_message("Failed to toggle Tor. Please check the logs for more details.")
            self.update_tor_status_indicator()

    def update_webview_tor_proxy(self, webview):
        if not webview:
            return
        if self.tor_enabled and self.tor_manager and self.tor_manager.is_running():
            self.tor_manager.setup_proxy(webview)
        else:
            self.clear_webview_proxy(webview)

    def clear_webview_proxy(self, webview):
        session = None
        try:
            session = TorManager._get_network_session(webview)
        except Exception:
            session = None
        if session is None:
            try:
                session = WebKit.NetworkSession.get_default()
            except Exception:
                return
        try:
            session.set_proxy_settings(WebKit.NetworkProxyMode.NO_PROXY, None)
        except TypeError:
            try:
                session.set_proxy_settings(WebKit.NetworkProxySettings.new())
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def update_tor_status_indicator(self):
        icon = getattr(self, 'tor_status_icon', None)
        if icon is None:
            return
        is_running = bool(
            self.tor_enabled
            and getattr(self, 'tor_manager', None)
            and self.tor_manager.is_running()
        )
        icon.set_opacity(1.0 if is_running else 0.5)
        icon.set_tooltip_text(
            "Tor is enabled (click to disable)" if is_running
            else "Tor is disabled (click to enable)"
        )

    def update_tor_button(self):
        if not hasattr(self, 'tor_button') or not self.tor_button:
            return
        is_tor_running = (self.tor_enabled and
                        hasattr(self, 'tor_manager') and
                        self.tor_manager and
                        self.tor_manager.is_running())
        if is_tor_running:
            self.tor_button.set_label("🔗 Tor ON")
            self.tor_button.set_tooltip_text("Tor is enabled - Click to disable")
            css_provider = Gtk.CssProvider()
            css_provider.load_from_data(b"""
                .tor-button {
                    background: #ADD8E6;
                    color: black;
                    border: 1px solid #45a049;
                }
            """)
            display = self.tor_button.get_display() or Gdk.Display.get_default()
            if display:
                Gtk.StyleContext.add_provider_for_display(display, css_provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        else:
            self.tor_button.set_label("⚪ Tor OFF")
            self.tor_button.set_tooltip_text("Tor is disabled - Click to enable")
            css_provider = Gtk.CssProvider()
            css_provider.load_from_data(b"""
                .tor-button {
                    background: #ADD8E6;
                    color: white;
                    border: 1px solid #616161;
                }
            """)
            display = self.tor_button.get_display() or Gdk.Display.get_default()
            if display:
                Gtk.StyleContext.add_provider_for_display(display, css_provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

    def on_tor_button_clicked(self, button):
        current_state = (self.tor_enabled and
                        hasattr(self, 'tor_manager') and
                        self.tor_manager and
                        self.tor_manager.is_running())
        new_state = not current_state
        if self.toggle_tor(new_state):
            with self.tabs_lock:
                for tab in self.tabs:
                    if hasattr(tab, 'webview'):
                        self.update_webview_tor_proxy(tab.webview)
                        GLib.idle_add(tab.webview.reload)
            self.update_tor_button()
            if new_state:
                self.show_info_message("Tor enabled - All traffic now routed through Tor")
            else:
                self.show_info_message("Tor disabled - Using direct connection")
        else:
            self.show_error_message("Failed to toggle Tor connection")
            self.update_tor_button()

    def show_info_message(self, message):
        try:
            transient_for = self.window if hasattr(self, 'window') and self.window else None
            dialog = Gtk.MessageDialog(
                transient_for=transient_for,
                modal=True,
                message_type=Gtk.MessageType.INFO,
                buttons=Gtk.ButtonsType.OK,
         )
            dialog.connect("response", lambda d, r: d.destroy())
            dialog.present()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def on_anti_fingerprinting_toggled(self, toggle_button):
        self.anti_fingerprinting_enabled = toggle_button.get_active()
        with self.tabs_lock:
            for tab in self.tabs:
                GLib.idle_add(tab.webview.reload)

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
        main_box.append(content_box)
        button_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        button_box.set_halign(Gtk.Align.END)
        cancel_button = Gtk.Button(label="_Cancel", use_underline=True)
        cancel_button.connect("clicked", lambda btn: dialog.close())
        button_box.append(cancel_button)
        clear_button = Gtk.Button(label="_Clear Data", use_underline=True)
        clear_button.connect("clicked", lambda btn: self.on_clear_data_confirm(dialog))
        button_box.append(clear_button)
        main_box.append(button_box)
        dialog.set_child(main_box)
        return dialog

    def _iter_webview_contexts(self):
        contexts = []
        seen = set()
        webviews = [getattr(tab, "webview", None) for tab in self.tabs]
        webviews.append(getattr(self, "webview", None))
        for webview in webviews:
            if not webview:
                continue
            try:
                context = webview.get_context()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
                continue
            if context is not None and id(context) not in seen:
                seen.add(id(context))
                contexts.append(context)
        return contexts

    def clear_cookies(self):
        cleared = False
        for context in self._iter_webview_contexts():
            try:
                cookie_manager = context.get_cookie_manager()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
                continue
            if not cookie_manager:
                continue

            def on_cookies_deleted(manager, result, user_data=None):
                try:
                    manager.delete_all_cookies_finish(result)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)

            try:
                cookie_manager.delete_all_cookies(None, on_cookies_deleted, None)
                cleared = True
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        return cleared

    def clear_cache(self):
        try:
            webview = self.get_current_webview()
            if not webview:
                return False
            context = webview.get_context()
            if not context:
                return False
            try:
                if hasattr(context, 'clear_cache'):
                    context.clear_cache()
                if hasattr(context, 'clear_website_data'):
                    data_types = (
                        WebKit.WebsiteDataTypes.DISK_CACHE
                        | WebKit.WebsiteDataTypes.MEMORY_CACHE
                    )
                    for ctx in self._iter_webview_contexts():
                        if hasattr(ctx, 'clear_website_data'):
                            ctx.clear_website_data(
                                data_types,
                                0,
                                None, None, None
                            )
                current_uri = webview.get_uri()
                if current_uri:
                    webview.load_uri(current_uri)
                return True
            except Exception:
                current_uri = webview.get_uri()
                if current_uri:
                    webview.load_uri(current_uri)
                return True
        except Exception:
            return False

    def clear_history(self):
        self.history = []
        self.save_json(HISTORY_FILE, self.history)

    def on_clear_data_confirm(self, dialog):
        if hasattr(self, 'cookies_check') and self.cookies_check.get_active():
            self.clear_cookies()
        if hasattr(self, 'cache_check') and self.cache_check.get_active():
            self.clear_cache()
        if hasattr(self, 'history_check') and self.history_check.get_active():
            self.clear_history()
        if hasattr(self, 'local_storage_check') and self.local_storage_check.get_active():
            self.clear_all_data()
        if dialog and dialog.is_visible():
            dialog.destroy()

    def on_clear_data_response(self, dialog, response_id):
        if response_id == Gtk.ResponseType.OK:
            self.on_clear_data_confirm(dialog)
        dialog.destroy()

    def clear_all_data(self):
        data_types = 0
        if hasattr(self, 'cookies_check') and self.cookies_check.get_active():
            data_types |= WebKit.WebsiteDataTypes.COOKIES
            data_types |= WebKit.WebsiteDataTypes.WEBSQL_DATABASES
            data_types |= WebKit.WebsiteDataTypes.INDEXEDDB_DATABASE
        if hasattr(self, 'cache_check') and self.cache_check.get_active():
            data_types |= WebKit.WebsiteDataTypes.DISK_CACHE
            data_types |= WebKit.WebsiteDataTypes.MEMORY_CACHE
        if hasattr(self, 'history_check') and self.history_check.get_active():
            self.history = []
            self.save_json(HISTORY_FILE, self.history)
        if hasattr(self, 'local_storage_check') and self.local_storage_check.get_active():
            data_types |= WebKit.WebsiteDataTypes.LOCAL_STORAGE
            data_types |= WebKit.WebsiteDataTypes.SESSION_STORAGE
            data_types |= WebKit.WebsiteDataTypes.WEBSQL_DATABASES
            data_types |= WebKit.WebsiteDataTypes.INDEXEDDB_DATABASE
        if data_types == 0:
            return False
        cleared = False
        for context in self._iter_webview_contexts():
            if not hasattr(context, 'clear_website_data'):
                continue
            try:
                context.clear_website_data(data_types, 0, None, None, None)
                cleared = True
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        return cleared

    def on_downloads_clicked(self, button):
        downloads_dir = GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOWNLOAD)
        if not downloads_dir:
            downloads_dir = os.path.expanduser("~/Downloads")
        try:
            subprocess.Popen(["xdg-open", downloads_dir])
        except OSError:
            log.debug("Failed to open downloads directory", exc_info=True)

    def update_history(self, url):
        if getattr(self, "incognito_mode", False):
            return
        if not url or not isinstance(url, str):
            return
        if url.startswith(("http://", "https://")):
            if self.history and self.history[-1].get("url") == url:
                return
            try:
                parsed = urlparse(url)
                if parsed.netloc:
                    history_entry = {
                        "url": url,
                        "title": self.extract_tab_title(url),
                        "timestamp": time.time()
                    }
                    self.history.append(history_entry)
                    if len(self.history) > HISTORY_LIMIT:
                        self.history = self.history[-HISTORY_LIMIT:]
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
                    import base64
                    return base64.b64encode(buffer).decode('utf-8')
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
            return None
        favicon_data = process_favicon(favicon)
        for i, bookmark in enumerate(self.bookmarks):
            if isinstance(bookmark, dict) and bookmark.get('url') == url:
                if title is not None:
                    self.bookmarks[i]['title'] = title
                if favicon_data is not None:
                    self.bookmarks[i]['favicon'] = favicon_data
                self.save_json(BOOKMARKS_FILE, self.bookmarks)
                GLib.idle_add(self.update_bookmarks_menu, self.bookmark_menu)
                return True
            elif isinstance(bookmark, str) and bookmark == url:
                self.bookmarks[i] = {
                    'url': url,
                    'title': title or url,
                    'favicon': favicon_data
                }
                self.save_json(BOOKMARKS_FILE, self.bookmarks)
                GLib.idle_add(self.update_bookmarks_menu, self.bookmark_menu)
                return True
        if title is None:
            webview = self.get_current_webview()
            title = webview.get_title() if webview else url
        if isinstance(self.bookmarks, dict):
            self.bookmarks = [{'url': k, 'title': v.get('title', k), 'favicon': v.get('favicon')}
                           for k, v in self.bookmarks.items()]
        if not isinstance(self.bookmarks, list):
            self.bookmarks = []
        self.bookmarks.append({
            'url': url,
            'title': title,
            'favicon': favicon_data
        })
        self.save_json(BOOKMARKS_FILE, self.bookmarks)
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
            if paintable.save_to_png(tmp_path, None):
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
                    self.save_json(BOOKMARKS_FILE, self.bookmarks)
                    GLib.idle_add(self.update_bookmarks_menu, self.bookmark_menu)
                    break
        return _ready

    def load_json(self, filename, default=None):
        if default is None:
            default = {}
        if not filename:
            return default
        try:
            dirname = os.path.dirname(filename)
            if dirname:
                os.makedirs(dirname, exist_ok=True)
            if not os.path.exists(filename):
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
                except json.JSONDecodeError:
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
            dirname = os.path.dirname(filename) or "."
            fd, tmp_path = tempfile.mkstemp(
                dir=dirname, prefix=".tmp_", suffix=".json"
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(data, f)
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, filename)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        except Exception:
            log.debug("Failed to save %s", filename, exc_info=True)

    def show_error_message(self, message):
        """Display an error message dialog."""
        try:
            dialog = Gtk.MessageDialog(
                transient_for=self.window,
                message_type=Gtk.MessageType.ERROR,
                buttons=Gtk.ButtonsType.OK,
                text=message
            )
            dialog.connect("response", lambda d, r: d.destroy())
            dialog.present()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def _init_gstreamer(self):
        if not GST_AVAILABLE:
            return False
        os.environ.setdefault("GST_DEBUG", "*:1,alsa*:0")
        os.environ.setdefault("LIBVA_MESSAGING_LEVEL", "1")
        if os.path.exists("/dev/dri"):
            os.environ.setdefault("GST_VAAPI_ALL_DRIVERS", "1")
            os.environ.setdefault("LIBVA_DRIVER_NAME", "iHD")
            os.environ.setdefault("GST_VAAPI_ENABLED", "1")
            os.environ.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER", "0")
        os.environ.setdefault("GST_GL_PLATFORM", "egl")
        os.environ.setdefault("GST_GL_API", "gles2")
        os.environ.setdefault("WEBKIT_FORCE_SANDBOX", "1")
        if "--disable-gpu" in sys.argv:
            os.environ["GST_VAAPI_DISABLE"] = "1"
            os.environ["LIBVA_DRIVER_NAME"] = ""
        ok, _err = Gst.init_check(None)
        return ok

    def _load_texture_from_file(self, filepath):
        try:
            return Gdk.Texture.new_from_filename(filepath)
        except Exception:
            return None

    def on_about(self, button):
        about = Gtk.AboutDialog(transient_for=self.window)
        about.set_program_name("Shadow Browser")
        about.set_version("2.1")
        about.set_copyright(" 2025 ShadowyFigure")
        about.set_comments("A privacy-focused web browser")
        about.set_website("https://github.com/shadowyfigure/shadow-browser-")
        script_dir = os.path.dirname(os.path.abspath(__file__))
        image_path = os.path.join(script_dir, "background.png")
        if os.path.exists(image_path):
            texture = self._load_texture_from_file(image_path)
            if texture:
                about.set_logo(texture)
            else:
                about.set_logo_icon_name("web-browser")
        else:
            about.set_logo_icon_name("web-browser")
        about.present()

    def on_back_clicked(self, button):
        webview = self.get_current_webview()
        if webview and webview.can_go_back():
            webview.go_back()

    def on_screenshot_clicked(self, button):
        webview = self.get_current_webview()
        if not webview:
            self.show_info_message("No page to capture.")
            return
        if not hasattr(WebKit, "SnapshotRegion"):
            self.show_info_message("Screenshots are not supported by this WebKit build.")
            return
        try:
            webview.capture_snapshot(
                WebKit.SnapshotRegion.VISIBLE,
                WebKit.SnapshotOptions.NONE,
                None,
                self._on_snapshot_captured,
                None,
            )
        except Exception:
            log.debug("Screenshot capture failed", exc_info=True)
            self.show_info_message("Screenshot capture failed.")

    def _on_snapshot_captured(self, webview, result, user_data):
        try:
            snapshot = webview.capture_snapshot_finish(result)
        except Exception:
            log.debug("Screenshot finish failed", exc_info=True)
            GLib.idle_add(
                self.show_info_message, "Screenshot capture failed."
            )
            return
        if snapshot is None:
            GLib.idle_add(
                self.show_info_message, "Screenshot capture failed."
            )
            return
        try:
            pictures_dir = (
                GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_PICTURES)
                or os.path.expanduser("~/Pictures")
            )
            shot_dir = os.path.join(pictures_dir, "ShadowBrowser")
            os.makedirs(shot_dir, exist_ok=True)
            path = os.path.join(
                shot_dir, f"screenshot_{int(time.time())}.png"
            )
            if snapshot.save_to_png(path, None):
                GLib.idle_add(
                    self.show_info_message, f"Screenshot saved to {path}"
                )
            else:
                GLib.idle_add(
                    self.show_info_message, "Failed to write screenshot file."
                )
        except Exception:
            log.debug("Screenshot save failed", exc_info=True)
            GLib.idle_add(
                self.show_info_message, "Failed to save screenshot."
            )

    def _create_tab_with_close_button(self, url, webview, scrolled_window):
        """Unified method to create a tab with working close button"""
        label_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        title_label = Gtk.Label(label=self.extract_tab_title(url))
        title_label.add_css_class("tab-label")
        label_box.append(title_label)
        close_button = Gtk.Button.new_from_icon_name("window-close")
        close_button.set_size_request(24, 24)
        close_button.set_tooltip_text("Close tab")
        close_button.add_css_class("flat")
        tab = Tab(url, webview, scrolled_window)
        tab.label_widget = title_label
        tab.label_box = label_box
        tab.close_button = close_button
        label_box.append(close_button)
        index = self.notebook.append_page(scrolled_window, label_box)
        self.notebook.set_current_page(index)
        self.tabs.append(tab)
        self.webview_to_tab[webview] = tab
        self.tab_to_index[tab] = index

        def on_close_clicked(button):
            self.on_tab_close_clicked_by_button(button)
        gesture = Gtk.GestureClick.new()
        gesture.set_button(0)

        def on_gesture_pressed(g, n, x, y):
            picked = g.get_widget().pick(x, y, Gtk.PickFlags.DEFAULT)
            current = picked
            while current:
                if current == close_button:
                    on_close_clicked(close_button)
                    g.set_state(Gtk.EventSequenceState.CLAIMED)
                    return
                current = current.get_parent()
        gesture.connect("pressed", on_gesture_pressed)
        label_box.add_controller(gesture)

        def on_tab_right_click(gesture, n_press, x, y):
            if n_press == 1:
                self.show_tab_context_menu(tab, x, y)
        right_click_gesture = Gtk.GestureClick.new()
        right_click_gesture.set_button(3)
        right_click_gesture.connect("pressed", on_tab_right_click)
        label_box.add_controller(right_click_gesture)
        webview.connect("notify::favicon", self._on_favicon_changed)
        webview.connect("load-changed", self.on_load_changed)
        webview.connect("notify::title", self.on_title_changed)
        webview.connect("decide-policy", self.on_decide_policy)
        return tab

    def on_new_tab_clicked(self, button):
        self.add_new_tab(self.home_url)

    def add_new_tab(self, url):
        if not url or not isinstance(url, str):
            return
        url = url.strip()
        scheme = urlparse(url).scheme.lower()
        if scheme not in ("http", "https", "about", "file"):
            return
        webview = self.create_secure_webview()
        if webview is None:
            return
        if scheme == "file":
            webview._allow_local_file_nav = True
        webview.load_uri(url)
        scrolled_window = Gtk.ScrolledWindow()
        scrolled_window.set_vexpand(True)
        scrolled_window.set_child(webview)
        self._create_tab_with_close_button(url, webview, scrolled_window)

    def _page_contains_webview(self, page, webview):
        if not page or not webview:
            return False
        scrolled_window = page.get_child()
        if not scrolled_window:
            return False
        child = scrolled_window.get_child()
        if child is None:
            return False
        if child == webview:
            return True
        if hasattr(child, 'get_first_child'):
            viewport_child = child.get_first_child()
            if viewport_child == webview:
                return True
        return False

    def on_tab_close_clicked_by_button(self, button):
        for i, tab in enumerate(self.tabs):
            if hasattr(tab, 'close_button') and tab.close_button == button:
                self.on_tab_close_clicked(button, i)
                break

    def on_tab_close_clicked(self, button, tab_index):
        if not (0 <= tab_index < len(self.tabs)):
            return
        tab = self.tabs.pop(tab_index)
        webview = getattr(tab, "webview", None)
        if not webview:
            return
        self.webview_to_tab.pop(webview, None)
        self.tab_to_index.pop(tab, None)
        for i, remaining_tab in enumerate(self.tabs[tab_index:], start=tab_index):
            self.tab_to_index[remaining_tab] = i
        page_index = next(
            (i for i in range(self.notebook.get_n_pages())
            if self._page_contains_webview(self.notebook.get_nth_page(i), webview)),
            None
        )
        if page_index is not None:
            self.notebook.remove_page(page_index)
        if len(self.tabs) == 0:
            self.add_new_tab(self.home_url)
        if hasattr(tab, "webview") and tab.webview:
            try:
                if hasattr(tab.webview, 'disconnect_by_func'):
                    tab.webview.disconnect_by_func(self.on_load_changed)
                    tab.webview.disconnect_by_func(self.on_title_changed)
                    tab.webview.disconnect_by_func(self.on_decide_policy)
                    tab.webview.disconnect_by_func(self._on_favicon_changed)
                tab.webview.load_uri("about:blank")
                if hasattr(tab.webview, 'destroy'):
                    tab.webview.destroy()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            tab.webview = None
        if hasattr(tab, "label_widget"):
            tab.label_widget = None
        if hasattr(tab, "favicon_widget"):
            tab.favicon_widget = None
        if hasattr(tab, "close_button"):
            tab.close_button = None
        if hasattr(tab, "label_box"):
            tab.label_box = None

    def on_load_changed(self, webview, load_event):
        if not hasattr(self, 'download_spinner') or not self.download_spinner:
            return
        current_webview = self.get_current_webview()
        current_url = webview.get_uri() or ""
        if _is_media_url(current_url):
            return
        if load_event == WebKit.LoadEvent.COMMITTED:
            if webview == current_webview:
                if hasattr(self, 'url_entry') and self.url_entry:
                    self.url_entry.set_text(current_url)
                    current_tab = self.webview_to_tab.get(webview)
                    if current_tab:
                        current_tab.url = current_url
                        if current_tab.label_widget and not webview.get_title():
                            current_tab.label_widget.set_text(self.extract_tab_title(current_url))
                GLib.idle_add(self.download_spinner.start)
                GLib.idle_add(lambda: self.download_spinner.set_visible(True))
        elif load_event == WebKit.LoadEvent.FINISHED:
            if hasattr(self, 'url_entry') and self.url_entry and webview == current_webview:
                self.url_entry.set_text(current_url)
            current_tab = self.webview_to_tab.get(webview)
            if current_tab:
                current_tab.url = current_url
                if current_tab.label_widget and not webview.get_title():
                    current_tab.label_widget.set_text(self.extract_tab_title(current_url))
            uri = webview.get_uri()
            if (
                uri
                and uri.startswith(("http://", "https://"))
                and not webview.get_property("favicon")
                and getattr(webview, '_favicon_fetched_uri', None) != uri
            ):
                webview._favicon_fetched_uri = uri
                threading.Thread(
                    target=self.fetch_favicon,
                    args=(uri, lambda favicon: self.set_tab_favicon_from_fetch(webview, favicon)),
                    daemon=True
                ).start()
            if not _is_media_url(current_url):
                GLib.idle_add(self.download_spinner.stop)
                GLib.idle_add(lambda: self.download_spinner.set_visible(False))
            if current_url and not current_url.startswith(('about:', 'data:')):
                self.update_history(current_url)
            self._run_page_cleanup(webview)

    def on_title_changed(self, webview, param):
        title = webview.get_title() or "Untitled"
        url = webview.get_uri()
        if not url:
            return
        max_length = getattr(self, "tab_title_max_length", 10)
        display_title = title[:max_length - 3] + "..." if len(title) > max_length else title
        tab = self.webview_to_tab.get(webview)
        if not tab:
            return
        if hasattr(tab.label_widget, "set_text"):
            tab.label_widget.set_text(display_title)
        if hasattr(tab, "_favicon_fetch_started") and tab._favicon_fetch_started:
            return
        tab._favicon_fetch_started = True

        def update_favicon(texture):
            tab._favicon_fetch_started = False
            if texture:
                self._update_tab_favicon(tab, texture)
                self._update_bookmark_favicon(url, texture)
        self.get_favicon(url, callback=update_favicon)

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
            updated = False
            for i, bookmark in enumerate(self.bookmarks):
                if isinstance(bookmark, dict) and bookmark.get('url') == url:
                    self.bookmarks[i]['favicon'] = base64_data
                    updated = True
                    break
            if updated:
                self.save_json(BOOKMARKS_FILE, self.bookmarks)
                if hasattr(self, 'bookmark_menu'):
                    GLib.idle_add(self.update_bookmarks_menu, self.bookmark_menu)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def _update_tab_favicon(self, tab, favicon):
        if not favicon or not hasattr(tab, "label_box"):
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

    def on_webview_key_press(self, controller, keyval, keycode, state):
        ctrl = bool(state & Gdk.ModifierType.CONTROL_MASK)
        shift = bool(state & Gdk.ModifierType.SHIFT_MASK)
        webview = controller.get_widget()
        if keyval == Gdk.KEY_F12:
            insp = webview.get_inspector() if hasattr(webview, 'get_inspector') else None
            if insp and hasattr(insp, 'show'):
                insp.show()
                return True
        if ctrl and shift and keyval in (Gdk.KEY_i, Gdk.KEY_I):
            insp = webview.get_inspector() if hasattr(webview, 'get_inspector') else None
            if insp and hasattr(insp, 'show'):
                insp.show()
                return True

    def on_webview_context_menu(self, webview, context_menu, hit_test_result):
        settings = getattr(webview, "get_settings", lambda: None)()
        dev_enabled = False
        if settings:
            get_extras = getattr(settings, "get_enable_developer_extras", None)
            if callable(get_extras):
                dev_enabled = bool(get_extras())
            elif hasattr(settings, "get_property"):
                dev_enabled = bool(settings.get_property("enable-developer-extras"))
        if not dev_enabled:
            return False
        if hasattr(WebKit, "ContextMenuItem") and hasattr(WebKit, "ContextMenuAction"):
            item = WebKit.ContextMenuItem.new_from_stock_action(
                WebKit.ContextMenuAction.INSPECT_ELEMENT
            )
            if item and hasattr(context_menu, "append"):
                context_menu.append(item)
                return False

            def _activate_inspect(_item):
                inspector = getattr(webview, "get_inspector", lambda: None)()
                if inspector and hasattr(inspector, "show"):
                    inspector.show()
                    return
                if hasattr(webview, "run_javascript"):
                    js = (
                        "(function(){"
                        "if (window.webkit && window.webkit.messageHandlers) {"
                        "console.log('Inspector requested');"
                        "}"
                        "})();"
                    )
                    webview.run_javascript(js, None, None, None)
            if hasattr(WebKit, "ContextMenuItem"):
                item = WebKit.ContextMenuItem.new_from_stock_action_with_label(
                    WebKit.ContextMenuAction.NO_ACTION, "Inspect Element"
                )
                if hasattr(item, "connect"):
                    item.connect("activate", _activate_inspect)
                if hasattr(context_menu, "append"):
                    context_menu.append(item)
        return False
    BLOCKED_INTERNAL_URLS = (
        "about:blank",
        "about:srcdoc",
        "blob:",
        "data:",
        "about:debug",
    )
    allow_about_blank = False

    def is_internal_url_blocked(self, url, is_main_frame):
        if not url:
            return False
        if url.startswith("about:blank") and not self.allow_about_blank:
            return True
        if url in self.BLOCKED_INTERNAL_URLS:
            return True
        return not is_main_frame and url.startswith(("about:", "data:", "blob:", "_blank", "_data:"))

    def _handle_navigation_action(self, webview, decision, navigation_action):
        if not navigation_action:
            decision.ignore()
            return True
        request = navigation_action.get_request()
        if not request:
            decision.ignore()
            return True
        requested_url = request.get_uri()
        if not requested_url:
            decision.ignore()
            return True
        lower_url = requested_url.lower()
        if lower_url.startswith("javascript:"):
            decision.ignore()
            return True
        is_main_frame = True
        try:
            frame = getattr(navigation_action, "get_frame", lambda: None)()
            if frame and hasattr(frame, "is_main_frame"):
                is_main_frame = frame.is_main_frame()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        if self.is_internal_url_blocked(requested_url, is_main_frame):
            decision.ignore()
            return True
        if lower_url.startswith(("about:", "data:", "blob:", "_data:", "_blank", "_parent", "_self", "_top", "_window")):
            if not is_main_frame:
                decision.ignore()
                return True
            decision.use()
            return True
        parsed = urlparse(requested_url)
        if parsed.scheme == "file":
            if (
                is_main_frame
                and getattr(webview, "_allow_local_file_nav", False)
            ):
                webview._allow_local_file_nav = False
                decision.use()
                return True
            decision.ignore()
            return True
        if parsed.scheme not in {"http", "https"}:
            decision.ignore()
            return True
        if not is_safe_http_url(requested_url, block_internal=True):
            decision.ignore()
            return True
        if (
            not is_main_frame
            and getattr(self, "block_cross_origin_frames", True)
        ):
            top_url = webview.get_uri()
            if top_url:
                top_host = urlparse(top_url).hostname
                req_host = parsed.hostname
                if top_host and req_host and top_host != req_host:
                    decision.ignore()
                    return True
        if self.adblocker.is_blocked(requested_url):
            decision.ignore()
            return True
        if not is_main_frame and self.social_tracker_blocker.is_tracker(requested_url):
            decision.ignore()
            return True
        if lower_url.endswith(tuple(DOWNLOAD_EXTENSIONS)):
            self.start_manual_download(requested_url)
            decision.ignore()
            return True
        decision.use()
        return True

    _PAGE_CLEANUP_JS = """
        document.querySelectorAll('a').forEach(a => {
            if (!a.textContent.trim() && !a.innerHTML.trim()) {
                a.remove();
            }
        });
    """

    def _run_page_cleanup(self, webview):
        try:
            webview.evaluate_javascript(
                self._PAGE_CLEANUP_JS, -1, None, None, None, None
            )
        except Exception:
            try:
                script = WebKit.UserScript.new(
                    self._PAGE_CLEANUP_JS,
                    WebKit.UserContentInjectedFrames.ALL_FRAMES,
                    WebKit.UserScriptInjectionTime.END,
                    None,
                    None
                )
                webview.get_user_content_manager().add_script(script)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)

    def _handle_new_window_action(self, webview, decision):
        navigation_action = decision.get_navigation_action()
        if navigation_action is None:
            decision.ignore()
            return True
        request = navigation_action.get_request()
        if request is None:
            decision.ignore()
            return True
        url = request.get_uri()
        if url is None:
            decision.ignore()
            return True
        if url.lower() in ["about:blank", "javascript:void(0)"]:
            decision.ignore()
            return True
        if url.lower().endswith(tuple(DOWNLOAD_EXTENSIONS)):
            self.start_manual_download(url)
            decision.ignore()
            return True
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https"):
            decision.ignore()
            return True
        if not is_safe_http_url(url, block_internal=True):
            decision.ignore()
            return True
        if self.adblocker.is_blocked(url):
            decision.ignore()
            return True
        new_webview = self.create_secure_webview()
        if new_webview is None:
            decision.ignore()
            return True
        self.add_webview_to_tab(new_webview)
        new_webview.load_uri(url)
        decision.ignore()
        return True

    def on_decide_policy(self, webview, decision, decision_type):
        if decision_type == WebKit.PolicyDecisionType.NAVIGATION_ACTION:
            navigation_action = decision.get_navigation_action()
            if not navigation_action:
                decision.ignore()
                return True
            request = navigation_action.get_request()
            if not request:
                decision.ignore()
                return True
            uri = request.get_uri()
            if uri in ["about:blank#blocked", "about:blank"]:
                decision.use()
                return True
            return self._handle_navigation_action(webview, decision, navigation_action)
        elif decision_type == WebKit.PolicyDecisionType.NEW_WINDOW_ACTION:
            return self._handle_new_window_action(webview, decision)
        decision.use()
        return True

    def add_download_spinner(self, toolbar):
        if toolbar:
            toolbar.append(self.download_spinner)
            self.download_spinner.set_halign(Gtk.Align.END)
            self.download_spinner.set_valign(Gtk.Align.END)
            self.download_spinner.set_margin_start(10)
            self.download_spinner.set_margin_end(10)
            self.download_spinner.set_visible(True)

    def _schedule_download_callback(self, func, *args):
        if getattr(self, "_shutting_down", False):
            return
        GLib.idle_add(func, *args)

    def start_manual_download(self, url):
        def download_thread():
            progress_info = {}
            try:
                parsed_url = urlparse(url)
                if not is_safe_download_url(url):
                    raise ValueError("Unsafe download URL")
                session = self._create_http_session()
                with session.get(url, stream=True, timeout=30) as response:
                    response.raise_for_status()
                    content_disposition = response.headers.get("content-disposition", "")
                    filename = None
                    if content_disposition:
                        filename_match = re.search(r'filename[^;=]*=([^;\n]*)', content_disposition, flags=re.IGNORECASE)
                        if filename_match:
                            filename = filename_match.group(1).strip('\'" ')
                            filename = safe_filename(unquote(filename))
                    if not filename:
                        filename = _get_filename_from_download_url(parsed_url)
                    base_name, ext = os.path.splitext(filename)
                    if not ext:
                        content_type = response.headers.get('content-type', '')
                        ext = _get_extension_from_content_type(content_type)
                        if ext:
                            filename = f"{base_name}{ext}"
                    downloads_dir = GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOWNLOAD) or os.path.expanduser("~/Downloads")
                    os.makedirs(downloads_dir, exist_ok=True)
                    base_name, ext = os.path.splitext(filename)
                    counter = 1
                    while os.path.exists(os.path.join(downloads_dir, filename)):
                        filename = f"{base_name}_{counter}{ext}"
                        counter += 1
                    filepath = os.path.join(downloads_dir, filename)
                    total_size = int(response.headers.get("content-length", 0))
                    progress_info = {
                        "filename": filename,
                        "total_size": total_size,
                        "cancelled": False,
                        "done": False,
                    }
                    self._schedule_download_callback(
                        self.download_manager.add_progress_bar, progress_info
                    )
                    last_progress_update = 0.0
                    last_sent_progress = -1.0
                    with open(filepath, "wb") as f:
                        downloaded = 0
                        for chunk in response.iter_content(chunk_size=65536):
                            if progress_info["cancelled"]:
                                break
                            if chunk:
                                f.write(chunk)
                                downloaded += len(chunk)
                                progress = downloaded / total_size if total_size > 0 else 0
                                now = time.monotonic()
                                if (
                                    progress - last_sent_progress >= 0.01
                                    or now - last_progress_update >= 0.25
                                ):
                                    last_sent_progress = progress
                                    last_progress_update = now
                                    self._schedule_download_callback(
                                        self.download_manager.update_progress,
                                        progress_info, progress,
                                    )
                    if not progress_info["cancelled"]:
                        progress_info["done"] = True
                        self._schedule_download_callback(
                            self.download_manager.download_finished, progress_info
                        )
            except requests.exceptions.RequestException as e:
                progress_info["done"] = True
                self._schedule_download_callback(
                    self.download_manager.download_failed,
                    progress_info, f"Download request failed: {e}",
                )
            except Exception as e:
                progress_info["done"] = True
                self._schedule_download_callback(
                    self.download_manager.download_failed,
                    progress_info, f"Unexpected download error: {e}",
                )
            finally:
                if progress_info and not progress_info.get("done"):
                    download_key = progress_info.get("key") or progress_info.get("filename")
                    if download_key:
                        self._schedule_download_callback(
                            self.download_manager.cleanup_download, download_key
                        )
        thread = threading.Thread(
            target=download_thread, daemon=True, name=f"download_{url}"
        )
        thread.start()
        return thread.ident

    def on_forward_clicked(self, button):
        webview = self.get_current_webview()
        if webview and webview.can_go_forward():
            webview.go_forward()

    def on_go_clicked(self, button):
        url = self.url_entry.get_text().strip()
        self.load_url(url)

    def load_url(self, url):
        normalized_url = normalize_navigation_url(url, getattr(self, "search_engine", None))
        if normalized_url is None or not is_safe_http_url(normalized_url, block_internal=True):
            return
        url = normalized_url
        webview = self.get_current_webview()
        if webview:
            webview.load_uri(url)
            if hasattr(self, 'url_entry') and self.url_entry:
                self.url_entry.set_text(url)

    def on_refresh_clicked(self, button):
        webview = self.get_current_webview()
        if webview:
            webview.reload()

    def extract_tab_title(self, url):
        max_length = 30
        try:
            parsed = urlparse(url)
            title = parsed.netloc or "New Tab"
            if len(title) > max_length:
                title = title[: max_length - 3] + "..."
            return title
        except Exception:
            return "New Tab"

    def save_session(self):
        if getattr(self, "incognito_mode", False):
            return
        session_data = [
            {
                "url": tab.url,
                "title": (
                    tab.webview.get_title()
                    if getattr(tab, 'webview', None) and tab.webview.get_title()
                    else (tab.label_widget.get_text() if getattr(tab, 'label_widget', None) else "")
                ),
            }
            for tab in self.tabs
        ]
        self.save_json(SESSION_FILE, session_data)

    def save_tabs(self):
        if getattr(self, "incognito_mode", False):
            return
        tabs_data = [tab.url for tab in self.tabs if tab.url]
        self.save_json(TABS_FILE, tabs_data)

    def restore_session(self):
        if os.path.exists(SESSION_FILE):
            session_data = self.load_json(SESSION_FILE)
            if session_data and isinstance(session_data, list):
                for tab_data in session_data:
                    if isinstance(tab_data, dict) and "url" in tab_data:
                        self.add_new_tab(tab_data["url"])

    def apply_theme(self):
        settings = Gtk.Settings.get_default()
        settings.set_property("gtk-application-prefer-dark-theme", self.theme == "dark")

    def safe_window_cleanup(self):
        if not hasattr(self, 'window') or not self.window:
            return
        if hasattr(self.window, 'disconnect_by_func'):
            self.window.disconnect_by_func(self.on_window_destroy)
        if hasattr(self.window, 'get_child'):
            child = self.window.get_child()
            if child and hasattr(child, 'destroy'):
                    if hasattr(child, 'remove'):
                        self.window.remove(child)
                    child.destroy()
        if hasattr(self.window, 'destroy'):
            self.window.destroy()
        self.window = None

    def cleanup_widgets(self):
        for tab in self.tabs[:]:
            if hasattr(tab, 'webview') and tab.webview:
                try:
                    tab.webview.stop_loading()
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
                try:
                    if hasattr(tab.webview, 'destroy'):
                        tab.webview.destroy()
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
        try:
            while Gtk.events_pending():
                Gtk.main_iteration()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        self.webview_to_tab.clear()
        self.tab_to_index.clear()
        for tab in self.tabs[:]:
            if hasattr(tab, 'webview'):
                tab.webview = None
            if hasattr(tab, 'title_label'):
                tab.title_label = None
        self.tabs.clear()
        if hasattr(self, 'notebook') and self.notebook:
            try:
                for i in range(self.notebook.get_n_pages() - 1, -1, -1):
                    page = self.notebook.get_nth_page(i)
                    if page:
                        try:
                            self.notebook.remove_page(i)
                        except Exception:
                            log.debug("Exception suppressed", exc_info=True)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)

    def show_tab_context_menu(self, tab, x, y):
        menu = Gtk.Menu()
        close_item = Gtk.MenuItem(label="Close Tab")
        close_item.connect("activate", lambda _: self.on_tab_close_clicked(None, self.tab_to_index.get(tab, 0)))
        menu.append(close_item)
        close_others_item = Gtk.MenuItem(label="Close Other Tabs")
        close_others_item.connect("activate", lambda _: self.close_other_tabs(tab))
        menu.append(close_others_item)
        close_right_item = Gtk.MenuItem(label="Close Tabs to Right")
        close_right_item.connect("activate", lambda _: self.close_tabs_to_right(tab))
        menu.append(close_right_item)
        duplicate_item = Gtk.MenuItem(label="Duplicate Tab")
        duplicate_item.connect("activate", lambda _: self.duplicate_tab(tab))
        menu.append(duplicate_item)
        reload_item = Gtk.MenuItem(label="Reload Tab")
        reload_item.connect("activate", lambda _: self.reload_tab(tab))
        menu.append(reload_item)
        menu.show_all()
        menu.popup_at_pointer(None)

    def close_other_tabs(self, current_tab):
        tabs_to_close = [tab for tab in self.tabs if tab != current_tab]
        for tab in reversed(tabs_to_close):
            tab_index = self.tab_to_index.get(tab)
            if tab_index is not None:
                self.on_tab_close_clicked(None, tab_index)

    def close_tabs_to_right(self, current_tab):
        current_index = self.tab_to_index.get(current_tab)
        if current_index is None:
            return
        tabs_to_close = self.tabs[current_index + 1:]
        for tab in reversed(tabs_to_close):
            tab_index = self.tab_to_index.get(tab)
            if tab_index is not None:
                self.on_tab_close_clicked(None, tab_index)

    def duplicate_tab(self, tab):
        if hasattr(tab, 'url') and tab.url:
            self.open_url_in_new_tab(tab.url, allow_local=True)

    def reload_tab(self, tab):
        if hasattr(tab, 'webview') and tab.webview:
            tab.webview.reload()

    def disconnect_all_signals(self):
        pass

    def on_window_destroy(self, window):
        self.save_session()
        self.save_tabs()
        self.cleanup_widgets()
        self.disconnect_all_signals()
        if hasattr(self, '_popup_windows'):
            try:
                for popup in self._popup_windows:
                    try:
                        popup.destroy()
                    except Exception:
                        log.debug("Exception suppressed", exc_info=True)
                self._popup_windows = []
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        if hasattr(self, 'download_manager') and self.download_manager:
            try:
                self.download_manager.clear_all()
                self.download_manager = None
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        self.safe_window_cleanup()
        self.quit()

    def _on_webview_load_changed(self, webview, load_event):
        if load_event == WebKit.LoadEvent.STARTED:
            self._update_loading_state(webview, True)
        elif load_event == WebKit.LoadEvent.COMMITTED:
            self._inject_early_page_fixes(webview)
        elif load_event == WebKit.LoadEvent.FINISHED:
            self._update_loading_state(webview, False)
            self._handle_page_completion(webview)

    def _inject_early_page_fixes(self, webview):
        try:
            early_fix_script = """
            (function() {
                console.log('[WebKitGTK] Injecting early page fixes...');
                if (typeof document.addEventListener !== 'undefined') {
                    document.addEventListener('DOMContentLoaded', function() {
                        console.log('[WebKitGTK] DOM loaded, applying fixes...');
                        if (document.body) {
                            document.body.offsetHeight;
                        }
                        setTimeout(function() {
                            if (typeof window.init === 'function') {
                                try { window.init(); } catch(e) { console.log('[WebKitGTK] init() failed:', e); }
                            }
                            if (typeof window.setup === 'function') {
                                try { window.setup(); } catch(e) { console.log('[WebKitGTK] setup() failed:', e); }
                            }
                            if (typeof window.load === 'function') {
                                try { window.load(); } catch(e) { console.log('[WebKitGTK] load() failed:', e); }
                            }
                        }, 100);
                    });
                }
            })();
            """
            webview.evaluate_javascript(early_fix_script, -1, None, None, None)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def _handle_page_completion(self, webview):
        completion_script = """
        (function() {
            console.log('[WebKitGTK] Page load completed, checking for issues...');
            var hasContent = document.body && document.body.innerHTML.trim().length > 0;
            var hasImages = document.querySelectorAll('img').length > 0;
            var hasScripts = document.querySelectorAll('script').length > 0;
            console.log('[WebKitGTK] Content check:', {
                hasContent: hasContent,
                hasImages: hasImages,
                hasScripts: hasScripts,
                bodyHTML: document.body ? document.body.innerHTML.substring(0, 200) : 'No body'
            });
            if (!hasContent || (hasScripts && document.readyState === 'complete')) {
                setTimeout(function() {
                    console.log('[WebKitGTK] Triggering soft refresh for incomplete page...');
                    if (document.body) {
                        var originalHTML = document.body.innerHTML;
                        document.body.style.display = 'none';
                        document.body.offsetHeight;
                        document.body.style.display = '';
                        var event = new Event('DOMContentLoaded');
                        document.dispatchEvent(event);
                        var loadEvent = new Event('load');
                        window.dispatchEvent(loadEvent);
                    }
                }, 500);
            }
            if (typeof window.webkit === 'undefined') {
                console.log('[WebKitGTK] Applying compatibility layer...');
            }
        })();
        """
        webview.evaluate_javascript(completion_script, -1, None, None, None)

    def _update_loading_state(self, webview, loading):
        if hasattr(self, 'statusbar') and self.statusbar:
            self.statusbar.set_visible(loading)
            if loading:
                self.statusbar.push(0, "Loading...")
        if hasattr(self, 'refresh_button') and self.refresh_button:
            self.refresh_button.set_sensitive(not loading)

    def detect_environment(self):
        try:
            if os.path.exists('/.flatpak-info'):
                return 'flatpak'
            if 'SNAP' in os.environ:
                return 'snap'
            if os.path.exists('/proc/self/exe') and 'appimage' in os.readlink('/proc/self/exe'):
                return 'appimage'
            return 'native'
        except (OSError, FileNotFoundError, PermissionError):
            return 'unknown'

    def open_url_in_new_tab(self, url, allow_local=False):
        if not url or not isinstance(url, str):
            return
        url = url.strip()
        if not url:
            return
        is_local_file = False
        if allow_local:
            file_path = None
            if url.startswith("file://"):
                file_path = unquote(urlparse(url).path)
            elif not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) and os.path.exists(url):
                file_path = url
            if file_path:
                abs_path = Path(file_path).resolve()
                if abs_path.is_file():
                    url = "file://" + quote(str(abs_path), safe="/:")
                    is_local_file = True
                else:
                    return
        scheme = urlparse(url).scheme.lower()
        allowed_schemes = ("http", "https", "about")
        if allow_local:
            allowed_schemes += ("file",)
        if scheme not in allowed_schemes:
            return
        new_webview = self.create_secure_webview()
        if new_webview is None:
            return
        if is_local_file:
            new_webview._allow_local_file_nav = True
        new_webview.set_vexpand(True)
        new_webview.set_hexpand(True)
        new_webview.connect('create', self.on_webview_create)
        scrolled_window = Gtk.ScrolledWindow()
        scrolled_window.set_vexpand(True)
        scrolled_window.set_child(new_webview)
        self._create_tab_with_close_button(url, new_webview, scrolled_window)
        new_webview.load_uri(url)
        self.notebook.set_visible(True)

    def add_webview_to_tab(self, webview, is_terminal=False):
        if is_terminal and not hasattr(webview, 'is_terminal'):
            webview.is_terminal = True
        scrolled_window = Gtk.ScrolledWindow()
        scrolled_window.set_vexpand(True)
        scrolled_window.set_child(webview)
        label_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        title_text = "Terminal" if is_terminal else self.extract_tab_title(webview.get_uri() or "New Tab")
        title_label = Gtk.Label(label=title_text)
        label_box.append(title_label)
        close_button = Gtk.Button.new_from_icon_name("window-close")
        close_button.set_size_request(24, 24)
        close_button.add_css_class("flat")
        close_button.set_tooltip_text("Close tab")
        header_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        header_box.append(label_box)
        header_box.append(close_button)
        tab = Tab(webview.get_uri() or ("terminal" if is_terminal else ""), webview, scrolled_window)
        tab.title_label = title_label
        tab.close_button = close_button
        tab.header_box = header_box
        tab.is_terminal = is_terminal
        webview.connect("notify::favicon", self._on_favicon_changed)
        webview.connect("load-changed", self.on_load_changed)
        webview.connect("notify::title", self.on_title_changed)
        webview.connect("decide-policy", self.on_decide_policy)
        index = self.notebook.append_page(scrolled_window, header_box)
        self.tabs.append(tab)
        self.webview_to_tab[webview] = tab
        self.tab_to_index[tab] = index
        close_button.connect("clicked", self.on_tab_close_clicked_by_button)
        self.notebook.set_current_page(index)
        return tab

    def open_popup_window(self, webview, window_features):
        try:
            window = Gtk.Window(title="Popup")
            if hasattr(self, 'window') and self.window:
                window.set_transient_for(self.window)
            window.set_destroy_with_parent(True)
            window.set_modal(False)
            if window_features and hasattr(window_features, 'get_width') and hasattr(window_features, 'get_height'):
                try:
                    width = window_features.get_width()
                    height = window_features.get_height()
                    default_width = int(width) if width is not None else 800
                    default_height = int(height) if height is not None else 600
                    window.set_default_size(default_width, default_height)
                except (ValueError, TypeError):
                    window.set_default_size(800, 600)
            else:
                window.set_default_size(800, 600)
            vbox = Gtk.Box.new(Gtk.Orientation.VERTICAL, 0)
            if hasattr(webview, 'get_parent') and webview.get_parent() is not None:
                parent = webview.get_parent()
                if parent and hasattr(parent, "remove") and webview.get_parent() == parent:
                    parent.remove(webview)
                safe_widget_append(vbox, webview)
                close_button = Gtk.Button.new_from_icon_name("window-close")
                close_button.set_size_request(24, 24)
                close_button.set_tooltip_text("Close popup")
                window._webview = webview
                window._close_button = close_button
                close_button.connect("clicked", lambda btn: window.close())
                header_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
                header_box.append(close_button)
                vbox.append(header_box)
                window.set_child(vbox)

                def on_popup_destroy(widget):
                    if hasattr(window, '_webview'):
                        window._webview = None
                    if hasattr(window, '_close_button'):
                        window._close_button = None
                    if hasattr(window, '_vbox'):
                        window._vbox = None
                window.connect("destroy", on_popup_destroy)
                window._vbox = vbox
                window.present()
                return window
        except Exception:
            return None

    def inject_adware_cleaner(self, user_content_manager=None):
        content_manager = user_content_manager or self.content_manager
        script_source = """
        (function() {
            const playerSelectors = [
                '[class*="player" i]',
                '[id*="player" i]',
                '[class*="video" i]',
                '[id*="video" i]',
                '[class*="media" i]',
                '[id*="media" i]',
                'video', 'audio', 'object', 'embed',
                '[class*="jwplayer" i]',
                '[class*="vjs-" i]',
                '[class*="video-js" i]',
                '[class*="mejs-" i]',
                '[class*="flowplayer" i]',
                '[class*="plyr" i]',
                '[class*="shaka-" i]',
                '[class*="dash-" i]',
                '[class*="hls-" i]',
                '[class*="youtube" i]',
                '[class*="vimeo" i]',
                '[class*="netflix" i]',
                '[class*="hulu" i]',
                '[class*="amazon" i]',
                '[class*="disney" i]',
                '[class*="crunchyroll" i]',
                '[class*="funimation" i]',
                '[class*="tubi" i]',
                '[class*="peacock" i]',
                '[class*="paramount" i]',
                '[class*="hbomax" i]',
                '[class*="max" i]',
                '[class*="roku" i]',
                '[class*="twitch" i]',
                '[class*="kick" i]',
                '[class*="tiktok" i]',
                '[class*="instagram" i]',
                '[class*="facebook" i]',
                '[class*="twitter" i]',
                '[class*="x" i]',
                '[class*="snapchat" i]',
                '[class*="linkedin" i]',
                '[class*="pinterest" i]',
                '[class*="reddit" i]',
                '[class*="tumblr" i]',
                '[class*="discord" i]',
                '[class*="mixer" i]',
                '[class*="beam" i]',
                '[class*="hitbox" i]',
                '[class*="smashcast" i]',
                '[class*="azubu" i]',
                '[class*="dailymotion" i]',
                '[class*="vevo" i]',
                '[class*="mtv" i]',
                '[class*="vh1" i]',
                '[class*="bet" i]',
                '[class*="cm" i]'
            ];
            const whitelistedClasses = [
                'java', 'javaplayer', 'javaplugin', 'jvplayer', 'jwplayer',
                'video', 'player', 'mediaplayer', 'html5-video-player',
                'vjs-', 'mejs-', 'flowplayer', 'plyr', 'mediaelement',
                'shaka-', 'dash-', 'hls-', 'video-js', 'youtube', 'vimeo',
                'netflix', 'hulu', 'amazon', 'disney', 'crunchyroll', 'funimation',
                'tubi', 'peacock', 'paramount', 'hbomax', 'max', 'roku', 'twitch',
                'kick', 'tiktok', 'instagram', 'facebook', 'twitter', 'x', 'snapchat',
                'linkedin', 'pinterest', 'reddit', 'tumblr', 'discord', 'dailymotion',
                'vevo', 'mtv', 'vh1', 'bet', 'cm', 'logo', 'brand', 'sponsor', 'promo',
                'commercial', 'advert', 'banner', 'popup', 'overlay', 'modal', 'lightbox',
                'interstitial', 'pre-roll', 'mid-roll', 'post-roll', 'skip', 'close',
                'dismiss', 'hide', 'remove', 'block', 'mute', 'pause', 'stop', 'cancel',
                'exit', 'quit', 'end', 'finish', 'complete', 'done', 'finished', 'completed',
                'ended', 'stopped', 'paused', 'muted', 'blocked', 'removed', 'hidden',
                'dismissed', 'closed', 'skipped', 'post-rolled', 'mid-rolled', 'pre-rolled',
                'interstitialed', 'lightboxed', 'modaled', 'overlaid', 'popped', 'bannered',
                'advertised', 'promoted', 'sponsored', 'branded', 'logod', 'cmd'
            ];
            const blockedSelectors = [
                'iframe[src*="doubleclick.net" i]',
                'iframe[src*="googlesyndication.com" i]',
                'iframe[src*="adsystem.amazon" i]',
                'iframe[src*="adsystem" i]',
                'div[class*="ad-container" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])',
                'div[class*="ad_wrapper" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])',
                'div[class*="ad-wrapper" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])',
                'div[class*="popup" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])',
                'div[class*="overlay" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])',
                'div[class*="modal" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])',
                'div[class*="lightbox" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])'
            ];
            function isInPlayer(element) {
                let parent = element;
                while (parent) {
                    if (playerSelectors.some(selector => parent.matches && parent.matches(selector))) {
                        return true;
                    }
                    parent = parent.parentElement;
                }
                return false;
            }
            function hasPlayerClass(element) {
                let parent = element;
                while (parent) {
                    const classList = parent.classList || [];
                    for (const className of classList) {
                        if (whitelistedClasses.some(whitelist => className.toLowerCase().includes(whitelist.toLowerCase()))) {
                            return true;
                        }
                    }
                    parent = parent.parentElement;
                }
                return false;
            }
            function removeAds() {
                blockedSelectors.forEach(selector => {
                    try {
                        document.querySelectorAll(selector).forEach(el => {
                            if (el.offsetParent !== null && !isInPlayer(el) && !hasPlayerClass(el)) {
                                if (!el.querySelector('video, audio, object, embed')) {
                                    el.remove();
                                }
                            }
                        });
                    } catch (e) {
                        console.warn('Error in ad blocker:', e);
                    }
                });
            }
            document.addEventListener('DOMContentLoaded', removeAds);
            const observer = new MutationObserver(removeAds);
            observer.observe(document.body, {
                childList: true,
                subtree: true,
                attributes: true,
                attributeFilter: ['class', 'id', 'src']
            });
        })();
        """
        script = WebKit.UserScript.new(
            script_source,
            WebKit.UserContentInjectedFrames.ALL_FRAMES,
            WebKit.UserScriptInjectionTime.END,
        )
        content_manager.add_script(script)

    def inject_remove_malicious_links(self, user_content_manager=None):
        content_manager = user_content_manager or self.content_manager
        script_source = """
        function sanitizeLinks() {
            const links = document.querySelectorAll('a[href^="javascript:"]:not([href^="javascript:void(0)"])');
            links.forEach(link => {
                link.removeAttribute('onclick');
                link.removeAttribute('onmousedown');
                link.href = '#';
                link.title = 'Potentially harmful link blocked';
            });
        }
        document.addEventListener('DOMContentLoaded', sanitizeLinks);
        const observer = new MutationObserver(sanitizeLinks);
        observer.observe(document.body, { childList: true, subtree: true });
        """
        script = WebKit.UserScript.new(
                script_source,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.END,
            )
        content_manager.add_script(script)

    def disable_biometrics_in_webview(self, webview):
        script_source = """
        (function() {
            if (navigator.credentials) {
                const originalGet = navigator.credentials.get;
                const originalCreate = navigator.credentials.create;
                navigator.credentials.get = function(options) {
                    if (options && options.publicKey) {
                        return Promise.reject(new DOMException("Biometric login blocked by user", "NotAllowedError"));
                    }
                    return originalGet.apply(this, arguments);
                };
                navigator.credentials.create = function(options) {
                    if (options && options.publicKey) {
                        return Promise.reject(new DOMException("Biometric credential creation blocked", "NotAllowedError"));
                    }
                    return originalCreate.apply(this, arguments);
                };
            }
        })();
        """
        try:
            script = WebKit.UserScript.new(
                script_source,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.START,
            )
            content_manager = (
                webview.get_user_content_manager()
                if hasattr(webview, 'get_user_content_manager')
                else webview
            )
            content_manager.add_script(script)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def inject_anti_fingerprinting_script(self, user_content_manager):
        if not getattr(self, 'anti_fingerprinting_enabled', True):
            return
        dnt_script = """
        Object.defineProperty(navigator, 'doNotTrack', {
            get: function() { return '1'; }
        });
        """
        user_script = WebKit.UserScript.new(
            dnt_script,
            WebKit.UserContentInjectedFrames.TOP_FRAME,
            WebKit.UserScriptInjectionTime.START,
            [], []
        )
        user_content_manager.add_script(user_script)

    def _invalidate_http_session(self):
        with self._http_session_lock:
            self._http_session_generation += 1
            sessions = [entry[1] for entry in self._http_sessions.values()]
            self._http_sessions.clear()
        for session in sessions:
            try:
                session.close()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)

    def _create_http_session(self):
        key = threading.get_ident()
        live_threads = {t.ident for t in threading.enumerate()}
        with self._http_session_lock:
            generation = self._http_session_generation
            stale = [
                k for k in self._http_sessions
                if k != key and k not in live_threads
            ]
            stale_sessions = [self._http_sessions.pop(k) for k in stale]
            entry = self._http_sessions.get(key)
            if entry is not None and entry[0] == generation:
                session = entry[1]
            else:
                session = None
        for stale_entry in stale_sessions:
            try:
                stale_entry[1].close()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        if session is not None:
            return session
        session = self._build_http_session()
        with self._http_session_lock:
            if self._http_session_generation != generation:
                session.close()
                return self._create_http_session()
            existing = self._http_sessions.get(key)
            if existing is not None and existing[0] == generation:
                session.close()
                return existing[1]
            self._http_sessions[key] = (generation, session)
            return session

    def _build_http_session(self):
        session = requests.Session()
        try:
            session.headers.update({
                'User-Agent': BROWSER_USER_AGENT,
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
                'Accept-Encoding': 'gzip, deflate, br',
                'DNT': '1',
                'Connection': 'keep-alive',
                'Upgrade-Insecure-Requests': '1',
                'Sec-Fetch-Dest': 'document',
                'Sec-Fetch-Mode': 'navigate',
                'Sec-Fetch-Site': 'none',
                'Sec-Fetch-User': '?1'
            })
            retry_strategy = Retry(
                total=3,
                backoff_factor=1,
                status_forcelist=[408, 429, 500, 502, 503, 504],
                allowed_methods=["GET", "POST", "HEAD", "OPTIONS"],
                raise_on_status=False
            )
            adapter = HTTPAdapter(
                max_retries=retry_strategy,
                pool_connections=10,
                pool_maxsize=10,
                pool_block=False
            )
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            if (
                self.tor_enabled
                and getattr(self, 'tor_manager', None)
                and self.tor_manager.is_running()
            ):
                tor_port = getattr(self.tor_manager, 'tor_port', 9050)
                proxy_url = f'socks5h://127.0.0.1:{tor_port}'
                session.proxies = {
                    'http': proxy_url,
                    'https': proxy_url
                }
            return session
        except Exception:
            session.close()
            raise

    def _get_favicon_cache_path(self, url):
        cache_dir = os.path.join(os.path.expanduser("~"), ".shadowbrowser", "favicons")
        os.makedirs(cache_dir, exist_ok=True)
        filename = hashlib.sha1(url.encode("utf-8")).hexdigest() + ".png"
        return os.path.join(cache_dir, filename)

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
            log.debug("Exception suppressed", exc_info=True)
        try:
            raw = data.get_data()
            if not raw:
                return None
            length = len(raw)
            if length % 4 != 0:
                return None
            pixels = length // 4
            size = int(pixels ** 0.5)
            if size * size * 4 != length:
                return None
            stride = size * 4
            return Gdk.MemoryTexture.new(
                size,
                size,
                Gdk.MemoryFormat.R8G8B8A8_PREMULTIPLIED,
                data,
                stride
            )
        except Exception:
            return None

    def _save_favicon_to_cache(self, url, texture_or_data):
        cache_path = self._get_favicon_cache_path(url)
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        try:
            if isinstance(texture_or_data, (bytes, bytearray)):
                with open(cache_path, "wb") as f:
                    f.write(texture_or_data)
                return True
            elif hasattr(texture_or_data, "get_bytes"):
                gbytes = texture_or_data.get_bytes()
                if gbytes:
                    with open(cache_path, "wb") as f:
                        f.write(gbytes.get_data())
                    return True
        except Exception:
            return False

    def _store_favicon(self, cache_key, texture):
        with self.favicon_lock:
            self.favicon_cache[cache_key] = texture
            if len(self.favicon_cache) > 512:
                for old_key in list(self.favicon_cache.keys())[:128]:
                    self.favicon_cache.pop(old_key, None)

    def _finish_favicon(self, cache_key, texture):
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
            if callback:
                GLib.idle_add(callback, cached)
            return cached
        data = self._read_cached_favicon_bytes(cache_key)
        if data:
            def deliver_cached():
                texture = self._texture_from_bytes(data)
                if texture is not None:
                    self._store_favicon(cache_key, texture)
                if callback:
                    callback(texture)
            GLib.idle_add(deliver_cached)
            return None
        with self.favicon_lock:
            pending = self._favicon_pending.setdefault(cache_key, [])
            already_pending = bool(pending)
            if callback:
                pending.append(callback)
        if not already_pending:
            def load_favicon_async():
                data = self._fetch_favicon_bytes(url)
                def deliver():
                    texture = self._texture_from_bytes(data) if data else None
                    if (
                        texture is not None
                        and data
                        and not getattr(self, "incognito_mode", False)
                    ):
                        try:
                            cache_path = self._get_favicon_cache_path(cache_key)
                            os.makedirs(
                                os.path.dirname(cache_path), exist_ok=True
                            )
                            with open(cache_path, "wb") as f:
                                f.write(data)
                        except Exception:
                            log.debug("Exception suppressed", exc_info=True)
                    self._finish_favicon(cache_key, texture)
                GLib.idle_add(deliver)
            threading.Thread(target=load_favicon_async, daemon=True).start()
        return None

    def _fetch_favicon_bytes(self, url):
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
        valid_content_types = {
            "image/svg+xml", "image/svg", "image/webp", "image/png",
            "image/x-icon", "image/vnd.microsoft.icon", "image/icon",
            "image/ico", "image/jpeg", "image/jpg", "image/gif",
            "application/ico", "application/x-ico", "application/octet-stream"
        }
        image_magic = (
            b"\x89PNG", b"GIF", b"\xff\xd8", b"<svg", b"<?xml", b"\x00\x00"
        )
        headers = {
            "User-Agent": BROWSER_USER_AGENT,
            "Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        }
        try:
            session = self._create_http_session()
        except Exception:
            return None
        for favicon_url in favicon_urls:
            try:
                response = session.get(
                    favicon_url, timeout=5, headers=headers
                )
                if response.status_code != 200:
                    continue
                data = response.content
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

    def fetch_favicon(self, page_url, callback):
        if not page_url or not isinstance(page_url, str):
            GLib.idle_add(callback, None)
            return
        page_url = page_url.strip()
        if not page_url.startswith(("http://", "https://")):
            GLib.idle_add(callback, None)
            return
        try:
            parsed = urlparse(page_url)
            if not parsed.scheme or not parsed.netloc:
                GLib.idle_add(callback, None)
                return
            if len(page_url) > 2048:
                GLib.idle_add(callback, None)
                return
        except (ValueError, AttributeError):
            GLib.idle_add(callback, None)
            return
        parsed = urllib.parse.urlparse(page_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        html = self.download_data(page_url)
        candidates = []
        if html:
            text = html.decode("utf-8", errors="ignore")
            for tag_match in re.finditer(r"<link\b[^>]*>", text, re.IGNORECASE):
                tag = tag_match.group(0)
                rel_match = re.search(
                    r"""rel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
                    tag,
                    re.IGNORECASE,
                )
                rel_value = (
                    next((g for g in rel_match.groups() if g), "")
                    if rel_match
                    else ""
                )
                if "icon" not in rel_value.lower():
                    continue
                href_match = re.search(
                    r"""href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""",
                    tag,
                    re.IGNORECASE,
                )
                href = (
                    next((g for g in href_match.groups() if g), None)
                    if href_match
                    else None
                )
                if href:
                    candidates.append(urllib.parse.urljoin(page_url, href))
        for p in ["/favicon.ico", "/favicon.png", "/apple-touch-icon.png"]:
            candidates.append(urllib.parse.urljoin(base + "/", p))
        for url in candidates:
            data = self.download_data(url)
            if not data:
                continue
            def deliver(data=data):
                try:
                    texture = self._texture_from_bytes(data)
                except Exception:
                    texture = None
                callback(texture)
            GLib.idle_add(deliver)
            return
        GLib.idle_add(callback, None)

    def download_data(self, url, timeout=15, max_bytes=1024 * 1024):
        if not is_safe_http_url(url, block_internal=True):
            return None
        try:
            session = self._create_http_session()
            response = session.get(
                url,
                timeout=timeout,
                headers={"User-Agent": BROWSER_USER_AGENT},
                stream=True,
            )
            if response.status_code != 200:
                return None
            chunks = []
            total = 0
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                chunks.append(chunk)
                total += len(chunk)
                if total >= max_bytes:
                    break
            return b"".join(chunks)[:max_bytes]
        except Exception:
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

    def zoom_in(self):
        current_webview = self.get_current_webview()
        if current_webview:
            current_zoom = current_webview.get_zoom_level()
            current_webview.set_zoom_level(round(min(current_zoom + 0.1, 5.0), 1))

    def zoom_out(self):
        current_webview = self.get_current_webview()
        if current_webview:
            current_zoom = current_webview.get_zoom_level()
            current_webview.set_zoom_level(round(max(current_zoom - 0.1, 0.25), 1))

    def zoom_reset(self):
        current_webview = self.get_current_webview()
        if current_webview:
            current_webview.set_zoom_level(1.0)

def main():
    app = ShadowBrowser()
    return app.run(sys.argv)

if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)