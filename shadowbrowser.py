"""Shadow Browser — privacy-focused GTK4/WebKit browser.

``ShadowBrowser`` composes the feature mixins defined in the
``browser_*.py`` modules; this file holds application startup, the
application object itself, and ``main()``.
"""
import contextlib
import os
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

# Silence driver-level probe noise unrelated to browser errors. These
# must be set before any GL/GStreamer init below; both are read lazily
# but setdefault keeps user-provided overrides.
os.environ.setdefault("GST_DEBUG", "1")
os.environ.setdefault("INTEL_XE_IGNORE_EXPERIMENTAL_WARNING", "1")

# Known-benign noise env vars cannot reach: WebKit child processes and
# GTK itself write these straight to fd 2. Only exact substring matches
# are dropped; everything else (including tracebacks) passes through.
_STDERR_NOISE_PATTERNS = (
    "MESA: warning:",
    "Error writing credentials to socket",
    "gstalsadeviceprovider",
    "Could not open device hw:",
    "gdk_frame_timings_presented",
)


def _install_stderr_filter():
    try:
        real_stderr = os.dup(2)
        read_fd, write_fd = os.pipe()
        os.dup2(write_fd, 2)
        os.close(write_fd)
    except OSError:
        return

    def _pump():
        # AUDIT: if this thread ever exits early (exception escapes the
        # suppress() blocks, fdopen fails, interpreter shutdown), fd 2
        # remains a pipe nobody drains. Any process writing >64 KiB to
        # stderr will then block forever. Consider a fallback that
        # restores fd 2 to real_stderr on pump exit.
        pending = b""
        with (
            contextlib.suppress(Exception),
            os.fdopen(read_fd, "rb", buffering=0) as pipe,
        ):
            while True:
                chunk = pipe.read(65536)
                if not chunk:
                    break
                pending += chunk
                *lines, pending = pending.split(b"\n")
                # Bound the pending buffer: a writer flooding fd 2 with
                # no newline must not grow memory without limit. Overflow
                # is passed through the same noise filter in slices.
                while len(pending) > 262144:
                    head, pending = pending[:131072], pending[131072:]
                    text = head.decode("utf-8", "replace")
                    if any(p in text for p in _STDERR_NOISE_PATTERNS):
                        continue
                    with contextlib.suppress(OSError):
                        os.write(real_stderr, head)
                for line in lines:
                    text = line.decode("utf-8", "replace")
                    if any(p in text for p in _STDERR_NOISE_PATTERNS):
                        continue
                    with contextlib.suppress(OSError):
                        os.write(real_stderr, line + b"\n")
        if pending:
            with contextlib.suppress(OSError):
                os.write(real_stderr, pending)

    threading.Thread(
        target=_pump, daemon=True, name="stderr-filter"
    ).start()


from adblocker import AdBlocker, SocialTrackerBlocker
from browser_common import (
    Gio,
    Gtk,
    WebKit,
)
from browser_config import (
    BOOKMARKS_FILE,
    HISTORY_FILE,
    SETTINGS_FILE,
    _migrate_legacy_data_files,
    log,
    safe_widget_append,
)
from browser_data import DataMixin
from browser_downloads import DownloadsMixin
from browser_favicons import FaviconsMixin
from browser_navigation import NavigationMixin
from browser_tabs import TabsMixin
from browser_tor import TorMixin
from browser_ui import UiMixin
from browser_webview import WebViewMixin
from download_manager import DownloadManager


class ShadowBrowser(TorMixin, WebViewMixin, NavigationMixin, TabsMixin, DownloadsMixin, DataMixin, FaviconsMixin, UiMixin, Gtk.Application):
    def __init__(self, **kwargs):
        super().__init__(
            application_id="io.github.shadowbrowser.ShadowBrowser",
            flags=(
                Gio.ApplicationFlags.HANDLES_OPEN
                | Gio.ApplicationFlags.HANDLES_COMMAND_LINE
            ),
            **kwargs
        )
        self._settings = self.load_json(SETTINGS_FILE, {})
        if not isinstance(self._settings, dict):
            self._settings = {}
        self._configure_compositing_mode()
        self._configure_dmabuf_renderer()
        _migrate_legacy_data_files()
        self._init_data_state()
        self._init_web_resources()
        self._init_tor_state()
        self._init_download_state()
        self._init_ui_state()
        self._shutting_down = False

    def _init_data_state(self):
        self.favicon_lock = threading.Lock()
        self.favicon_cache = OrderedDict()
        self._bookmark_icon_cache = OrderedDict()
        self._favicon_pending = {}
        self._http_sessions = {}
        self._http_session_generation = 0
        self._http_session_lock = threading.Lock()
        self._download_hooked_sessions = {}
        self.settings_dialog = None
        self.cookies_check = None
        self._last_history_save = 0.0
        self.bookmarks = []
        bookmarks_data = self.load_json(BOOKMARKS_FILE, default=[])
        if isinstance(bookmarks_data, list):
            for item in bookmarks_data:
                if isinstance(item, dict) and item.get("url"):
                    self.bookmarks.append(item)
                elif isinstance(item, str) and item:
                    self.bookmarks.append(
                        {"url": item, "title": item, "favicon": None}
                    )
        self.history = self.load_json(HISTORY_FILE, default=[])
        if not isinstance(self.history, list):
            self.history = []
        self.tabs = []
        self.tabs_lock = threading.Lock()
        self.webview_to_tab = {}
        self.tab_to_index = {}
        self._restoring_session = False
        self._session_cleared = False
        self._favicon_executor = ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="favicon"
        )
        self.blocked_urls = []

    def _init_web_resources(self):
        self.content_manager = WebKit.UserContentManager()
        self.adblocker = AdBlocker()
        self.adblocker.session_provider = self._create_http_session
        self.adblocker.load_block_lists()
        self.social_tracker_blocker = SocialTrackerBlocker()
        if 'adblock_enabled' in self._settings:
            self.adblocker.enabled = bool(self._settings['adblock_enabled'])
        self.search_engine = (
            self._settings.get('search_engine')
            or 'https://duckduckgo.com/?q={}'
        )
        self.tab_title_max_length = 30
        self.block_cross_origin_frames = bool(
            self._settings.get('block_cross_origin_frames', True)
        )
        self.social_tracker_blocking = bool(
            self._settings.get('social_tracker_blocking', True)
        )
        self.setup_security_policies()

    def _init_tor_state(self):
        self.tor_enabled = bool(self._settings.get('tor_enabled', False))
        self.tor_manager = None
        # Avoid a clearnet window between webview creation and the init
        # worker flipping the status to "starting".
        self.tor_status = "starting" if self.tor_enabled else "disabled"
        self._tor_verified = False
        self._tor_init_started = False
        self.incognito_mode = bool(self._settings.get('incognito_mode', False))
        self.anti_fingerprinting_enabled = self._settings.get(
            'anti_fingerprinting_enabled', True
        )

    def _init_download_state(self):
        self.download_manager = DownloadManager(None)
        self.download_manager.tor_enabled_provider = self._tor_or_pending
        self.download_manager.external_download_handler = (
            self.start_manual_download
        )
        self.active_downloads = 0
        self._manual_download_threads = set()
        self._active_manual_downloads = set()
        self._manual_download_threads_lock = threading.Lock()
        self._loading_webviews = set()
        self.download_spinner = Gtk.Spinner()
        self.download_spinner.set_visible(False)
        self.download_manager.on_download_start_callback = self.on_download_start
        self.download_manager.on_download_finish_callback = self.on_download_finish

    def _init_ui_state(self):
        self.window = None
        self.notebook = Gtk.Notebook()
        self.notebook.set_size_request(-1, 200)
        self.notebook.connect("switch-page", self._on_notebook_switch_page)
        self.bookmark_menu = None
        self.home_url = self._settings.get('home_url') or "https://duckduckgo.com/"
        self.wake_lock_active = False

    def _configure_compositing_mode(self):
        if "WEBKIT_DISABLE_COMPOSITING_MODE" in os.environ:
            return
        disable = self._settings.get("disable_compositing", False)
        if disable:
            os.environ["WEBKIT_DISABLE_COMPOSITING_MODE"] = "1"

    def _configure_dmabuf_renderer(self):
        if "WEBKIT_DISABLE_DMABUF_RENDERER" in os.environ:
            return
        if self._settings.get("disable_dmabuf_renderer", False):
            os.environ["WEBKIT_DISABLE_DMABUF_RENDERER"] = "1"

    def do_startup(self):
        Gtk.Application.do_startup(self)

    def do_activate(self):
        if not self.wake_lock_active:
            try:
                self.wake_lock = self.inhibit(None, Gtk.ApplicationInhibitFlags.SUSPEND, "Prevent system suspend while browser is running")
                self.wake_lock_active = bool(self.wake_lock)
            except Exception:
                self.wake_lock = None
                self.wake_lock_active = False
                log.debug("Failed to acquire wake lock", exc_info=True)
        pending_urls = getattr(self, "_pending_urls", None)
        if pending_urls:
            self._pending_urls = []
            for url in pending_urls:
                self.add_new_tab(url)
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
        if not self.window.get_child():
            self.window.set_child(vbox)
        self.download_manager.parent_window = self.window
        self.download_manager.show()
        self.window.connect("close-request", self.on_window_destroy)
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

    def do_command_line(self, command_line):
        try:
            args = command_line.get_arguments()
        except Exception:
            args = []
        urls = [
            arg for arg in args
            if isinstance(arg, str)
            and arg.startswith(("http://", "https://"))
        ]
        self._pending_urls = urls
        self.activate()
        try:
            command_line.done()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        return 0

    def do_open(self, files, n_files, hint):
        if getattr(self, "window", None) is None:
            # AUDIT: calling do_activate() directly bypasses
            # GApplication's activation bookkeeping; it works because
            # do_activate is idempotent here, but prefer self.activate()
            # (or queue the URIs and let the real activation consume
            # _pending_urls like do_command_line does).
            self.do_activate()
        for file in files:
            try:
                uri = file.get_uri()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
                continue
            if uri:
                self.open_url_in_new_tab(uri, allow_local=True)

    def do_shutdown(self):
        self._shutting_down = True
        try:
            if self.wake_lock_active and hasattr(self, 'wake_lock'):
                self.uninhibit(self.wake_lock)
                self.wake_lock_active = False
            if not getattr(self, "_session_state_saved", False):
                self.save_session()
                self.save_tabs()
            if self.history:
                self.save_json(HISTORY_FILE, self.history)
            if hasattr(self, 'tor_manager') and self.tor_manager:
                try:
                    self.tor_manager._shutdown_requested = True
                    self.tor_manager.stop()
                    self.tor_manager = None
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            if getattr(self, 'download_manager', None):
                try:
                    self.download_manager.shutdown()
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
                self.download_manager = None
            with self._manual_download_threads_lock:
                manual_threads = list(self._manual_download_threads)
                for progress_info in self._active_manual_downloads:
                    progress_info["cancelled"] = True
            deadline = time.monotonic() + 3
            for thread in manual_threads:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                thread.join(timeout=remaining)
            with self._http_session_lock:
                self._http_session_generation += 1
                sessions = list(self._http_sessions.values())
                self._http_sessions.clear()
            for _generation, session in sessions:
                try:
                    session.close()
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        with self.favicon_lock:
            self._favicon_pending.clear()
        favicon_executor = getattr(self, "_favicon_executor", None)
        if favicon_executor is not None:
            try:
                favicon_executor.shutdown(wait=False, cancel_futures=True)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        Gtk.Application.do_shutdown(self)


def main():
    # Installed here rather than at import time so importing this module
    # (tests, tooling) does not hijack the process's stderr.
    _install_stderr_filter()
    app = ShadowBrowser()
    return app.run(sys.argv)

if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)