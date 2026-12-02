"""Tor lifecycle, proxy management, and HTTP session handling.

Methods in this module are mixed into ``ShadowBrowser`` (see
``shadowbrowser.py``); they share its instance state via ``self``.
"""
import threading
import time

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from browser_common import (
    Gdk,
    GLib,
    Gtk,
    WebKit,
)
from browser_config import (
    BROWSER_USER_AGENT,
    SETTINGS_FILE,
    log,
)
from tor_manager import TorManager


class TorMixin:
    def _tor_init_worker(self):
        if getattr(self, '_shutting_down', False):
            return
        try:
            self.initialize_tor()
        except Exception:
            log.debug("Tor initialization failed", exc_info=True)
            self.tor_status = "error"
            self._tor_verified = False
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
            # AUDIT: tabs created/loaded while Tor was "pending" had their
            # navigations ignored by policy and sit on about:blank.
            # _on_tor_start_done resumes them via _apply_tor_to_tabs(), but
            # this startup path never does — first-run tabs stay blank
            # until manually reloaded. Consider calling
            # self._apply_tor_to_tabs() here too.
        elif self.tor_status in ("failed", "error", "misconfigured"):
            # Tabs created while Tor was "starting" may already carry the
            # SOCKS proxy; clear it and reload so they don't stay broken.
            self._invalidate_http_session()
            self._apply_tor_to_tabs()
    def _traffic_via_tor(self):
        """True only when traffic is confirmed routed through Tor.

        SSRF/DNS-leak policy decisions must key off verified proxy state,
        not the persisted ``tor_enabled`` flag or a bare SOCKS5 handshake:
        any process can answer SOCKS5 on the probe ports. "starting" only
        counts when this manager launched/authenticated the instance
        itself (``started_instance``); foreign responders stay unverified
        until check.torproject.org confirms them.
        """
        status = getattr(self, 'tor_status', None)
        manager = getattr(self, 'tor_manager', None)
        if not (
            getattr(self, 'tor_enabled', False)
            and manager is not None
            and status in ("starting", "running")
        ):
            return False
        if status == "running" and not getattr(self, '_tor_verified', False):
            return False
        if status == "starting" and not getattr(
            manager, 'started_instance', False
        ):
            return False
        via_tor = manager.probe_running()
        if not via_tor and getattr(self, '_tor_verified', False):
            # Verified Tor just dropped: traffic silently falls back to
            # clearnet. Warn once per outage; _tor_drop_notified resets
            # when the probe succeeds again.
            if not getattr(self, '_tor_drop_notified', False):
                self._tor_drop_notified = True
                GLib.idle_add(
                    self.show_warning_message,
                    "Tor connection lost — traffic is no longer routed "
                    "through Tor and may be exposed.",
                )
        elif via_tor:
            self._tor_drop_notified = False
        return via_tor

    def _tor_desired(self):
        """True when Tor should be carrying traffic, verified or not.

        ``tor_enabled`` only flips after verification succeeds, so the
        toggle-on bootstrap window is covered by ``_tor_starting`` —
        without it, pending/fail-closed checks fail open and traffic
        leaks to clearnet while Tor is still starting.
        """
        return bool(
            getattr(self, 'tor_enabled', False)
            or (
                getattr(self, '_tor_starting', False)
                and not getattr(self, '_tor_start_cancelled', False)
            )
        )

    def _tor_connection_pending(self):
        """True while Tor is enabled and a start/verify is in flight.

        During this window traffic must not fall back to clearnet and
        hostnames must not be resolved locally — both would leak. Callers
        should keep the SOCKS proxy applied, skip local DNS lookups, and
        treat navigations as blocked until the proxy is verified.
        """
        return bool(
            self._tor_desired()
            and getattr(self, 'tor_status', None) in ("starting", "running")
            and not self._traffic_via_tor()
        )

    def _tor_or_pending(self):
        """Verified Tor, or a Tor start still in progress."""
        return self._traffic_via_tor() or self._tor_connection_pending()

    def _tor_fail_closed_blocked(self):
        """True when the user requires Tor and it isn't currently verified.

        Used by navigation policy and HTTP session creation so that with
        ``tor_fail_closed`` enabled, no traffic leaves the machine while
        Tor is unavailable — including during bootstrap and after a drop.
        """
        settings = getattr(self, '_settings', None)
        if not isinstance(settings, dict):
            return False
        return bool(
            settings.get('tor_fail_closed')
            and self._tor_desired()
            and not self._traffic_via_tor()
        )

    def initialize_tor(self, retry_count=0, max_retries=5):
        if getattr(self, '_shutting_down', False):
            return False
        if not self.tor_enabled:
            self.tor_manager = None
            self.tor_status = "disabled"
            self._tor_verified = False
            return False
        try:
            if getattr(self, '_shutting_down', False):
                return False
            if not self.tor_manager:
                self.tor_manager = TorManager()
            self.tor_status = "starting"
            self._tor_verified = False
            if self.tor_manager.is_running():
                # A SOCKS5 port answering does not prove it is Tor; verify
                # like the toggle path does before claiming "running".
                if self._verify_tor_connection():
                    self.tor_status = "running"
                    self._tor_verified = True
                    return True
                if retry_count >= max_retries:
                    self.tor_status = "misconfigured"
                    return False
                time.sleep(3)
                return self.initialize_tor(retry_count + 1, max_retries)
            if retry_count >= max_retries:
                self.tor_status = "failed"
                return False
            if getattr(self, '_shutting_down', False):
                return False
            if self.tor_manager.start():
                try:
                    if self._tor_check_is_tor(timeout=30):
                        self.tor_status = "running"
                        self._tor_verified = True
                        return True
                    self.tor_status = "misconfigured"
                    return False
                except requests.exceptions.RequestException:
                    time.sleep(5)
                    return self.initialize_tor(retry_count + 1, max_retries)
            else:
                if retry_count < max_retries:
                    if self.tor_manager:
                        self.tor_manager.stop()
                        self.tor_manager = None
                    time.sleep(3)
                    return self.initialize_tor(retry_count + 1, max_retries)
                self.tor_status = "failed"
                return False
        except Exception:
            self.tor_status = "error"
            if retry_count < max_retries:
                if hasattr(self, 'tor_manager') and self.tor_manager:
                    self.tor_manager.stop()
                    self.tor_manager = None
                time.sleep(3)
                return self.initialize_tor(retry_count + 1, max_retries)
            return False
    def toggle_tor(self, enabled):
        try:
            if enabled:
                manager = getattr(self, 'tor_manager', None)
                # AUDIT: manager.is_running() -> _is_tor_already_running()
                # runs a psutil process scan + socket probes; on the GTK
                # thread this can stall the UI. probe_running() exists
                # precisely to avoid that — prefer it here.
                # Only skip re-verification when this session already proved
                # the proxy is Tor; a live SOCKS5 port alone is not enough.
                if (
                    manager is not None
                    and manager.is_running()
                    and self.tor_status == "running"
                ):
                    self.tor_enabled = True
                    self.tor_status = "running"
                    self._tor_verified = True
                    self._tor_drop_notified = False
                    self._settings['tor_enabled'] = True
                    self.save_json(SETTINGS_FILE, self._settings)
                    self._invalidate_http_session()
                    return True
                if getattr(self, '_tor_starting', False):
                    self.tor_status = "starting"
                    return True
                self._tor_starting = True
                self._tor_start_cancelled = False
                self.tor_status = "starting"
                self._tor_verified = False
                threading.Thread(
                    target=self._tor_start_worker,
                    daemon=True,
                    name="tor-start",
                ).start()
                return True
            # Cancel any in-flight start so _on_tor_start_done cannot
            # re-enable Tor after the user switched it off.
            self._tor_start_cancelled = True
            manager = getattr(self, 'tor_manager', None)
            if manager is not None and not manager.stop():
                return False
            with self.tabs_lock:
                tabs = list(self.tabs)
            for tab in tabs:
                if hasattr(tab, 'webview') and tab.webview:
                    self.clear_webview_proxy(tab.webview)
            self.tor_enabled = False
            self.tor_status = "disabled"
            self._tor_verified = False
            self._tor_drop_notified = False
            self._settings['tor_enabled'] = False
            self.save_json(SETTINGS_FILE, self._settings)
            self._invalidate_http_session()
            return True
        except Exception:
            self.tor_status = "error"
            self._tor_verified = False
            return False
    def _tor_start_worker(self):
        if getattr(self, '_shutting_down', False):
            return
        ok = False
        try:
            if getattr(self, '_shutting_down', False):
                return
            if self.tor_manager is None:
                self.tor_manager = TorManager()
            if getattr(self, '_shutting_down', False):
                return
            if self.tor_manager.start():
                ok = self._verify_tor_connection()
        except Exception:
            ok = False
        GLib.idle_add(self._on_tor_start_done, ok)
    def _tor_check_is_tor(self, timeout=30):
        """Query check.torproject.org through the Tor SOCKS proxy.

        Returns True only when the check confirms Tor. Transport errors
        propagate as requests exceptions so callers can decide whether
        to retry.
        """
        manager = getattr(self, 'tor_manager', None)
        if not manager or not manager.is_running():
            return False
        tor_port = getattr(manager, 'tor_port', None) or 9050
        proxies = {
            'http': f'socks5h://127.0.0.1:{tor_port}',
            'https': f'socks5h://127.0.0.1:{tor_port}'
        }
        session = requests.Session()
        session.trust_env = False
        session.headers.update({"User-Agent": BROWSER_USER_AGENT})
        session.proxies = proxies
        try:
            response = session.get(
                'https://check.torproject.org/api/ip', timeout=timeout
            )
            response.raise_for_status()
            # The API answers a tiny JSON object; a hostile exit node or
            # MITM'd response must not be able to exhaust memory.
            if len(response.content) > 65536:
                return False
            return bool(response.json().get('IsTor', False))
        finally:
            session.close()

    def _verify_tor_connection(self, timeout=30):
        try:
            return self._tor_check_is_tor(timeout=timeout)
        except Exception:
            return False
    def _on_tor_start_done(self, ok):
        self._tor_starting = False
        cancelled = bool(getattr(self, '_tor_start_cancelled', False))
        if cancelled:
            ok = False
        if ok and self.tor_manager and self.tor_manager.is_running():
            self.tor_enabled = True
            self.tor_status = "running"
            self._tor_verified = True
            self._tor_drop_notified = False
            self._settings['tor_enabled'] = True
            self.save_json(SETTINGS_FILE, self._settings)
            self._invalidate_http_session()
            self._apply_tor_to_tabs()
            self.update_tor_button()
            self.show_info_message("Tor enabled - All traffic now routed through Tor")
        else:
            manager = getattr(self, 'tor_manager', None)
            if manager is not None and getattr(manager, 'started_instance', False):
                manager.stop()
            self.tor_enabled = False
            self.tor_status = "disabled" if cancelled else "failed"
            self._tor_verified = False
            self._invalidate_http_session()
            self._apply_tor_to_tabs()
            toggle = getattr(self, 'tor_toggle', None)
            if toggle is not None and toggle.get_active():
                self._suppress_tor_toggle_signal = True
                try:
                    toggle.set_active(False)
                finally:
                    self._suppress_tor_toggle_signal = False
            self.update_tor_button()
            if not cancelled:
                self.show_error_message("Failed to enable Tor. Please check the logs for more details.")
    def _apply_tor_to_tabs(self):
        starting = getattr(self, '_tor_starting', False)
        with self.tabs_lock:
            tabs = list(self.tabs)
        for tab in tabs:
            webview = getattr(tab, 'webview', None)
            if not webview:
                continue
            self.update_webview_tor_proxy(webview)
            if not starting:
                GLib.idle_add(self._resume_tab_after_tor, tab, webview)

    def _resume_tab_after_tor(self, tab, webview):
        """Reload a tab once Tor is ready, resuming its intended URL.

        Navigations are ignored while Tor is pending, so a tab created
        or redirected in that window sits on about:blank; reload() alone
        would just reload the blank page, so load tab.url instead.
        """
        if getattr(self, '_shutting_down', False):
            return
        try:
            with self.tabs_lock:
                if tab not in self.tabs:
                    return
            if webview.get_root() is None:
                return
        except Exception:
            return
        try:
            uri = webview.get_uri() or ""
        except Exception:
            uri = ""
        target = getattr(tab, 'url', None)
        if (
            (not uri or uri == "about:blank")
            and isinstance(target, str)
            and target.startswith(("http://", "https://"))
        ):
            try:
                webview.load_uri(target)
                return
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        try:
            webview.reload()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def on_tor_toggled(self, toggle_button):
        if getattr(self, '_tor_toggle_in_progress', False) or getattr(
            self, '_suppress_tor_toggle_signal', False
        ):
            return
        enabled = toggle_button.get_active()
        if self.toggle_tor(enabled):
            self._apply_tor_to_tabs()
        else:
            self._tor_toggle_in_progress = True
            try:
                toggle_button.set_active(not enabled)
            finally:
                self._tor_toggle_in_progress = False
            self.show_error_message("Failed to toggle Tor. Please check the logs for more details.")
    def _apply_webrtc_policy(self, webview):
        """Apply the WebRTC IP/ICE policy matching the current Tor state.

        WebRTC policy is only read when a peer connection is created, so
        toggling Tor must update it explicitly — settings applied at
        webview creation go stale otherwise.
        """
        try:
            settings = webview.get_settings()
        except Exception:
            return
        try:
            via_tor = self._tor_or_pending()
            ip_policy_name = (
                "RELAY_ONLY" if via_tor
                # PUBLIC_INTERFACE_ONLY still allows WebRTC calls but
                # withholds the LAN address from ICE candidates.
                else "DEFAULT_PUBLIC_INTERFACE_ONLY"
            )
            ice_policy_name = "RELAY" if via_tor else "ALL"
            ip_policy = getattr(
                getattr(WebKit, "WebRTCIPHandlingPolicy", None),
                ip_policy_name, None,
            )
            ice_policy = getattr(
                getattr(WebKit, "WebRTCIceTransportPolicy", None),
                ice_policy_name, None,
            )
            if (
                ip_policy is not None
                and hasattr(settings, "set_webrtc_ip_handling_policy")
            ):
                settings.set_webrtc_ip_handling_policy(ip_policy)
            if (
                ice_policy is not None
                and hasattr(settings, "set_webrtc_ice_transport_policy")
            ):
                settings.set_webrtc_ice_transport_policy(ice_policy)
            webview.set_settings(settings)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def update_webview_tor_proxy(self, webview):
        if not webview:
            return
        manager = getattr(self, 'tor_manager', None)
        # Keep the SOCKS proxy applied while a Tor start is still being
        # verified; clearing it here would open a clearnet window before
        # _traffic_via_tor() flips true.
        pending = (
            self._tor_desired()
            and manager is not None
            and getattr(self, 'tor_status', None) in ("starting", "running")
            # Require the SOCKS port to have answered at least once:
            # setup_proxy() may call start(), and invoking it while a
            # start is already in flight could spawn a second tor process.
            and getattr(manager, 'is_running_flag', False)
        )
        if self._traffic_via_tor() or pending:
            manager.setup_proxy(webview)
        else:
            self.clear_webview_proxy(webview)
        self._apply_webrtc_policy(webview)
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
                # AUDIT: dead fallback — set_proxy_settings(mode, settings)
                # requires two args; this call always raises TypeError and
                # is swallowed, so the proxy is never actually cleared via
                # this path. Pass (WebKit.NetworkProxyMode.NO_PROXY, None)
                # or an empty NetworkProxySettings explicitly.
                session.set_proxy_settings(WebKit.NetworkProxySettings.new())
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def update_tor_button(self):
        if not hasattr(self, 'tor_button') or not self.tor_button:
            return
        is_tor_running = self._traffic_via_tor()
        css_provider = getattr(self, "_tor_css_provider", None)
        if css_provider is None:
            css_provider = Gtk.CssProvider()
            self._tor_css_provider = css_provider
            display = self.tor_button.get_display() or Gdk.Display.get_default()
            if display:
                Gtk.StyleContext.add_provider_for_display(
                    display, css_provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
                )
        if is_tor_running:
            self.tor_button.set_label("🔗 Tor ON")
            self.tor_button.set_tooltip_text("Tor is enabled - Click to disable")
            css_provider.load_from_data(b"""
                .tor-button {
                    background: #ADD8E6;
                    color: black;
                    border: 1px solid #45a049;
                }
            """)
        else:
            self.tor_button.set_label("⚪ Tor OFF")
            self.tor_button.set_tooltip_text("Tor is disabled - Click to enable")
            css_provider.load_from_data(b"""
                .tor-button {
                    background: #CFD8DC;
                    color: #263238;
                    border: 1px solid #78909C;
                }
            """)
        self._update_tor_status_label()
    def _update_tor_status_label(self):
        label = getattr(self, "tor_status_label", None)
        if label is None:
            return
        try:
            label.set_text(f"Status: {getattr(self, 'tor_status', 'disabled')}")
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def on_tor_button_clicked(self, button):
        current_state = self._traffic_via_tor()
        new_state = not current_state
        if self.toggle_tor(new_state):
            self._apply_tor_to_tabs()
            self.update_tor_button()
            if getattr(self, '_tor_starting', False):
                return
            if new_state:
                self.show_info_message("Tor enabled - All traffic now routed through Tor")
            else:
                self.show_info_message("Tor disabled - Using direct connection")
        else:
            self.show_error_message("Failed to toggle Tor connection")
            self.update_tor_button()
    def on_tor_status_clicked(self, button):
        if not self.toggle_tor(not self.tor_enabled):
            self.show_error_message("Failed to toggle Tor connection")
    def on_new_circuit_clicked(self, button):
        if not self._traffic_via_tor():
            self.show_info_message("Tor is not active — nothing to rotate")
            return
        threading.Thread(
            target=self._new_circuit_worker,
            daemon=True,
            name="tor-newnym",
        ).start()
    def _new_circuit_worker(self):
        manager = getattr(self, 'tor_manager', None)
        result = manager.new_circuit() if manager else None
        GLib.idle_add(self._on_new_circuit_done, result)
    def _on_new_circuit_done(self, result):
        if result == 0:
            self.show_info_message(
                "New Tor circuit requested — new exit IP for new connections"
            )
        elif result:
            self.show_info_message(
                f"Tor rate-limits circuit changes — retry in {int(result) + 1}s"
            )
        else:
            self.show_error_message(
                "Could not request a new Tor circuit (no control connection)"
            )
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
    def _wait_for_tor_ready(self, timeout=60):
        manager = getattr(self, 'tor_manager', None)
        if not (getattr(self, 'tor_enabled', False) and manager):
            return
        if self.tor_status in ('failed', 'error', 'disabled', 'misconfigured'):
            return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if not manager.is_running() or manager.is_ready():
                    return
            except Exception:
                return
            time.sleep(1)
    def _create_http_session(self, _retry_count=0, retry_total=3):
        if getattr(self, '_shutting_down', False):
            raise RuntimeError("Browser is shutting down")
        self._wait_for_tor_ready()
        if self._tor_fail_closed_blocked():
            raise RuntimeError(
                "Tor connection required but unavailable"
            )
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
        session = self._build_http_session(retry_total=retry_total)
        with self._http_session_lock:
            if self._http_session_generation == generation:
                existing = self._http_sessions.get(key)
                if existing is not None and existing[0] == generation:
                    session.close()
                    return existing[1]
                self._http_sessions[key] = (generation, session)
                return session
        session.close()
        if _retry_count >= 2:
            raise RuntimeError("HTTP session generation changed repeatedly")
        return self._create_http_session(
            _retry_count + 1, retry_total=retry_total
        )
    def _build_http_session(self, retry_total=3):
        session = requests.Session()
        # Do not honor http_proxy env vars or ~/.netrc for browser
        # traffic; Tor proxying is configured explicitly below.
        session.trust_env = False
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
                total=retry_total,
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
            if self._traffic_via_tor() or self._tor_connection_pending():
                manager = getattr(self, 'tor_manager', None)
                tor_port = (
                    getattr(manager, 'tor_port', None)
                    if manager is not None
                    else None
                )
                if not tor_port:
                    # Pending but no SOCKS port known yet: fail rather
                    # than risk a clearnet request.
                    raise RuntimeError("Tor connection pending")
                proxy_url = f'socks5h://127.0.0.1:{tor_port}'
                session.proxies = {
                    'http': proxy_url,
                    'https': proxy_url
                }
            return session
        except Exception:
            session.close()
            raise
