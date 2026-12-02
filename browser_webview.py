"""WebView creation, settings, security policies, and script injection.

Methods in this module are mixed into ``ShadowBrowser`` (see
``shadowbrowser.py``); they share its instance state via ``self``.
"""
import html
import math
import random
import threading
import weakref

from browser_common import (
    _MASKED_LOCATION_CITIES,
    GLib,
    Gtk,
    WebKit,
)
from browser_config import (
    BROWSER_USER_AGENT,
    SETTINGS_FILE,
    log,
)
from page_scripts import (
    ADWARE_CLEANER_JS,
    BIOMETRICS_BLOCK_JS,
    DNT_SCRIPT_JS,
    GEOLOCATION_MASK_JS,
    PAGE_CLEANUP_JS,
    REMOVE_MALICIOUS_LINKS_JS,
    WAU_TRACKER_REMOVAL_JS,
)


class WebViewMixin:
    def create_secure_webview(self, related_view=None):
        webview = None
        try:
            self._init_gstreamer()
            content_manager = WebKit.UserContentManager()
            kwargs = {"user_content_manager": content_manager}
            if related_view is not None:
                # WebKit requires popups returned from the "create" signal
                # to be related to their opener — this is what gives
                # window.opener/window.close() their semantics.
                kwargs["related_view"] = related_view
            if getattr(self, "incognito_mode", False):
                try:
                    kwargs["network_session"] = WebKit.NetworkSession.new_ephemeral()
                except Exception:
                    log.debug("Ephemeral network session unavailable", exc_info=True)
            webview = WebKit.WebView(**kwargs)
            webview.set_hexpand(True)
            webview.set_vexpand(True)
            webview._content_manager = content_manager
            self.setup_webview_settings(webview)
            context = webview.get_context()
            if hasattr(context, 'get_soup_session'):
                soup_session = context.get_soup_session()
                if hasattr(soup_session, 'trust_env'):
                    soup_session.trust_env = False
        except Exception:
            log.debug("WebView creation failed", exc_info=True)
            return None
        if self.tor_enabled:
            if self._traffic_via_tor():
                self.tor_manager.setup_proxy(webview)
            else:
                # Covers the "starting"/pending window: keeps the SOCKS
                # proxy applied once the port is up so navigations queue
                # inside Tor instead of falling back to clearnet.
                self.update_webview_tor_proxy(webview)
                if not getattr(self, '_tor_init_started', False):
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
        self.disable_biometrics_in_webview(content_manager)
        self.inject_anti_fingerprinting_script(content_manager)
        self.inject_geolocation_mask_script(content_manager)
        try:
            self._setup_webview_handlers(webview)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        try:
            network_session = webview.get_network_session()
            if network_session is not None and self.download_manager is not None:
                hooked = getattr(self, '_download_hooked_sessions', None)
                if hooked is None:
                    hooked = self._download_hooked_sessions = {}
                for hooked_id, session_ref in list(hooked.items()):
                    try:
                        if session_ref() is None:
                            hooked.pop(hooked_id, None)
                    except Exception:
                        hooked.pop(hooked_id, None)
                marker = hooked.get(id(network_session))
                if marker is None or marker() is not network_session:
                    self.download_manager.add_webview(webview)
                    try:
                        hooked[id(network_session)] = weakref.ref(network_session)
                    except TypeError:
                        hooked[id(network_session)] = lambda: network_session
        except Exception:
            log.debug("Failed to hook download signals", exc_info=True)
        return webview
    def _register_webview_message_handlers(self, webview):
        try:
            content_manager = webview._content_manager
            content_manager.register_script_message_handler("voidLinkClicked")
            handler_id = content_manager.connect(
                "script-message-received::voidLinkClicked",
                self.on_void_link_clicked
            )
            if not hasattr(webview, '_handler_ids'):
                webview._handler_ids = []
            webview._handler_ids.append((content_manager, handler_id))
        except Exception:
            log.debug("Failed to register webview message handlers", exc_info=True)
    def inject_wau_tracker_removal_script(self, user_content_manager=None):
        try:
            content_manager = user_content_manager or self.content_manager
            wau_removal_script = WebKit.UserScript.new(
                WAU_TRACKER_REMOVAL_JS,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.START,
            )
            content_manager.add_script(wau_removal_script)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def setup_security_policies(self):
        self.blocked_urls.extend(
            [
                "twitter.com/widgets",
                "youtube.com/player_api",
                "doubleclick.net",
                "googletagmanager.com",
            ]
        )
    def get_current_webview(self):
        current_page = self.notebook.get_current_page()
        if current_page == -1:
            return None
        child = self.notebook.get_nth_page(current_page)
        if child is None:
            return None
        if isinstance(child, Gtk.ScrolledWindow):
            child = child.get_child()
            if isinstance(child, Gtk.Viewport):
                child = child.get_child()
        if isinstance(child, WebKit.WebView):
            return child
        return None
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
        try:
            webview.connect('load-failed', self.on_load_failed)
        except (TypeError, ValueError):
            log.debug("load-failed signal unavailable")
        try:
            webview.connect('notify::is-loading', self.on_webview_loading_changed)
        except (TypeError, ValueError):
            log.debug("is-loading notify unavailable")
        try:
            webview.connect('console-message', self.on_webview_console_message)
        except (TypeError, ValueError):
            log.debug("console-message signal unavailable")
        try:
            webview.connect('create', self.on_webview_create)
        except (TypeError, ValueError):
            log.debug("create signal unavailable")
        try:
            webview.connect('close', self.on_webview_close)
        except (TypeError, ValueError):
            log.debug("close signal unavailable")
    def on_permission_request(self, webview, request):
        try:
            request.deny()
        except Exception:
            log.debug("Failed to deny permission request", exc_info=True)
        return True
    def setup_webview_settings(self, webview):
        try:
            settings = webview.get_settings()
            settings.set_enable_write_console_messages_to_stdout(False)
            dev_extras_enabled = bool(
                getattr(self, '_settings', {}).get(
                    'developer_extras', False
                )
            )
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
                "enable-developer-extras": dev_extras_enabled,
                "enable-site-specific-quirks": False,
                "enable-write-console-messages-to-stdout": False,
                "enable-fullscreen": True,
                "enable-smooth-scrolling": True,
                "enable-media": True,
                "enable-java": False,
                "enable-plugins": False,
                "enable-html5-database": False,
                "enable-universal-access-from-file-uris": False,
                "allow-file-access-from-file-urls": False,
                "allow-universal-access-from-file-urls": False,
            }
            try:
                if hasattr(settings, "set_user_agent"):
                    settings.set_user_agent(BROWSER_USER_AGENT)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            for key, value in core_settings.items():
                try:
                    setter = getattr(
                        settings, f"set_{key.replace('-', '_')}", None
                    )
                    if callable(setter):
                        setter(value)
                    elif settings.find_property(key):
                        settings.set_property(key, value)
                    else:
                        log.debug("Unknown WebKit setting ignored: %s", key)
                except Exception:
                    log.debug(
                        "Failed to apply WebKit setting %s", key,
                        exc_info=True,
                    )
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
            try:
                if hasattr(settings, 'set_enable_webrtc_hardware_acceleration'):
                    settings.set_enable_webrtc_hardware_acceleration(True)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            try:
                for accel_flag in (
                    "enable-accelerated-compositing",
                    "enable-accelerated-video",
                    "enable-accelerated-video-decode",
                    "enable-accelerated-webgl",
                    "enable-webrtc-hw-decoding",
                    "enable-webrtc-hw-encoding",
                ):
                    try:
                        settings.set_property(accel_flag, True)
                    except (TypeError, ValueError):
                        pass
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
            try:
                via_tor = self._tor_or_pending()
                ip_policy_name = (
                    "RELAY_ONLY" if via_tor
                    else "DEFAULT_PUBLIC_INTERFACE_ONLY"
                )
                ice_policy_name = "RELAY" if via_tor else "ALL"
                ip_policy = getattr(
                    getattr(WebKit, "WebRTCIPHandlingPolicy", None),
                    ip_policy_name,
                    None,
                )
                if ip_policy is not None and hasattr(
                    settings, "set_webrtc_ip_handling_policy"
                ):
                    settings.set_webrtc_ip_handling_policy(ip_policy)
                ice_policy = getattr(
                    getattr(WebKit, "WebRTCIceTransportPolicy", None),
                    ice_policy_name,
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

    def _apply_dev_extras(self, webview):
        """Sync the Web Inspector toggle onto an existing webview."""
        if webview is None:
            return
        try:
            settings = webview.get_settings()
            enabled = bool(
                getattr(self, '_settings', {}).get(
                    'developer_extras', False
                )
            )
            if hasattr(settings, 'set_enable_developer_extras'):
                settings.set_enable_developer_extras(enabled)
            else:
                settings.set_property('enable-developer-extras', enabled)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def on_load_failed(self, webview, load_event, failing_uri, error):
        failed_event = getattr(WebKit.LoadEvent, "FAILED", None)
        if failed_event is not None and load_event != failed_event:
            return False
        self._loading_webviews.discard(webview)
        self._update_activity_spinner()
        error_message = getattr(error, "message", None) or str(error)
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
        base_uri = failing_uri or "about:blank"
        try:
            webview.load_alternate_html(error_html, base_uri, base_uri)
        except Exception:
            log.debug("Failed to load alternate error page", exc_info=True)
        return True
    def inject_adware_cleaner(self, user_content_manager=None):
        try:
            content_manager = user_content_manager or self.content_manager
            script = WebKit.UserScript.new(
                ADWARE_CLEANER_JS,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.END,
            )
            content_manager.add_script(script)
        except Exception:
            log.debug("Failed to inject adware cleaner", exc_info=True)
    def inject_remove_malicious_links(self, user_content_manager=None):
        try:
            content_manager = user_content_manager or self.content_manager
            script = WebKit.UserScript.new(
                REMOVE_MALICIOUS_LINKS_JS,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.END,
            )
            content_manager.add_script(script)
        except Exception:
            log.debug("Failed to inject malicious-link sanitizer", exc_info=True)
    def disable_biometrics_in_webview(self, user_content_manager=None):
        try:
            script = WebKit.UserScript.new(
                BIOMETRICS_BLOCK_JS,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.START,
            )
            content_manager = user_content_manager or self.content_manager
            content_manager.add_script(script)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def inject_anti_fingerprinting_script(self, user_content_manager):
        # AUDIT: despite the name this only injects the DNT script —
        # canvas/WebGL/audio fingerprinting surfaces are untouched
        # (enable-webgl stays True in setup_webview_settings). The
        # geolocation mask is the only other spoofing, applied
        # separately. Users should not rely on this toggle for real
        # fingerprint resistance.
        if not getattr(self, 'anti_fingerprinting_enabled', True):
            return
        dnt_script = DNT_SCRIPT_JS
        try:
            user_script = WebKit.UserScript.new(
                dnt_script,
                WebKit.UserContentInjectedFrames.TOP_FRAME,
                WebKit.UserScriptInjectionTime.START,
                [], []
            )
            user_content_manager.add_script(user_script)
        except Exception:
            log.debug("Failed to inject anti-fingerprinting script", exc_info=True)
    def inject_geolocation_mask_script(self, user_content_manager):
        if not getattr(self, 'anti_fingerprinting_enabled', True):
            return
        try:
            lat, lon, accuracy = self._get_masked_location()
            script_source = (
                GEOLOCATION_MASK_JS
                .replace("__MASK_LAT__", repr(lat))
                .replace("__MASK_LON__", repr(lon))
                .replace("__MASK_ACCURACY__", str(accuracy))
            )
            script = WebKit.UserScript.new(
                script_source,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.START,
            )
            user_content_manager.add_script(script)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def _generate_masked_location(self):
        _name, lat, lon = random.choice(_MASKED_LOCATION_CITIES)
        lat = round(lat + random.uniform(-0.05, 0.05), 4)
        lon = round(lon + random.uniform(-0.05, 0.05), 4)
        return lat, lon
    def _get_masked_location(self):
        settings = getattr(self, '_settings', None)
        if not isinstance(settings, dict):
            settings = self._settings = {}
        lat = settings.get('masked_latitude')
        lon = settings.get('masked_longitude')
        accuracy = settings.get('masked_accuracy')
        try:
            lat_f = float(lat)
            lon_f = float(lon)
            if not (math.isfinite(lat_f) and math.isfinite(lon_f)):
                raise ValueError("non-finite masked location")
        except (TypeError, ValueError):
            lat, lon = self._generate_masked_location()
            settings['masked_latitude'] = lat
            settings['masked_longitude'] = lon
            lat_f, lon_f = float(lat), float(lon)
            try:
                self.save_json(SETTINGS_FILE, settings)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        if accuracy is None:
            accuracy = random.randint(20, 120)
            settings['masked_accuracy'] = accuracy
        try:
            accuracy = max(1, int(accuracy))
        except (TypeError, ValueError):
            accuracy = random.randint(20, 120)
            settings['masked_accuracy'] = accuracy
        return lat_f, lon_f, accuracy
    def regenerate_masked_location(self):
        settings = getattr(self, '_settings', None)
        if not isinstance(settings, dict):
            settings = self._settings = {}
        lat, lon = self._generate_masked_location()
        settings['masked_latitude'] = lat
        settings['masked_longitude'] = lon
        settings['masked_accuracy'] = random.randint(20, 120)
        try:
            self.save_json(SETTINGS_FILE, settings)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        self._refresh_webview_scripts()
        with self.tabs_lock:
            tabs = list(self.tabs)
        for tab in tabs:
            webview = getattr(tab, 'webview', None)
            if webview:
                def reload_if_mapped(view=webview):
                    try:
                        if view.get_root() is not None:
                            view.reload()
                    except Exception:
                        log.debug("Exception suppressed", exc_info=True)
                GLib.idle_add(reload_if_mapped)
    def on_new_masked_location(self, button):
        self.regenerate_masked_location()
        lat, lon, _accuracy = self._get_masked_location()
        self.show_info_message(f"Masked location set to {lat}, {lon}")
    def _run_page_cleanup(self, webview):
        try:
            webview.evaluate_javascript(
                self._PAGE_CLEANUP_JS, -1, None, None, None, None, None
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
    def add_webview_to_tab(self, webview, is_terminal=False):
        if webview is None:
            return None
        if is_terminal and not hasattr(webview, 'is_terminal'):
            webview.is_terminal = True
        url = webview.get_uri() or "about:blank"
        scrolled_window = Gtk.ScrolledWindow()
        scrolled_window.set_vexpand(True)
        scrolled_window.set_child(webview)
        return self._create_tab_with_close_button(url, webview, scrolled_window)
    _PAGE_CLEANUP_JS = PAGE_CLEANUP_JS
