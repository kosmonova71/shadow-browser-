"""Navigation policy, link/window handling, and URL loading.

Methods in this module are mixed into ``ShadowBrowser`` (see
``shadowbrowser.py``); they share its instance state via ``self``.
"""
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

from browser_common import (
    Gdk,
    GLib,
    Gtk,
    WebKit,
    _has_download_extension,
    _is_media_url,
)
from browser_config import (
    log,
)
from url_policy import (
    _hostname_resolves_to_private,
    is_safe_http_url,
    normalize_navigation_url,
)


class NavigationMixin:
    def _process_clicked_url(self, url, metadata, source_webview=None):
        if not url:
            return
        try:
            if url.startswith('/'):
                if source_webview is None:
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
            message_data = message_data.to_string()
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
        if hasattr(message_data, 'to_json'):
            try:
                parsed = json.loads(message_data.to_json())
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                return self._extract_url_from_dict(parsed)
            if isinstance(parsed, str):
                return parsed, {'url': parsed}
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
            # Script message handlers are reachable from every frame, so
            # require the session token only our injected script knows.
            adblocker = getattr(self, 'adblocker', None)
            expected = getattr(adblocker, 'void_msg_token', None)
            if not expected or metadata.get('t') != expected:
                return
            source_webview = self._webview_for_content_manager(user_content_manager)
            GLib.idle_add(self._throttled_process_clicked_url, url, metadata, source_webview)
    def _webview_for_content_manager(self, user_content_manager):
        if user_content_manager is None:
            return None
        try:
            with self.tabs_lock:
                tabs = list(self.tabs)
        except Exception:
            tabs = list(getattr(self, 'tabs', []) or [])
        for tab in tabs:
            webview = getattr(tab, 'webview', None)
            if webview is not None and getattr(webview, '_content_manager', None) is user_content_manager:
                return webview
        stray = getattr(self, 'webview', None)
        if stray is not None:
            try:
                if stray.get_user_content_manager() is user_content_manager:
                    return stray
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        return None
    _SCRIPT_OPEN_MIN_INTERVAL = 0.5

    def _throttled_process_clicked_url(self, url, metadata, source_webview=None):
        now = time.monotonic()
        last = getattr(self, "_script_open_last_at", 0.0)
        if now - last < self._SCRIPT_OPEN_MIN_INTERVAL:
            return
        self._script_open_last_at = now
        self._process_clicked_url(url, metadata, source_webview)

    def on_load_changed(self, webview, load_event):
        try:
            self._on_load_changed_impl(webview, load_event)
        except Exception:
            log.debug("load-changed handler failed", exc_info=True)

    def _on_load_changed_impl(self, webview, load_event):
        if load_event == WebKit.LoadEvent.COMMITTED:
            self._loading_webviews.add(webview)
            committed_uri = webview.get_uri() or ""
            if committed_uri.startswith(("http://", "https://")):
                # New browsing after "Clear browsing data" starts a fresh
                # session trail; allow session saves again.
                self._session_cleared = False
        elif load_event == WebKit.LoadEvent.FINISHED:
            self._loading_webviews.discard(webview)
        self._update_activity_spinner()
        current_webview = self.get_current_webview()
        current_url = webview.get_uri() or ""
        is_media = _is_media_url(current_url)
        if load_event == WebKit.LoadEvent.COMMITTED and webview == current_webview:
            if (
                hasattr(self, 'url_entry')
                and self.url_entry
                and not self.url_entry.has_focus()
            ):
                self.url_entry.set_text(current_url)
                current_tab = self.webview_to_tab.get(webview)
                if current_tab:
                    current_tab.url = current_url
                    if current_tab.label_widget and not webview.get_title():
                        current_tab.label_widget.set_text(self.extract_tab_title(current_url))
        elif load_event == WebKit.LoadEvent.FINISHED:
            if (
                hasattr(self, 'url_entry')
                and self.url_entry
                and webview == current_webview
                and not self.url_entry.has_focus()
            ):
                self.url_entry.set_text(current_url)
            current_tab = self.webview_to_tab.get(webview)
            if current_tab:
                current_tab.url = current_url
                if current_tab.label_widget and not webview.get_title():
                    current_tab.label_widget.set_text(self.extract_tab_title(current_url))
            if is_media:
                return
            uri = webview.get_uri()
            if (
                uri
                and uri.startswith(("http://", "https://"))
                and not webview.get_property("favicon")
                and getattr(webview, '_favicon_fetched_uri', None) != uri
            ):
                webview._favicon_fetched_uri = uri
                self.get_favicon(
                    uri,
                    callback=lambda favicon: self.set_tab_favicon_from_fetch(
                        webview, favicon
                    ),
                )
            if current_url and not current_url.startswith(('about:', 'data:')):
                self.update_history(current_url, webview.get_title())
            self._run_page_cleanup(webview)
    def on_webview_loading_changed(self, webview, param):
        """Clear the loading marker when a load ends without FINISHED.

        ``load-changed`` has no STOPPED event, so interrupted loads
        (user stop, navigation abort) are caught via ``is-loading``.
        """
        try:
            is_loading = webview.is_loading()
        except Exception:
            return
        if is_loading:
            return
        if webview in self._loading_webviews:
            self._loading_webviews.discard(webview)
            self._update_activity_spinner()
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
    def on_webview_key_press(self, controller, keyval, keycode, state):
        ctrl = bool(state & Gdk.ModifierType.CONTROL_MASK)
        shift = bool(state & Gdk.ModifierType.SHIFT_MASK)
        webview = controller.get_widget()
        dev_extras = bool(
            getattr(self, '_settings', {}).get('developer_extras', False)
        )
        if keyval == Gdk.KEY_F12 and dev_extras:
            insp = webview.get_inspector() if hasattr(webview, 'get_inspector') else None
            if insp and hasattr(insp, 'show'):
                insp.show()
                return True
        if ctrl and shift and dev_extras and keyval in (Gdk.KEY_i, Gdk.KEY_I):
            insp = webview.get_inspector() if hasattr(webview, 'get_inspector') else None
            if insp and hasattr(insp, 'show'):
                insp.show()
                return True
        return False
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
                    webview.evaluate_javascript(js, -1, None, None, None, None, None)
            if hasattr(WebKit, "ContextMenuItem"):
                item = WebKit.ContextMenuItem.new_from_stock_action_with_label(
                    WebKit.ContextMenuAction.NO_ACTION, "Inspect Element"
                )
                if hasattr(item, "connect"):
                    item.connect("activate", _activate_inspect)
                if hasattr(context_menu, "append"):
                    context_menu.append(item)
        return False
    def is_internal_url_blocked(self, url, is_main_frame):
        if not url:
            return False
        lower_url = url.lower()
        if lower_url.startswith("data:"):
            return True
        if lower_url.startswith("about:"):
            return not (
                lower_url == "about:blank"
                or lower_url.startswith("about:blank#")
            )
        return not is_main_frame and lower_url.startswith("blob:")
    def _handle_navigation_action(self, webview, decision, navigation_action):
        if not navigation_action:
            decision.ignore()
            return True
        request = navigation_action.get_request()
        if not request:
            decision.ignore()
            return True
        requested_url = request.get_uri()
        if not requested_url or len(requested_url) > 65536:
            decision.ignore()
            return True
        if self._tor_fail_closed_blocked() or self._tor_connection_pending():
            # Pending covers the whole start/verify window: without this,
            # navigations in that window would load over clearnet before
            # the SOCKS proxy is confirmed.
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
        # AUDIT: if the frame API is unavailable or errors, is_main_frame
        # stays True — subframe requests are then treated as main-frame:
        # the blob: block, cross-origin iframe block, and download-
        # extension handling all fail open for subresources. Safer
        # default for a privacy browser would be False (treat unknown
        # as subframe) once real main-frame navigations are confirmed
        # another way.
        if self.is_internal_url_blocked(requested_url, is_main_frame):
            decision.ignore()
            return True
        if lower_url.startswith(("about:", "data:", "blob:")):
            if not is_main_frame:
                decision.ignore()
                return True
            decision.use()
            return True
        try:
            parsed = urlparse(requested_url)
        except ValueError:
            decision.ignore()
            return True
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
        return self._finish_navigation_checks(
            decision, webview, requested_url, lower_url,
            is_main_frame, parsed,
        )
    def _finish_navigation_checks(
        self, decision, webview, requested_url, lower_url,
        is_main_frame, parsed,
    ):
        if any(blocked in lower_url for blocked in self.blocked_urls):
            decision.ignore()
            return True
        if (
            not is_main_frame
            and getattr(self, "block_cross_origin_frames", True)
        ):
            top_url = webview.get_uri()
            if top_url:
                try:
                    top_host = urlparse(top_url).hostname
                    req_host = parsed.hostname
                except ValueError:
                    top_host = req_host = None
                if top_host and req_host and top_host != req_host:
                    decision.ignore()
                    return True
        block_top_url = None if is_main_frame else webview.get_uri()
        block_resource_type = "document" if is_main_frame else "subdocument"
        if self.adblocker.is_blocked(
            requested_url,
            top_url=block_top_url,
            resource_type=block_resource_type,
        ):
            decision.ignore()
            return True
        if (
            not is_main_frame
            and getattr(self, "social_tracker_blocking", True)
            and self.social_tracker_blocker.is_tracker(requested_url)
        ):
            decision.ignore()
            return True
        if (
            not self._tor_or_pending()
            and parsed.hostname
        ):
            # Policy decisions must be resolved synchronously; the DNS
            # verdict is cached for 15s so repeat navigations stay cheap.
            # Runs after the cheap filters above so navigations that are
            # ignored anyway (cross-origin frames, ad/tracker hits) never
            # pay for a resolver round-trip on the GTK main thread.
            try:
                is_private = bool(
                    _hostname_resolves_to_private(parsed.hostname)
                )
            except Exception:
                log.debug("DNS check failed", exc_info=True)
                is_private = True
            if is_private:
                decision.ignore()
                return True
        if _has_download_extension(requested_url):
            if is_main_frame:
                self.start_manual_download(requested_url)
            decision.ignore()
            return True
        decision.use()
        return True
    def _popup_url_allowed(self, url, top_url):
        """Policy checks shared by NEW_WINDOW_ACTION and the create signal.

        Download extensions are not special-cased here; callers handle
        them (the policy decision starts the download, the create
        handler must not open a tab for one).
        """
        if not url or len(url) > 65536:
            return False
        lower_url = url.lower()
        if lower_url == "about:blank" or lower_url.startswith("about:blank#"):
            return True
        if lower_url.startswith(("about:", "javascript:", "data:")):
            return False
        try:
            parsed = urlparse(url)
        except ValueError:
            return False
        if parsed.scheme.lower() not in ("http", "https"):
            return False
        if not is_safe_http_url(url, block_internal=True):
            return False
        if any(blocked in lower_url for blocked in self.blocked_urls):
            return False
        if self.adblocker.is_blocked(
            url,
            top_url=top_url,
            resource_type="popup",
            is_popup=True,
        ):
            return False
        if (
            not self._tor_or_pending()
            and parsed.hostname
        ):
            # Policy decisions must be resolved synchronously; the DNS
            # verdict is cached for 15s so repeat navigations stay cheap.
            try:
                is_private = bool(
                    _hostname_resolves_to_private(parsed.hostname)
                )
            except Exception:
                log.debug("DNS check failed", exc_info=True)
                is_private = True
            if is_private:
                return False
        return True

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
        if url is None or len(url) > 65536:
            decision.ignore()
            return True
        if self._tor_fail_closed_blocked() or self._tor_connection_pending():
            decision.ignore()
            return True
        if not self._popup_url_allowed(url, webview.get_uri()):
            decision.ignore()
            return True
        if _has_download_extension(url):
            self.start_manual_download(url)
            decision.ignore()
            return True
        # Allowed: the WebView "create" signal supplies the actual
        # webview so window.open() gets a real handle instead of null.
        decision.use()
        return True

    def on_webview_create(self, webview, navigation_action):
        """Supply a WebView for window.open()/target=_blank requests.

        Returning a widget gives the page a real window handle —
        denying (None) makes window.open() return null and breaks
        scripts that expect a window object.
        """
        try:
            request = (
                navigation_action.get_request()
                if navigation_action is not None
                else None
            )
            url = request.get_uri() if request is not None else None
        except Exception:
            url = None
        if (
            url is None
            or self._tor_fail_closed_blocked()
            or self._tor_connection_pending()
        ):
            return None
        try:
            top_url = webview.get_uri()
        except Exception:
            top_url = None
        if not self._popup_url_allowed(url, top_url):
            return None
        if _has_download_extension(url):
            # The policy decision already started the download; a popup
            # tab must not also open for it.
            return None
        with self.tabs_lock:
            if len(self.tabs) >= 50:
                log.info("Tab limit reached; refusing popup")
                return None
        new_webview = self.create_secure_webview(related_view=webview)
        if new_webview is None:
            return None
        try:
            new_webview.set_vexpand(True)
            new_webview.set_hexpand(True)
            self.add_webview_to_tab(new_webview)
        except Exception:
            log.debug("Failed to add popup tab", exc_info=True)
            return None
        return new_webview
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
            if uri and uri.lower() in ["about:blank#blocked", "about:blank"]:
                decision.use()
                return True
            return self._handle_navigation_action(webview, decision, navigation_action)
        elif decision_type == WebKit.PolicyDecisionType.NEW_WINDOW_ACTION:
            return self._handle_new_window_action(webview, decision)
        decision.use()
        return True
    def open_url_in_new_tab(self, url, allow_local=False):
        if not url or not isinstance(url, str):
            return
        url = url.strip()
        if not url:
            return
        is_local_file = False
        try:
            parsed = urlparse(url)
        except ValueError:
            return
        if allow_local:
            file_path = None
            if url.startswith("file://"):
                file_path = unquote(parsed.path)
            elif not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) and os.path.exists(url):
                file_path = url
            if file_path:
                abs_path = Path(file_path).resolve()
                if abs_path.is_file():
                    url = "file://" + quote(str(abs_path), safe="/:")
                    is_local_file = True
                else:
                    return
        scheme = "file" if is_local_file else parsed.scheme.lower()
        allowed_schemes = ("http", "https", "about")
        if allow_local:
            allowed_schemes += ("file",)
        if scheme not in allowed_schemes:
            return
        if scheme == "about" and url.lower() != "about:blank":
            return
        if scheme in ("http", "https") and not is_safe_http_url(url, block_internal=True):
            return
        with self.tabs_lock:
            if len(self.tabs) >= 50:
                log.info("Tab limit reached; refusing new tab")
                return
        new_webview = self.create_secure_webview()
        if new_webview is None:
            return
        if is_local_file:
            new_webview._allow_local_file_nav = True
        new_webview.set_vexpand(True)
        new_webview.set_hexpand(True)
        scrolled_window = Gtk.ScrolledWindow()
        scrolled_window.set_vexpand(True)
        scrolled_window.set_child(new_webview)
        self._create_tab_with_close_button(url, new_webview, scrolled_window)
        new_webview.load_uri(url)
        self.notebook.set_visible(True)
    def load_url(self, url):
        if isinstance(url, str) and url.strip().lower() == "about:blank":
            webview = self.get_current_webview()
            if webview:
                webview.load_uri("about:blank")
                if hasattr(self, 'url_entry') and self.url_entry:
                    self.url_entry.set_text("about:blank")
            return
        normalized_url = normalize_navigation_url(url, getattr(self, "search_engine", None))
        if normalized_url is None or not is_safe_http_url(normalized_url, block_internal=True):
            return
        url = normalized_url
        webview = self.get_current_webview()
        if webview:
            webview.load_uri(url)
            if hasattr(self, 'url_entry') and self.url_entry:
                self.url_entry.set_text(url)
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
