"""Toolbar, menus, settings dialog, and miscellaneous UI handlers.

Methods in this module are mixed into ``ShadowBrowser`` (see
``shadowbrowser.py``); they share its instance state via ``self``.
"""
import os
import re
import sys
from datetime import datetime

from browser_common import (
    GST_AVAILABLE,
    Gdk,
    GLib,
    Gst,
    Gtk,
    Pango,
    WebKit,
)
from browser_config import (
    SETTINGS_FILE,
    log,
    safe_widget_append,
)
from url_policy import (
    is_safe_http_url,
)


class UiMixin:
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
        focus_controller = Gtk.EventControllerFocus()
        focus_controller.connect("enter", self._on_url_entry_focus_enter)
        self.url_entry.add_controller(focus_controller)
        click_controller = Gtk.GestureClick()
        click_controller.connect("pressed", self._on_url_entry_pressed)
        self.url_entry.add_controller(click_controller)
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
        if not getattr(self, '_settings', {}).get('developer_extras', False):
            self.show_info_message(
                "Web Inspector is disabled. Enable it in Settings."
            )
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
                webview.evaluate_javascript(js, -1, None, None, None, None, None)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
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
                texture = self._texture_from_favicon_data(favicon)
                if texture is not None:
                    favicon_img = Gtk.Picture.new_for_paintable(texture)
                    favicon_img.set_size_request(16, 16)
                favicon_img.set_margin_end(6)
                content_box.append(favicon_img)
                label = Gtk.Label(label=display_text)
                label.set_halign(Gtk.Align.START)
                label.set_ellipsize(Pango.EllipsizeMode.END)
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
        if ctrl and shift and keyval in (Gdk.KEY_b, Gdk.KEY_B):
            self._show_bookmarks_popover()
            return True
        if ctrl and keyval == Gdk.KEY_t:
            self.add_new_tab(self.home_url)
            return True
        elif ctrl and keyval == Gdk.KEY_w:
            webview = self.get_current_webview()
            current_tab = self.webview_to_tab.get(webview)
            tab_index = (
                self.tabs.index(current_tab)
                if current_tab is not None and current_tab in self.tabs
                else None
            )
            if tab_index is None:
                # Resolve through the webview mapping; the notebook page
                # index is not guaranteed to match the tabs list order.
                current_page = self.notebook.get_current_page()
                page = (
                    self.notebook.get_nth_page(current_page)
                    if current_page >= 0
                    else None
                )
                page_webview = self._webview_for_notebook_page(page)
                page_tab = self.webview_to_tab.get(page_webview)
                if page_tab is not None:
                    try:
                        tab_index = self.tabs.index(page_tab)
                    except ValueError:
                        tab_index = None
            if tab_index is not None:
                self.on_tab_close_clicked(None, tab_index)
            return True
        elif ctrl and not shift and keyval == Gdk.KEY_r:
            webview = self.get_current_webview()
            if webview is not None:
                webview.reload()
            return True
        elif ctrl and keyval == Gdk.KEY_d:
            self.on_add_bookmark_clicked(None)
            return True
        elif ctrl and not shift and keyval == Gdk.KEY_Tab:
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
        elif ctrl and keyval == Gdk.KEY_l:
            self._select_url_entry_text()
            return True
        elif ctrl and keyval == Gdk.KEY_j:
            self.on_downloads_clicked(None)
            return True
        return False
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
            if (
                hasattr(self, 'window') and self.window
                and not getattr(self.window, '_shortcut_controller_added', False)
            ):
                shortcut_controller = Gtk.EventControllerKey()
                shortcut_controller.connect("key-pressed", self._on_key_pressed)
                self.window.add_controller(shortcut_controller)
                self.window._shortcut_controller_added = True
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        try:
            download_button = Gtk.Button(label="Downloads")
            download_button.set_tooltip_text("Show downloads")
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
            new_circuit_button = Gtk.Button(label="⟳")
            new_circuit_button.set_tooltip_text(
                "Request a new Tor circuit (new exit IP)"
            )
            new_circuit_button.connect(
                "clicked", self.on_new_circuit_clicked
            )
            safe_widget_append(menubar, new_circuit_button)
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
        adblock_was_enabled = bool(getattr(self.adblocker, "enabled", True))
        self.adblocker.set_enabled(self.adblock_toggle.get_active())
        adblock_changed = adblock_was_enabled != bool(self.adblocker.enabled)
        self.block_cross_origin_frames = self.cross_origin_toggle.get_active()
        self.incognito_mode = self.incognito_toggle.get_active()
        self.anti_fingerprinting_enabled = self.anti_fp_toggle.get_active()
        self.social_tracker_blocking = self.social_tracker_toggle.get_active()
        tor_fail_closed_toggle = getattr(self, 'tor_fail_closed_toggle', None)
        if tor_fail_closed_toggle is not None:
            self.tor_fail_closed = tor_fail_closed_toggle.get_active()
        dev_extras_toggle = getattr(self, 'dev_extras_toggle', None)
        if dev_extras_toggle is not None:
            self.developer_extras = dev_extras_toggle.get_active()
        search_engine = self.search_engine_entry.get_text().strip()
        if not re.match(r'^https?://', search_engine):
            search_engine = 'https://duckduckgo.com/?q={}'
        self.search_engine = search_engine
        self.home_url = self.home_page_entry.get_text().strip()
        if self.home_url:
            if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', self.home_url):
                self.home_url = 'https://' + self.home_url
            if not is_safe_http_url(self.home_url, block_internal=True):
                self.home_url = 'https://duckduckgo.com/'
        else:
            self.home_url = 'https://duckduckgo.com/'
        new_settings = dict(getattr(self, '_settings', None) or {})
        new_settings.update({
            'tor_enabled': bool(getattr(self, 'tor_enabled', False)),
            'adblock_enabled': bool(self.adblocker.enabled),
            'incognito_mode': bool(self.incognito_mode),
            'anti_fingerprinting_enabled': bool(self.anti_fingerprinting_enabled),
            'search_engine': self.search_engine,
            'home_url': self.home_url,
            'block_cross_origin_frames': bool(
                getattr(self, 'block_cross_origin_frames', True)
            ),
            'social_tracker_blocking': bool(
                getattr(self, 'social_tracker_blocking', True)
            ),
            'tor_fail_closed': bool(
                getattr(self, 'tor_fail_closed', False)
            ),
            'developer_extras': bool(
                getattr(self, 'developer_extras', False)
            ),
            'disable_compositing': bool(
                getattr(self.compositing_toggle, 'get_active', lambda: False)()
            ),
            'disable_dmabuf_renderer': bool(
                getattr(self.dmabuf_toggle, 'get_active', lambda: False)()
            ),
        })
        anti_fp_changed = (
            self._settings.get('anti_fingerprinting_enabled', True)
            != self.anti_fingerprinting_enabled
        )
        self._settings = new_settings
        self.save_json(SETTINGS_FILE, new_settings)
        try:
            with self.tabs_lock:
                webviews = [
                    getattr(tab, 'webview', None) for tab in self.tabs
                ]
        except Exception:
            webviews = []
        webviews.append(getattr(self, 'webview', None))
        for webview in webviews:
            if webview is not None:
                self._apply_dev_extras(webview)
        if adblock_changed or anti_fp_changed:
            self._refresh_webview_scripts()
            with self.tabs_lock:
                for tab in self.tabs:
                    if hasattr(tab, 'webview') and tab.webview:
                        GLib.idle_add(tab.webview.reload)
        if hasattr(self, 'settings_dialog') and self.settings_dialog is not None:
            self.settings_dialog.emit("response", Gtk.ResponseType.APPLY)
    def _refresh_webview_scripts(self):
        try:
            with self.tabs_lock:
                webviews = [
                    getattr(tab, 'webview', None) for tab in self.tabs
                ]
        except Exception:
            webviews = []
        webviews.append(getattr(self, 'webview', None))
        for webview in webviews:
            if webview is None:
                continue
            try:
                content_manager = webview.get_user_content_manager()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
                continue
            try:
                if hasattr(content_manager, 'remove_all_scripts'):
                    content_manager.remove_all_scripts()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            self.adblocker.forget_injected_scripts(content_manager)
            try:
                self.adblocker.inject_to_webview(content_manager)
                self.inject_remove_malicious_links(content_manager)
                self.inject_adware_cleaner(content_manager)
                self.inject_wau_tracker_removal_script(content_manager)
                self.disable_biometrics_in_webview(content_manager)
                self.inject_anti_fingerprinting_script(content_manager)
                self.inject_geolocation_mask_script(content_manager)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
    def _on_settings_dialog_response(self, dialog, response_id):
        if response_id == Gtk.ResponseType.ACCEPT or response_id == Gtk.ResponseType.OK:
            self._on_settings_save(None)
        if dialog:
            dialog.destroy()
        if hasattr(self, 'settings_dialog') and self.settings_dialog == dialog:
            self.settings_dialog = None
        self.tor_status_label = None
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
        self.settings_dialog.set_default_size(520, -1)
        content_area = self.settings_dialog.get_child()
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_propagate_natural_height(True)
        scroller.set_hexpand(True)
        scroller.set_vexpand(True)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        content.set_margin_top(12)
        content.set_margin_bottom(12)
        content.set_margin_start(14)
        content.set_margin_end(14)
        content.set_hexpand(True)
        scroller.set_child(content)
        content_area.append(scroller)

        def add_section(parent, title):
            section = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            heading = Gtk.Label(label=title, halign=Gtk.Align.START)
            heading.add_css_class("title-3")
            section.append(heading)
            parent.append(section)
            return section

        privacy_section = add_section(content, "Privacy")
        privacy_grid = Gtk.Grid(column_spacing=12, row_spacing=8)
        privacy_grid.set_hexpand(True)
        privacy_section.append(privacy_grid)
        self.adblock_toggle = Gtk.CheckButton(label="Enable AdBlocker")
        self.adblock_toggle.set_active(getattr(self.adblocker, "enabled", True))
        privacy_grid.attach(self.adblock_toggle, 0, 0, 1, 1)
        self.social_tracker_toggle = Gtk.CheckButton(
            label="Block social media trackers (embeds/widgets)"
        )
        self.social_tracker_toggle.set_active(
            getattr(self, "social_tracker_blocking", True)
        )
        privacy_grid.attach(self.social_tracker_toggle, 0, 1, 1, 1)
        self.cross_origin_toggle = Gtk.CheckButton(
            label="Block cross-origin subframes (iframes)"
        )
        self.cross_origin_toggle.set_active(
            getattr(self, "block_cross_origin_frames", True)
        )
        privacy_grid.attach(self.cross_origin_toggle, 0, 2, 1, 1)
        self.incognito_toggle = Gtk.CheckButton(label="Enable Incognito Mode")
        self.incognito_toggle.set_active(getattr(self, "incognito_mode", False))
        privacy_grid.attach(self.incognito_toggle, 0, 3, 1, 1)
        self.anti_fp_toggle = Gtk.CheckButton(label="Enable Anti-Fingerprinting")
        self.anti_fp_toggle.set_active(getattr(self, "anti_fingerprinting_enabled", True))
        privacy_grid.attach(self.anti_fp_toggle, 0, 4, 1, 1)
        self.dev_extras_toggle = Gtk.CheckButton(
            label="Enable Web Inspector (F12 / Ctrl+Shift+I)"
        )
        self.dev_extras_toggle.set_active(
            getattr(self, '_settings', {}).get('developer_extras', False)
        )
        privacy_grid.attach(self.dev_extras_toggle, 0, 5, 2, 1)
        new_location_button = Gtk.Button(label="New Masked Location")
        new_location_button.set_tooltip_text(
            "Pick a new random location for geolocation masking"
        )
        new_location_button.connect("clicked", self.on_new_masked_location)
        privacy_grid.attach(new_location_button, 1, 4, 1, 1)

        nav_section = add_section(content, "Search & Navigation")
        nav_grid = Gtk.Grid(column_spacing=10, row_spacing=8)
        nav_grid.set_hexpand(True)
        nav_grid.set_column_homogeneous(False)
        nav_section.append(nav_grid)
        search_label = Gtk.Label(label="Default Search Engine URL:")
        search_label.set_halign(Gtk.Align.START)
        nav_grid.attach(search_label, 0, 0, 1, 1)
        self.search_engine_entry = Gtk.Entry()
        self.search_engine_entry.set_hexpand(True)
        self.search_engine_entry.set_text(getattr(self, "search_engine", "https://duckduckgo.com/?q={}"))
        nav_grid.attach(self.search_engine_entry, 1, 0, 1, 1)
        home_label = Gtk.Label(label="Home Page URL:")
        home_label.set_halign(Gtk.Align.START)
        nav_grid.attach(home_label, 0, 1, 1, 1)
        self.home_page_entry = Gtk.Entry()
        self.home_page_entry.set_hexpand(True)
        self.home_page_entry.set_text(getattr(self, "home_url", "https://duckduckgo.com/"))
        nav_grid.attach(self.home_page_entry, 1, 1, 1, 1)

        network_section = add_section(content, "Network")
        network_grid = Gtk.Grid(column_spacing=12, row_spacing=8)
        network_grid.set_hexpand(True)
        network_section.append(network_grid)
        self.tor_toggle = Gtk.CheckButton(
            label="Enable Tor (requires Tor to be installed)"
        )
        self.tor_toggle.set_active(getattr(self, "tor_enabled", False))
        self.tor_toggle.connect("toggled", self.on_tor_toggled)
        network_grid.attach(self.tor_toggle, 0, 0, 1, 1)
        self.tor_status_label = Gtk.Label(halign=Gtk.Align.START, xalign=0.0)
        self.tor_status_label.add_css_class("dim-label")
        self.tor_status_label.set_hexpand(True)
        self._update_tor_status_label()
        network_grid.attach(self.tor_status_label, 1, 0, 1, 1)
        self.compositing_toggle = Gtk.CheckButton(
            label="Disable accelerated compositing (software rendering)"
        )
        self.compositing_toggle.set_tooltip_text(
            "Fixes rendering glitches on some GPU drivers. "
            "Takes effect after restarting the browser."
        )
        self.compositing_toggle.set_active(
            self._settings.get("disable_compositing", False)
        )
        network_grid.attach(self.compositing_toggle, 0, 1, 2, 1)
        self.tor_fail_closed_toggle = Gtk.CheckButton(
            label="Block all traffic unless Tor is verified (fail closed)"
        )
        self.tor_fail_closed_toggle.set_tooltip_text(
            "When enabled, no web or download traffic is allowed while "
            "Tor is unavailable, instead of falling back to a direct "
            "connection."
        )
        self.tor_fail_closed_toggle.set_active(
            getattr(self, '_settings', {}).get('tor_fail_closed', False)
        )
        network_grid.attach(self.tor_fail_closed_toggle, 0, 2, 2, 1)
        self.dmabuf_toggle = Gtk.CheckButton(
            label="Disable dmabuf renderer (fixes frame timing warnings on some drivers)"
        )
        self.dmabuf_toggle.set_tooltip_text(
            "Forces WebKitGTK to use shared-memory buffers instead of "
            "GPU dma-buf. Can fix Gdk frame timing warnings on drivers "
            "with experimental support. Takes effect after restarting "
            "the browser."
        )
        self.dmabuf_toggle.set_active(
            getattr(self, '_settings', {}).get('disable_dmabuf_renderer', False)
        )
        network_grid.attach(self.dmabuf_toggle, 0, 3, 2, 1)

        button_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        button_box.set_halign(Gtk.Align.END)
        button_box.set_margin_top(4)
        button_box.set_margin_bottom(4)
        button_box.set_margin_start(14)
        button_box.set_margin_end(14)
        save_button = Gtk.Button(label="Save")
        cancel_button = Gtk.Button(label="Cancel")
        button_box.append(save_button)
        button_box.append(cancel_button)
        content_area.append(button_box)
        save_button.connect("clicked", self._on_settings_save)
        cancel_button.connect("clicked", lambda btn: self.settings_dialog.emit("response", Gtk.ResponseType.CANCEL))
        self.settings_dialog.connect("response", self._on_settings_dialog_response)
        self.settings_dialog.present()
    def show_info_message(self, message):
        try:
            transient_for = self.window if hasattr(self, 'window') and self.window else None
            dialog = Gtk.MessageDialog(
                transient_for=transient_for,
                modal=True,
                message_type=Gtk.MessageType.INFO,
                buttons=Gtk.ButtonsType.OK,
                text=message
            )
            dialog.connect("response", lambda d, r: d.destroy())
            dialog.present()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def show_error_message(self, message):
        """Display an error message dialog."""
        try:
            dialog = Gtk.MessageDialog(
                transient_for=self.window,
                modal=True,
                message_type=Gtk.MessageType.ERROR,
                buttons=Gtk.ButtonsType.OK,
                text=message
            )
            dialog.connect("response", lambda d, r: d.destroy())
            dialog.present()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def show_warning_message(self, message):
        """Display a warning message dialog."""
        try:
            dialog = Gtk.MessageDialog(
                transient_for=self.window,
                modal=True,
                message_type=Gtk.MessageType.WARNING,
                buttons=Gtk.ButtonsType.OK,
                text=message
            )
            dialog.connect("response", lambda d, r: d.destroy())
            dialog.present()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def _init_gstreamer(self):
        if getattr(self, "_gstreamer_initialized", False):
            return True
        if not GST_AVAILABLE:
            return False
        os.environ.setdefault("GST_DEBUG", "2")
        os.environ.setdefault("LIBVA_MESSAGING_LEVEL", "1")
        if os.path.exists("/dev/dri"):
            os.environ.setdefault("GST_VAAPI_ALL_DRIVERS", "1")
            os.environ.setdefault("GST_VAAPI_ENABLED", "1")
            os.environ.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER", "0")
        os.environ.setdefault("GST_GL_PLATFORM", "egl")
        os.environ.setdefault("GST_GL_API", "gles2")
        os.environ.setdefault("WEBKIT_FORCE_SANDBOX", "1")
        if "--disable-gpu" in sys.argv:
            os.environ["GST_VAAPI_DISABLE"] = "1"
            os.environ["LIBVA_DRIVER_NAME"] = ""
        ok, _err = Gst.init_check(None)
        self._gstreamer_initialized = ok
        return ok
    def _load_texture_from_file(self, filepath):
        try:
            return Gdk.Texture.new_from_filename(filepath)
        except Exception:
            return None
    def on_about(self, button):
        about = Gtk.AboutDialog(transient_for=self.window)
        about.set_program_name("Shadow Browser")
        try:
            from importlib.metadata import version
            app_version = version("shadow-browser")
        except Exception:
            app_version = "4.0"
        about.set_version(f"Version {app_version}")
        about.set_copyright("© 2025 ShadowyFigure")
        about.set_comments("A privacy-focused web browser")
        about.set_website("https://github.com/shadowyfigure/shadow-browser")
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
    def on_screenshot_clicked(self, button):
        webview = self.get_current_webview()
        if not webview:
            self.show_info_message("No page to capture.")
            return
        if not hasattr(WebKit, "SnapshotRegion"):
            self.show_info_message("Screenshots are not supported by this WebKit build.")
            return
        try:
            webview.get_snapshot(
                WebKit.SnapshotRegion.VISIBLE,
                WebKit.SnapshotOptions.NONE,
                None,
                self._on_snapshot_ready,
            )
        except Exception:
            log.debug("Screenshot capture failed", exc_info=True)
            self.show_info_message("Screenshot capture failed.")
    def _on_snapshot_ready(self, webview, result, user_data=None):
        try:
            texture = webview.get_snapshot_finish(result)
        except Exception:
            log.debug("Screenshot finish failed", exc_info=True)
            GLib.idle_add(
                self.show_info_message, "Screenshot capture failed."
            )
            return
        if texture is None:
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
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            path = os.path.join(
                shot_dir, f"screenshot_{stamp}.png"
            )
            if hasattr(texture, "save_to_png_bytes"):
                png_bytes = texture.save_to_png_bytes()
                if hasattr(png_bytes, "get_data"):
                    png_bytes = png_bytes.get_data()
                with open(path, "wb") as f:
                    f.write(bytes(png_bytes))
                saved = True
            else:
                saved = texture.save_to_png(path)
            if saved:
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
    def on_back_clicked(self, button):
        webview = self.get_current_webview()
        if webview and webview.can_go_back():
            webview.go_back()
    def on_forward_clicked(self, button):
        webview = self.get_current_webview()
        if webview and webview.can_go_forward():
            webview.go_forward()
    def on_go_clicked(self, button):
        url = self.url_entry.get_text().strip()
        self.load_url(url)
    def _select_url_entry_text(self):
        entry = getattr(self, 'url_entry', None)
        if not entry:
            return
        entry.grab_focus()
        if entry.get_text():
            GLib.idle_add(entry.select_region, 0, -1)
    def _on_url_entry_focus_enter(self, controller):
        self._select_url_entry_text()
    def _on_url_entry_pressed(self, gesture, n_press, x, y):
        self._select_url_entry_text()
    def on_refresh_clicked(self, button):
        webview = self.get_current_webview()
        if webview:
            webview.reload()
    def safe_window_cleanup(self):
        if not hasattr(self, 'window') or not self.window:
            return
        try:
            self.window.destroy()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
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
        self.webview_to_tab.clear()
        self.tab_to_index.clear()
        self._loading_webviews.clear()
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
    def on_window_destroy(self, window):
        self._shutting_down = True
        self.save_session()
        self.save_tabs()
        self._session_state_saved = True
        self.cleanup_widgets()
        if hasattr(self, 'download_manager') and self.download_manager:
            try:
                self.download_manager.shutdown()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            self.download_manager = None
        self.safe_window_cleanup()
        self.quit()
        return False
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
