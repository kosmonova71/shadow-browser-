"""Tab lifecycle, switching, search, and tab context menus.

Methods in this module are mixed into ``ShadowBrowser`` (see
``shadowbrowser.py``); they share its instance state via ``self``.
"""
from urllib.parse import urlparse

from browser_common import (
    Gdk,
    GLib,
    Gtk,
    Pango,
    WebKit,
)
from browser_config import (
    log,
)
from tab import Tab
from url_policy import (
    is_safe_http_url,
)


class TabsMixin:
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
        close_button.connect(
            "clicked", lambda btn: self.on_tab_close_clicked_by_button(btn)
        )
        tab = Tab(url, webview, scrolled_window)
        try:
            scrolled_window._shadow_webview = webview
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        tab.label_widget = title_label
        tab.label_box = label_box
        tab.close_button = close_button
        label_box.append(close_button)
        index = self.notebook.append_page(scrolled_window, label_box)
        self.notebook.set_current_page(index)
        with self.tabs_lock:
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
        middle_click_gesture = Gtk.GestureClick.new()
        middle_click_gesture.set_button(2)
        middle_click_gesture.connect(
            "pressed",
            lambda g, n, x, y: (
                on_close_clicked(close_button),
                g.set_state(Gtk.EventSequenceState.CLAIMED),
            ),
        )
        label_box.add_controller(middle_click_gesture)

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
    def add_new_tab(self, url, defer_load=False):
        if not url or not isinstance(url, str):
            return
        url = url.strip()
        try:
            scheme = urlparse(url).scheme.lower()
        except ValueError:
            return
        if scheme not in ("http", "https", "about"):
            return
        if scheme == "about" and url.lower() != "about:blank":
            return
        if scheme in ("http", "https") and not is_safe_http_url(url, block_internal=True):
            return
        with self.tabs_lock:
            if len(self.tabs) >= 50:
                log.info("Tab limit reached; refusing new tab")
                return
        webview = self.create_secure_webview()
        if webview is None:
            return
        scrolled_window = Gtk.ScrolledWindow()
        scrolled_window.set_vexpand(True)
        scrolled_window.set_child(webview)
        self._create_tab_with_close_button(url, webview, scrolled_window)
        if defer_load:
            webview._pending_url = url
        else:
            webview.load_uri(url)
    def _webview_for_notebook_page(self, page):
        if page is None:
            return None
        webview = getattr(page, "_shadow_webview", None)
        if isinstance(webview, WebKit.WebView):
            return webview
        child = page.get_child() if hasattr(page, "get_child") else None
        if child is None and hasattr(page, "get_first_child"):
            child = page.get_first_child()
        while child is not None:
            if isinstance(child, WebKit.WebView):
                return child
            next_child = None
            if hasattr(child, "get_first_child"):
                next_child = child.get_first_child()
            if next_child is None and hasattr(child, "get_next_sibling"):
                next_child = child.get_next_sibling()
            if next_child is None or next_child is child:
                return None
            child = next_child
        return None
    def _load_pending_tab(self, page):
        webview = self._webview_for_notebook_page(page)
        if webview is None:
            return
        pending_url = getattr(webview, "_pending_url", None)
        if not pending_url:
            return
        webview._pending_url = None
        try:
            webview.load_uri(pending_url)
        except Exception:
            log.debug("Failed to load restored tab", exc_info=True)
            return
        current_page = self.notebook.get_current_page()
        if (
            current_page >= 0
            and self.notebook.get_nth_page(current_page) is page
        ):
            url_entry = getattr(self, "url_entry", None)
            if url_entry is not None and not url_entry.has_focus():
                url_entry.set_text(pending_url)
    def _on_notebook_switch_page(self, notebook, page, page_num):
        if getattr(self, "_restoring_session", False):
            return
        self._load_pending_tab(page)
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
        with self.tabs_lock:
            tabs = list(self.tabs)
        for i, tab in enumerate(tabs):
            if hasattr(tab, 'close_button') and tab.close_button == button:
                self.on_tab_close_clicked(button, i)
                break
    def on_tab_close_clicked(self, button, tab_index):
        with self.tabs_lock:
            if not (0 <= tab_index < len(self.tabs)):
                return
            tab = self.tabs.pop(tab_index)
            webview = getattr(tab, "webview", None)
            self._loading_webviews.discard(webview)
            self.webview_to_tab.pop(webview, None)
            self.tab_to_index.pop(tab, None)
            # AUDIT: this reindex assumes notebook page order always
            # matches self.tabs order. Pages are found by content scan
            # (not by tab_to_index), so any divergence (e.g. a page
            # removed out of band, popup ordering quirks) makes
            # tab_to_index wrong — Ctrl+1..9 and the tab-search dialog
            # will then jump to the wrong page. Derive page indices
            # from the notebook scan instead of tab positions.
            for i, remaining_tab in enumerate(self.tabs[tab_index:], start=tab_index):
                self.tab_to_index[remaining_tab] = i
        page_index = None
        scrolled_window = getattr(tab, "scrolled_window", None)
        for i in range(self.notebook.get_n_pages()):
            page = self.notebook.get_nth_page(i)
            if self._page_contains_webview(page, webview) or page == scrolled_window:
                page_index = i
                break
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
                content_manager = getattr(tab.webview, '_content_manager', None)
                if content_manager is not None:
                    for connected_manager, handler_id in getattr(
                        tab.webview, '_handler_ids', []
                    ):
                        if connected_manager is content_manager:
                            try:
                                content_manager.disconnect(handler_id)
                            except Exception:
                                log.debug("Exception suppressed", exc_info=True)
                    try:
                        content_manager.unregister_script_message_handler(
                            "voidLinkClicked"
                        )
                    except Exception:
                        log.debug("Exception suppressed", exc_info=True)
                    adblocker = getattr(self, 'adblocker', None)
                    if adblocker is not None:
                        adblocker.forget_injected_scripts(content_manager)
                if hasattr(tab.webview, 'stop_loading'):
                    tab.webview.stop_loading()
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
    def on_webview_close(self, webview):
        """Handle window.close() issued by page script.

        WebKit emits 'close' when script requests the window be closed;
        honor it by closing the tab hosting the webview. The return
        value tells WebKit whether the request was handled.
        """
        tab = self.webview_to_tab.get(webview)
        if tab is None:
            return False
        with self.tabs_lock:
            try:
                index = self.tabs.index(tab)
            except ValueError:
                return False
        self.on_tab_close_clicked(None, index)
        return True
    def switch_to_next_tab(self):
        count = len(self.tabs)
        if count == 0:
            return
        current_page = self.notebook.get_current_page()
        next_page = (current_page + 1) % count if current_page >= 0 else 0
        self.notebook.set_current_page(next_page)
    def switch_to_previous_tab(self):
        count = len(self.tabs)
        if count == 0:
            return
        current_page = self.notebook.get_current_page()
        prev_page = (current_page - 1) % count if current_page >= 0 else count - 1
        self.notebook.set_current_page(prev_page)
    def show_tab_search_dialog(self):
        dialog = Gtk.Dialog(title="Search Tabs", parent=self.window)
        dialog.set_default_size(400, 300)
        search_entry = Gtk.Entry()
        search_entry.set_placeholder_text("Type to search tabs...")
        listbox = Gtk.ListBox()
        listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.update_tab_search_list(listbox, "")

        search_state = {"text": "", "timer": 0}

        def apply_search():
            search_state["timer"] = 0
            self.update_tab_search_list(listbox, search_state["text"])
            return False

        def on_search_changed(entry):
            search_state["text"] = entry.get_text().lower()
            if search_state["timer"]:
                GLib.source_remove(search_state["timer"])
            search_state["timer"] = GLib.timeout_add(150, apply_search)
        search_entry.connect("changed", on_search_changed)

        def on_row_activated(listbox, row):
            tab_index = getattr(row, 'tab_index', None)
            if tab_index is None or not (0 <= tab_index < len(self.tabs)):
                tab_index = row.get_index()
            tab = self.tabs[tab_index] if 0 <= tab_index < len(self.tabs) else None
            page_index = self.tab_to_index.get(tab, tab_index) if tab else tab_index
            self.notebook.set_current_page(page_index)
            dialog.destroy()
        listbox.connect("row-activated", on_row_activated)
        content_area = dialog.get_content_area()
        content_area.append(search_entry)
        content_area.append(listbox)
        dialog.add_button("Close", Gtk.ResponseType.CLOSE)
        dialog.connect("response", lambda dialog, response: dialog.destroy())

        def _on_dialog_destroy(_d):
            timer = search_state.get("timer")
            if timer:
                GLib.source_remove(timer)
                search_state["timer"] = 0
        dialog.connect("destroy", _on_dialog_destroy)
        dialog.present()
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
    def show_tab_context_menu(self, tab, x, y):
        actions = [
            ("Close Tab", lambda: self._close_tab_from_menu(tab)),
            ("Close Other Tabs", lambda: self.close_other_tabs(tab)),
            ("Close Tabs to Right", lambda: self.close_tabs_to_right(tab)),
            ("Duplicate Tab", lambda: self.duplicate_tab(tab)),
            ("Reload Tab", lambda: self.reload_tab(tab)),
        ]
        popover = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        box.set_margin_top(6)
        box.set_margin_bottom(6)
        box.set_margin_start(6)
        box.set_margin_end(6)
        for label, action in actions:
            button = Gtk.Button(label=label, has_frame=False)
            button.set_halign(Gtk.Align.FILL)

            def _on_clicked(_btn, pop=popover, act=action):
                pop.popdown()
                act()

            button.connect("clicked", _on_clicked)
            box.append(button)
        popover.set_child(box)
        anchor = getattr(tab, "label_box", None) or getattr(
            tab, "header_box", None
        )
        if anchor is None:
            return
        popover.set_parent(anchor)
        rect = Gdk.Rectangle()
        rect.x = int(x)
        rect.y = int(y)
        rect.width = 1
        rect.height = 1
        popover.set_pointing_to(rect)
        popover.popup()
    def _close_tab_from_menu(self, tab):
        try:
            tab_index = self.tabs.index(tab)
        except ValueError:
            return
        self.on_tab_close_clicked(None, tab_index)
    def close_other_tabs(self, current_tab):
        try:
            keep_index = self.tabs.index(current_tab)
        except ValueError:
            return
        for tab_index in range(len(self.tabs) - 1, -1, -1):
            if tab_index != keep_index:
                self.on_tab_close_clicked(None, tab_index)
    def close_tabs_to_right(self, current_tab):
        try:
            current_index = self.tabs.index(current_tab)
        except ValueError:
            return
        for tab_index in range(len(self.tabs) - 1, current_index, -1):
            self.on_tab_close_clicked(None, tab_index)
    def duplicate_tab(self, tab):
        url = None
        webview = getattr(tab, 'webview', None)
        if webview is not None:
            try:
                url = webview.get_uri()
            except Exception:
                url = None
        if not url:
            url = getattr(tab, 'url', None)
        if url:
            self.open_url_in_new_tab(url, allow_local=True)
    def reload_tab(self, tab):
        if hasattr(tab, 'webview') and tab.webview:
            tab.webview.reload()
