import os
import time

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GdkPixbuf, Gtk


class Tab:
    def __init__(self, url, webview, scrolled_window=None, favicon=None):
        self.url = url or "about:blank"
        self.webview = webview
        self.scrolled_window = scrolled_window
        self.favicon = favicon
        self.label_box = None
        self.favicon_widget = None
        self.title_label = None
        self.close_button = None
        self.header_box = None
        self.last_activity = time.time()
        self.pinned = False
        self.muted = False

    def update_favicon(self, favicon):
        if not favicon:
            return
        self.favicon = favicon
        if not self.favicon_widget:
            self.favicon_widget = Gtk.Image()
            self.favicon_widget.set_size_request(16, 16)
            if self.label_box:
                self.label_box.prepend(self.favicon_widget)
                self.favicon_widget.set_visible(True)
        if hasattr(favicon, 'get_type') and 'Gdk' in str(favicon.get_type()):
            self.favicon_widget.set_from_paintable(favicon)
        else:
            if isinstance(favicon, GdkPixbuf.Pixbuf):
                self.favicon_widget.set_from_pixbuf(favicon)
            elif isinstance(favicon, str):
                if os.path.exists(favicon):
                    self.favicon_widget.set_from_file(favicon)
            else:
                if hasattr(favicon, 'get_paintable'):
                    self.favicon_widget.set_from_paintable(favicon.get_paintable())
                else:
                    self.favicon_widget.set_from_paintable(favicon)
        self.favicon_widget.set_visible(True)

    def update_activity(self):
        self.last_activity = time.time()

    def __repr__(self):
        return f"<Tab url='{self.url}' pinned={self.pinned} muted={self.muted}>"

