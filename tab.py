import time


class Tab:
    def __init__(self, url, webview, scrolled_window=None, favicon=None):
        self.url = url or "about:blank"
        self.webview = webview
        self.scrolled_window = scrolled_window
        self.favicon = favicon
        self.label_box = None
        self.favicon_widget = None
        self.title_label = None
        self.label_widget = None
        self.close_button = None
        self.header_box = None
        self.last_activity = time.time()
        self.pinned = False
        self.muted = False
        self._favicon_fetch_started = False

    def update_activity(self):
        self.last_activity = time.time()

    def __repr__(self):
        return f"<Tab url='{self.url}' pinned={self.pinned} muted={self.muted}>"

