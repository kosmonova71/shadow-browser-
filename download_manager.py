import os
import threading
from urllib.parse import unquote, urlparse

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("WebKit", "6.0")
from gi.repository import GLib, Gtk, WebKit

from browser_config import log, safe_widget_append
from url_policy import safe_filename, unique_filepath


class DownloadManager:
    def __init__(self, parent_window):
        self.parent_window = parent_window
        self.box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.downloads = {}
        self.lock = threading.Lock()
        self._manual_id = 0
        self.ensure_download_directory()
        self.on_download_start_callback = None
        self.on_download_finish_callback = None

    def add_webview(self, webview):
        webview.connect("download-started", self.on_download_started)

    def on_download_started(self, context, download):
        if self.on_download_start_callback:
            self.on_download_start_callback()
        uri = download.get_request().get_uri()
        if not uri:
            return False
        downloads_dir = GLib.get_user_special_dir(
            GLib.UserDirectory.DIRECTORY_DOWNLOAD
        ) or os.path.expanduser("~/Downloads")
        os.makedirs(downloads_dir, exist_ok=True)
        download_url = unquote(uri.split("?", 1)[0].split("#", 1)[0])
        filename = safe_filename(os.path.basename(download_url) or "download")
        filepath = unique_filepath(downloads_dir, filename)
        hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        label = Gtk.Label(label=f"Downloading {filename}")
        progress = Gtk.ProgressBar()
        with self.lock:
            self.downloads[download] = {
                "hbox": hbox,
                "label": label,
                "progress": progress,
                "filepath": filepath,
                "status": "Downloading",
                "cancelled": False,
                "download": download,
            }
        safe_widget_append(hbox, label)
        safe_widget_append(hbox, progress)
        safe_widget_append(self.box, hbox)
        download.connect("notify::estimated-progress", self.on_progress_changed)
        download.connect("notify::status", self.on_download_status_changed)
        return True

    @staticmethod
    def _display_name(info):
        download = info.get("download")
        if download is not None:
            try:
                destination = download.get_destination()
            except Exception:
                destination = None
            if destination:
                path = unquote(urlparse(destination).path)
                if path:
                    return os.path.basename(path) or info["filepath"]
        return os.path.basename(info["filepath"])

    def on_progress_changed(self, download, param):
        with self.lock:
            info = self.downloads.get(download)
            if info:
                progress = download.get_estimated_progress()
                info["progress"].set_fraction(progress)
                info["progress"].set_text(f"{progress * 100:.1f}%")
                info["label"].set_text(f"Downloading {self._display_name(info)}")

    def on_download_status_changed(self, download, param):
        with self.lock:
            info = self.downloads.get(download)
            if info:
                status = download.get_status()
                if status == WebKit.DownloadStatus.FINISHED:
                    info["status"] = "Finished"
                    info["progress"].set_fraction(1.0)
                    info["progress"].set_text("100%")
                    info["label"].set_text(f"Download finished: {self._display_name(info)}")
                    GLib.timeout_add_seconds(5, lambda: self.cleanup_download(download))
                elif status == WebKit.DownloadStatus.FAILED:
                    info["status"] = "Failed"
                    info["label"].set_text(f"Download failed: {self._display_name(info)}")
                    info["progress"].set_text("Failed")
                    GLib.timeout_add_seconds(5, lambda: self.cleanup_download(download))
                elif status == WebKit.DownloadStatus.CANCELLED:
                    info["status"] = "Cancelled"
                    info["label"].set_text(f"Download cancelled: {self._display_name(info)}")
                    info["progress"].set_text("Cancelled")
                    GLib.timeout_add_seconds(5, lambda: self.cleanup_download(download))

    def add_progress_bar(self, progress_info):
        with self.lock:
            if self.on_download_start_callback:
                self.on_download_start_callback()
            hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            label = Gtk.Label(label=f"Downloading {progress_info['filename']}")
            progress = Gtk.ProgressBar()
            self._manual_id += 1
            key = f"manual-{self._manual_id}"
            progress_info["key"] = key
            self.downloads[key] = {
                "hbox": hbox,
                "label": label,
                "progress": progress,
                "filepath": os.path.join(
                    GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOWNLOAD)
                    or os.path.expanduser("~/Downloads"),
                    progress_info["filename"],
                ),
                "status": "Downloading",
                "cancelled": False,
            }
            safe_widget_append(hbox, label)
            safe_widget_append(hbox, progress)
            safe_widget_append(self.box, hbox)

    @staticmethod
    def _progress_key(progress_info):
        info = progress_info or {}
        return info.get("key") or info.get("filename")

    def update_progress(self, progress_info, progress):
        with self.lock:
            info = self.downloads.get(self._progress_key(progress_info))
            if info:
                info["progress"].set_fraction(progress)
                info["progress"].set_text(f"{progress * 100:.1f}%")
                info["label"].set_text(f"Downloading {progress_info['filename']}")

    def download_finished(self, progress_info):
        with self.lock:
            if self.on_download_finish_callback:
                self.on_download_finish_callback()
            key = self._progress_key(progress_info)
            if key is None:
                return
            info = self.downloads.get(key)
            if info:
                info["status"] = "Finished"
                info["progress"].set_fraction(1.0)
                info["progress"].set_text("100%")
                info["label"].set_text(f"Download finished: {progress_info['filename']}")
                GLib.timeout_add_seconds(
                    5, lambda: self.cleanup_download(key)
                )

    def download_failed(self, progress_info, error_message):
        with self.lock:
            if self.on_download_finish_callback:
                self.on_download_finish_callback()
            key = self._progress_key(progress_info)
            if key is None:
                return
            info = self.downloads.get(key)
            if info:
                info["status"] = "Failed"
                info["label"].set_text(f"Download failed: {error_message}")
                info["progress"].set_text("Failed")
                GLib.timeout_add_seconds(
                    5, lambda: self.cleanup_download(key)
                )

    def cleanup_download(self, download_key):
        with self.lock:
            info = self.downloads.pop(download_key, None)
            if info:
                try:
                    parent = info["hbox"].get_parent()
                    if parent and hasattr(parent, "remove") and info["hbox"].get_parent() == parent:
                        parent.remove(info["hbox"])
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)

    def ensure_download_directory(self):
        downloads_dir = GLib.get_user_special_dir(
            GLib.UserDirectory.DIRECTORY_DOWNLOAD
        ) or os.path.expanduser("~/Downloads")
        os.makedirs(downloads_dir, exist_ok=True)

    def show(self):
        if hasattr(self, "download_area") and self.download_area and self.download_area.get_parent() is not None:
            return
        self.download_area = Gtk.ScrolledWindow()
        self.download_area.set_policy(
            Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC
        )
        self.download_area.set_max_content_height(200)
        self.download_area.set_min_content_height(0)
        self.download_area.set_child(self.box)
        self.download_area.set_vexpand(False)
        self.download_area.set_margin_top(5)
        self.download_area.set_margin_bottom(5)
        parent_window = self.parent_window
        if parent_window is None:
            return
        parent_child = parent_window.get_child()
        if parent_child is not None and hasattr(parent_child, "append"):
            if hasattr(self.download_area, 'get_parent') and self.download_area.get_parent() is not None:
                parent = self.download_area.get_parent()
                if parent and hasattr(parent, "remove"):
                    try:
                        if self.download_area.get_parent() == parent:
                            parent.remove(self.download_area)
                    except Exception:
                        log.debug("Exception suppressed", exc_info=True)
            try:
                parent_child.append(self.download_area)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)

    def clear_all(self):
        for download, info in list(self.downloads.items()):
            if info["status"] in ["Finished", "Failed", "Cancelled"]:
                self.cleanup_download(download)

