import os
import threading
import time
import weakref
from urllib.parse import unquote, urlparse

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("WebKit", "6.0")
from gi.repository import GLib, Gtk, WebKit

from browser_config import log, safe_widget_append
from url_policy import (
    FILEPATH_LOCK,
    _hostname_resolves_to_private,
    is_safe_http_url,
    safe_filename,
    unique_filepath,
)


def confirm_download_dialog(parent, filename, on_accept, on_cancel=None):
    """Show a Save/Cancel prompt for ``filename``.

    ``on_accept`` runs when the user chooses Save; ``on_cancel`` runs on
    Cancel, on dialog dismissal without an answer, or if the dialog
    cannot be presented. Both callbacks are invoked on the GTK main
    thread.
    """
    dialog = Gtk.MessageDialog(
        transient_for=parent,
        modal=False,
        destroy_with_parent=True,
        message_type=Gtk.MessageType.QUESTION,
        buttons=Gtk.ButtonsType.NONE,
        text=f"Download {filename}?",
    )
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button("Save", Gtk.ResponseType.ACCEPT)

    resolved = {"value": False}

    def on_response(_dialog, response):
        resolved["value"] = True
        _dialog.destroy()
        if response == Gtk.ResponseType.ACCEPT:
            try:
                on_accept()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        elif on_cancel is not None:
            on_cancel()

    def on_destroy(_dialog):
        if not resolved["value"] and on_cancel is not None:
            on_cancel()

    dialog.connect("response", on_response)
    dialog.connect("destroy", on_destroy)
    try:
        dialog.present()
    except Exception:
        log.debug("Exception suppressed", exc_info=True)
        if on_cancel is not None:
            on_cancel()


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
        self._hooked_sessions = weakref.WeakSet()
        self._shutdown = False

    def add_webview(self, webview):
        try:
            session = webview.get_network_session()
        except Exception:
            session = None
        if session is None or session in self._hooked_sessions:
            return
        session.connect("download-started", self.on_download_started)
        self._hooked_sessions.add(session)

    def on_download_started(self, session, download):
        if getattr(self, "_shutdown", False):
            self._cancel_webkit_download(download)
            return True
        try:
            request = download.get_request()
            uri = request.get_uri() if request else None
        except Exception:
            uri = None
        if not uri or not is_safe_http_url(uri, block_internal=True):
            self._cancel_webkit_download(download)
            return True
        external_handler = getattr(self, "external_download_handler", None)
        if external_handler is not None:
            # WebKit follows redirects inside the download without
            # re-running policy checks, so a public URL could 302 to an
            # internal address. Hand off to the app's downloader, which
            # re-validates every redirect hop.
            # AUDIT: every WebKit download is cancelled and re-fetched via
            # requests. URIs that fail is_safe_http_url (blob:, data:,
            # filesystem:) are cancelled with no fallback — blob/data
            # downloads silently do nothing. Also note the re-fetch means
            # the server sees two requests for one download.
            self._cancel_webkit_download(download)
            try:
                external_handler(uri)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            return True
        self._cancel_if_private_host(download, uri)
        downloads_dir = GLib.get_user_special_dir(
            GLib.UserDirectory.DIRECTORY_DOWNLOAD
        ) or os.path.expanduser("~/Downloads")
        os.makedirs(downloads_dir, exist_ok=True)
        download_url = unquote(uri.split("?", 1)[0].split("#", 1)[0])
        filename = safe_filename(os.path.basename(download_url) or "download")

        def on_decide_destination(d, suggested_filename):
            # Return True to claim the signal: since WebKitGTK 2.40 this
            # defers the download until set_destination()/cancel() is
            # called from the dialog response. Returning falsy would let
            # the default handler save straight to ~/Downloads.
            destination_name = safe_filename(suggested_filename or filename)
            self._prompt_download_destination(d, downloads_dir, destination_name)
            return True
        download.connect("decide-destination", on_decide_destination)

        if self.on_download_start_callback:
            self.on_download_start_callback()
        hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        label = Gtk.Label(label=f"Downloading {filename}")
        progress = Gtk.ProgressBar()
        with self.lock:
            self.downloads[download] = {
                "hbox": hbox,
                "label": label,
                "progress": progress,
                "filepath": os.path.join(downloads_dir, filename),
                "status": "Downloading",
                "cancelled": False,
                "fraction": 0.0,
                "download": download,
            }
        safe_widget_append(hbox, label)
        safe_widget_append(hbox, progress)
        cancel_button = Gtk.Button(label="Cancel")
        cancel_button.add_css_class("flat")
        cancel_button.set_tooltip_text("Cancel download")
        cancel_button.connect(
            "clicked",
            lambda _btn, d=download: self._cancel_webkit_download(d),
        )
        safe_widget_append(hbox, cancel_button)
        safe_widget_append(self.box, hbox)
        self._update_area_visibility()
        download.connect("notify::estimated-progress", self.on_progress_changed)
        download.connect("finished", self.on_download_finished_signal)
        download.connect("failed", self.on_download_failed_signal)
        return True

    def _cancel_if_private_host(self, download, uri):
        try:
            hostname = urlparse(uri).hostname
        except ValueError:
            return
        if not hostname:
            return
        provider = getattr(self, "tor_enabled_provider", None)

        def resolve():
            if provider is not None:
                try:
                    if provider():
                        # Tor resolves DNS remotely; a local lookup would
                        # leak the hostname to the system resolver.
                        return
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            try:
                private = _hostname_resolves_to_private(hostname)
            except Exception:
                private = False
            if not private:
                return
            GLib.idle_add(self._cancel_webkit_download, download)

        threading.Thread(
            target=resolve, daemon=True, name="download-dns-check"
        ).start()

    @staticmethod
    def _cancel_webkit_download(download):
        try:
            download.cancel()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def _download_target_still_safe(self, download):
        """Re-validate the download target when the user accepts.

        The async DNS check in ``_cancel_if_private_host`` may still be in
        flight (or its verdict cached) by the time the destination dialog
        is answered; re-check here so a private-host resolution cannot slip
        through between prompt and ``set_destination``.
        """
        try:
            request = download.get_request()
            uri = request.get_uri() if request else None
        except Exception:
            uri = None
        if not uri or not is_safe_http_url(uri, block_internal=True):
            return False
        provider = getattr(self, "tor_enabled_provider", None)
        try:
            via_tor = bool(provider and provider())
        except Exception:
            via_tor = False
        if via_tor:
            # Tor resolves DNS remotely; a local lookup would leak the
            # hostname to the system resolver.
            return True
        try:
            hostname = urlparse(uri).hostname
        except ValueError:
            return False
        if not hostname:
            return False
        try:
            return not _hostname_resolves_to_private(hostname)
        except Exception:
            return False

    def _prompt_download_destination(self, download, downloads_dir, filename):
        """Ask the user where/whether to save; decide-destination stays pending."""
        parent = getattr(self, "parent_window", None)
        def _set_destination():
            with FILEPATH_LOCK:
                download.set_destination(
                    unique_filepath(downloads_dir, filename)
                )

        if parent is None:
            if self._download_target_still_safe(download):
                try:
                    _set_destination()
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            else:
                self._cancel_webkit_download(download)
            return
        def on_accept():
            if not self._download_target_still_safe(download):
                self._cancel_webkit_download(download)
                return
            try:
                _set_destination()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
                self._cancel_webkit_download(download)

        confirm_download_dialog(
            parent,
            filename,
            on_accept=on_accept,
            on_cancel=lambda: self._cancel_webkit_download(download),
        )

    @staticmethod
    def _display_name(info):
        download = info.get("download")
        if download is not None:
            try:
                destination = download.get_destination()
            except Exception:
                destination = None
            if destination:
                name = os.path.basename(unquote(destination))
                if name:
                    return name
        return os.path.basename(info["filepath"])

    def on_progress_changed(self, download, param):
        with self.lock:
            info = self.downloads.get(download)
            if info:
                progress = download.get_estimated_progress()
                info["fraction"] = progress
                info["progress"].set_fraction(progress)
                # estimated-progress notifies fire per network chunk; the
                # text/Pango relayout only needs ~10 Hz.
                now = time.monotonic()
                if now - info.get("_last_progress_text", 0.0) < 0.1:
                    return
                info["_last_progress_text"] = now
                info["progress"].set_text(f"{progress * 100:.1f}%")
                name = info.get("display_name")
                if name is None:
                    name = self._display_name(info)
                    info["display_name"] = name
                    info["label"].set_text(f"Downloading {name}")

    def _finish_webkit_download(self, download, status, error_message=None):
        with self.lock:
            info = self.downloads.get(download)
            if info is None or info.get("status") != "Downloading":
                return
            if self.on_download_finish_callback:
                self.on_download_finish_callback()
            info["status"] = status
            name = info.get("display_name") or self._display_name(info)
            if status == "Finished":
                info["fraction"] = 1.0
                info["progress"].set_fraction(1.0)
                info["progress"].set_text("100%")
                info["label"].set_text(f"Download finished: {name}")
            elif status == "Failed":
                info["progress"].set_text("Failed")
                suffix = f": {error_message}" if error_message else ""
                info["label"].set_text(f"Download failed{suffix}")
            else:
                info["progress"].set_text("Cancelled")
                info["label"].set_text(f"Download cancelled: {name}")

    def on_download_finished_signal(self, download):
        self._finish_webkit_download(download, "Finished")

    def on_download_failed_signal(self, download, error):
        cancelled = False
        try:
            cancelled = error == WebKit.DownloadError.CANCELLED_BY_USER
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        error_message = None
        try:
            error_message = error.value_nick
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
        self._finish_webkit_download(
            download, "Cancelled" if cancelled else "Failed", error_message
        )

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
                "fraction": 0.0,
                "progress_info": progress_info,
            }
            safe_widget_append(hbox, label)
            safe_widget_append(hbox, progress)
            cancel_button = Gtk.Button(label="Cancel")
            cancel_button.add_css_class("flat")
            cancel_button.set_tooltip_text("Cancel download")

            def _cancel(info=progress_info):
                info["cancelled"] = True

            cancel_button.connect("clicked", lambda _btn: _cancel())
            safe_widget_append(hbox, cancel_button)
            safe_widget_append(self.box, hbox)
            self._update_area_visibility()

    @staticmethod
    def _progress_key(progress_info):
        info = progress_info or {}
        return info.get("key") or info.get("filename")

    def update_progress(self, progress_info, progress):
        with self.lock:
            info = self.downloads.get(self._progress_key(progress_info))
            if info:
                info["fraction"] = progress
                info["progress"].set_fraction(progress)
                info["progress"].set_text(f"{progress * 100:.1f}%")
                info["label"].set_text(f"Downloading {progress_info['filename']}")

    def download_finished(self, progress_info):
        with self.lock:
            key = self._progress_key(progress_info)
            if key is None:
                return
            info = self.downloads.get(key)
            if info is None:
                return
            if self.on_download_finish_callback:
                self.on_download_finish_callback()
            info["status"] = "Finished"
            info["fraction"] = 1.0
            info["progress"].set_fraction(1.0)
            info["progress"].set_text("100%")
            info["label"].set_text(f"Download finished: {progress_info['filename']}")

    def download_failed(self, progress_info, error_message):
        with self.lock:
            key = self._progress_key(progress_info)
            if key is None:
                return
            info = self.downloads.get(key)
            if info is None:
                return
            if self.on_download_finish_callback:
                self.on_download_finish_callback()
            info["status"] = "Failed"
            info["label"].set_text(f"Download failed: {error_message}")
            info["progress"].set_text("Failed")

    def download_cancelled(self, progress_info):
        with self.lock:
            key = self._progress_key(progress_info)
            if key is None:
                return
            info = self.downloads.get(key)
            if info is None:
                return
            if self.on_download_finish_callback:
                self.on_download_finish_callback()
            info["status"] = "Cancelled"
            info["label"].set_text(
                f"Download cancelled: {progress_info.get('filename', '')}"
            )
            info["progress"].set_text("Cancelled")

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
        self._update_area_visibility()

    def _update_area_visibility(self):
        area = getattr(self, "download_area", None)
        if area is None:
            return
        try:
            area.set_visible(bool(self.downloads))
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def snapshot_downloads(self):
        with self.lock:
            items = []
            for key, info in self.downloads.items():
                download = info.get("download")
                progress_info = info.get("progress_info") or {}
                status = info.get("status", "Downloading")
                fraction = info.get("fraction", 0.0)
                filepath = info.get("filepath")
                try:
                    if download is not None:
                        try:
                            fraction = download.get_estimated_progress()
                        except Exception:
                            log.debug("Exception suppressed", exc_info=True)
                        try:
                            destination = download.get_destination()
                            if destination:
                                filepath = destination
                        except Exception:
                            log.debug("Exception suppressed", exc_info=True)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
                active = (
                    status == "Downloading"
                    and not progress_info.get("cancelled")
                    and not progress_info.get("done")
                )
                items.append({
                    "key": key,
                    "filename": self._display_name(info),
                    "filepath": filepath,
                    "status": status,
                    "progress": fraction,
                    "active": active,
                })
            return items

    def cancel_download(self, key):
        with self.lock:
            info = self.downloads.get(key)
            if info is None:
                return False
            download = info.get("download")
            progress_info = info.get("progress_info")
            if download is not None:
                try:
                    download.cancel()
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            if progress_info is not None:
                progress_info["cancelled"] = True
                info["cancelled"] = True
            return True

    def clear_finished(self):
        with self.lock:
            keys = [
                key for key, info in self.downloads.items()
                if info.get("status") in ("Finished", "Failed", "Cancelled")
            ]
        for key in keys:
            self.cleanup_download(key)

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
        self._update_area_visibility()

    def clear_all(self):
        with self.lock:
            keys = [
                key for key, info in self.downloads.items()
                if info["status"] in ["Finished", "Failed", "Cancelled"]
            ]
        for key in keys:
            self.cleanup_download(key)
        self._update_area_visibility()

    def shutdown(self):
        """Cancel in-flight downloads and detach all managed widgets."""
        self._shutdown = True
        try:
            with self.lock:
                infos = list(self.downloads.values())
            for info in infos:
                download = info.get("download")
                if download is not None:
                    try:
                        download.cancel()
                    except Exception:
                        log.debug("Exception suppressed", exc_info=True)
            for info in infos:
                hbox = info.get("hbox")
                if hbox is None:
                    continue
                try:
                    parent = hbox.get_parent()
                    if parent is not None:
                        parent.remove(hbox)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
            with self.lock:
                self.downloads.clear()
            for attr in ("download_area", "box"):
                widget = getattr(self, attr, None)
                if widget is None:
                    continue
                try:
                    parent = widget.get_parent()
                    if parent is not None:
                        parent.remove(widget)
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
                setattr(self, attr, None)
            self._update_area_visibility()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

