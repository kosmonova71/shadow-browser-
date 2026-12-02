"""Download callbacks, the downloads dialog, and safe fetching.

Methods in this module are mixed into ``ShadowBrowser`` (see
``shadowbrowser.py``); they share its instance state via ``self``.
"""
import os
import re
import subprocess
import threading
import time
import urllib.parse
from urllib.parse import unquote, urlparse

import requests

from browser_common import (
    GLib,
    Gtk,
    Pango,
)
from browser_config import (
    _get_extension_from_content_type,
    _get_filename_from_download_url,
    log,
)
from download_manager import confirm_download_dialog
from url_policy import (
    FILEPATH_LOCK,
    _hostname_resolves_to_private,
    is_safe_http_url,
    safe_filename,
    unique_filepath,
)

# Manual downloads are user-consented but still bounded so a hostile
# server cannot fill the disk with a single accepted prompt.
MAX_MANUAL_DOWNLOAD_BYTES = 2 * 1024 ** 3


class DownloadsMixin:
    def _update_activity_spinner(self):
        try:
            if not self.download_spinner:
                return
            active = (
                self.active_downloads > 0
                or bool(getattr(self, "_loading_webviews", None))
            )
            if active == getattr(self, "_spinner_active", False):
                return
            self._spinner_active = active
            GLib.idle_add(self._set_spinner_active, active)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)

    def _set_spinner_active(self, active):
        try:
            if active:
                self.download_spinner.start()
                self.download_spinner.set_visible(True)
            else:
                self.download_spinner.stop()
                self.download_spinner.set_visible(False)
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def on_download_start(self):
        try:
            if getattr(self, "_shutting_down", False) or not self.download_spinner:
                return
            self.active_downloads += 1
            self._update_activity_spinner()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def on_download_finish(self):
        try:
            if getattr(self, "_shutting_down", False) or not self.download_spinner:
                return
            if self.active_downloads > 0:
                self.active_downloads -= 1
            self._update_activity_spinner()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def _open_downloads_folder(self):
        downloads_dir = GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOWNLOAD)
        if not downloads_dir:
            downloads_dir = os.path.expanduser("~/Downloads")
        try:
            subprocess.Popen(["xdg-open", downloads_dir])
        except OSError:
            log.debug("Failed to open downloads directory", exc_info=True)
    def on_downloads_clicked(self, button=None):
        self._show_downloads_dialog()
    def _show_downloads_dialog(self):
        dialog = getattr(self, "downloads_dialog", None)
        if dialog is not None:
            try:
                dialog.present()
                self._refresh_downloads_dialog()
                return
            except Exception:
                self.downloads_dialog = None
        dialog = Gtk.Dialog(
            title="Downloads",
            transient_for=self.window,
            modal=False,
            destroy_with_parent=True,
        )
        dialog.set_default_size(560, 420)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        content.set_margin_top(10)
        content.set_margin_bottom(10)
        content.set_margin_start(10)
        content.set_margin_end(10)
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        header.set_halign(Gtk.Align.END)
        open_folder_button = Gtk.Button(label="Open Downloads Folder")
        open_folder_button.connect(
            "clicked", lambda _b: self._open_downloads_folder()
        )
        header.append(open_folder_button)
        clear_button = Gtk.Button(label="Clear Finished")
        clear_button.set_tooltip_text("Remove completed, failed and cancelled downloads from the list")
        clear_button.connect("clicked", lambda _b: self._clear_finished_downloads())
        header.append(clear_button)
        content.append(header)
        overlay = Gtk.Overlay()
        overlay.set_vexpand(True)
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_size_request(-1, 300)
        self._downloads_list_box = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL, spacing=6
        )
        scroller.set_child(self._downloads_list_box)
        overlay.set_child(scroller)
        self._downloads_empty_label = Gtk.Label(
            label="No downloads", halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER
        )
        self._downloads_empty_label.add_css_class("dim-label")
        overlay.add_overlay(self._downloads_empty_label)
        content.append(overlay)
        dialog.set_child(content)
        dialog.connect("destroy", self._on_downloads_dialog_destroyed)
        self.downloads_dialog = dialog
        self._refresh_downloads_dialog()
        if getattr(self, "_downloads_tick_id", None) is None:
            self._downloads_tick_id = GLib.timeout_add_seconds(
                1, self._on_downloads_dialog_tick
            )
        dialog.present()
    def _on_downloads_dialog_destroyed(self, dialog):
        if getattr(self, "downloads_dialog", None) is dialog:
            self.downloads_dialog = None
        tick_id = getattr(self, "_downloads_tick_id", None)
        if tick_id is not None:
            try:
                GLib.source_remove(tick_id)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            self._downloads_tick_id = None
        self._downloads_list_box = None
        self._downloads_empty_label = None
        self._downloads_signature = None
    def _on_downloads_dialog_tick(self):
        if getattr(self, "downloads_dialog", None) is None:
            self._downloads_tick_id = None
            return False
        self._refresh_downloads_dialog()
        return True
    def _refresh_downloads_dialog(self):
        list_box = getattr(self, "_downloads_list_box", None)
        if list_box is None:
            return
        items = []
        download_manager = getattr(self, "download_manager", None)
        if download_manager is not None:
            try:
                items = download_manager.snapshot_downloads()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        signature = tuple(
            (
                item.get("key"),
                item.get("status"),
                item.get("active"),
                item.get("filename"),
                item.get("filepath"),
                round(item.get("progress") or 0.0, 2),
            )
            for item in items
        )
        if signature == getattr(self, "_downloads_signature", None):
            return
        self._downloads_signature = signature
        child = list_box.get_first_child()
        while child is not None:
            next_child = child.get_next_sibling()
            try:
                child.unparent()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
            child = next_child
        empty_label = getattr(self, "_downloads_empty_label", None)
        if empty_label is not None:
            empty_label.set_visible(not items)
        for item in items:
            try:
                list_box.append(self._build_download_row(item))
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
    @staticmethod
    def _download_status_text(item):
        status = item.get("status")
        if status == "Downloading":
            percent = round((item.get("progress") or 0.0) * 100)
            return f"{percent}%"
        return {
            "Finished": "Completed",
            "Failed": "Failed",
            "Cancelled": "Cancelled",
        }.get(status, status or "")
    def _build_download_row(self, item):
        row = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        text_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        text_box.set_hexpand(True)
        name_label = Gtk.Label(
            label=item.get("filename") or "download",
            halign=Gtk.Align.START,
            ellipsize=Pango.EllipsizeMode.END,
            xalign=0.0,
        )
        filepath = item.get("filepath")
        if filepath:
            name_label.set_tooltip_text(filepath)
        text_box.append(name_label)
        status_label = Gtk.Label(
            label=self._download_status_text(item),
            halign=Gtk.Align.START,
            xalign=0.0,
        )
        status_label.add_css_class("dim-label")
        text_box.append(status_label)
        top.append(text_box)
        buttons_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        buttons_box.set_valign(Gtk.Align.CENTER)
        key = item.get("key")
        active = bool(item.get("active"))
        if active:
            cancel_button = Gtk.Button(label="Cancel")
            cancel_button.add_css_class("flat")
            cancel_button.set_tooltip_text("Cancel download")
            cancel_button.connect(
                "clicked", lambda _b, k=key: self._cancel_download(k)
            )
            buttons_box.append(cancel_button)
        else:
            if item.get("status") == "Finished" and filepath:
                open_button = Gtk.Button(label="Open")
                open_button.set_tooltip_text("Open downloaded file")
                open_button.connect(
                    "clicked", lambda _b, p=filepath: self._open_download_file(p)
                )
                buttons_box.append(open_button)
                reveal_button = Gtk.Button(label="Folder")
                reveal_button.set_tooltip_text("Show containing folder")
                reveal_button.connect(
                    "clicked", lambda _b, p=filepath: self._reveal_download_file(p)
                )
                buttons_box.append(reveal_button)
            remove_button = Gtk.Button(label="Remove")
            remove_button.add_css_class("flat")
            remove_button.set_tooltip_text("Remove from list")
            remove_button.connect(
                "clicked", lambda _b, k=key: self._remove_download_row(k)
            )
            buttons_box.append(remove_button)
        top.append(buttons_box)
        row.append(top)
        if active or item.get("status") == "Finished":
            progress = Gtk.ProgressBar()
            progress.set_hexpand(True)
            fraction = item.get("progress") or 0.0
            if item.get("status") == "Finished":
                fraction = 1.0
            progress.set_fraction(fraction)
            if active:
                progress.set_text(f"{round(fraction * 100)}%")
            row.append(progress)
        return row
    def _cancel_download(self, key):
        download_manager = getattr(self, "download_manager", None)
        if download_manager is not None:
            try:
                download_manager.cancel_download(key)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        self._refresh_downloads_dialog()
    def _remove_download_row(self, key):
        download_manager = getattr(self, "download_manager", None)
        if download_manager is not None:
            try:
                download_manager.cleanup_download(key)
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        self._refresh_downloads_dialog()
    def _open_download_file(self, filepath):
        if not filepath:
            return
        window = getattr(self, "window", None)
        name = os.path.basename(filepath)
        if window is None:
            return
        dialog = Gtk.MessageDialog(
            transient_for=window,
            modal=False,
            destroy_with_parent=True,
            message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text=f"Open {name}?",
        )
        dialog.format_secondary_text(
            "Downloaded files can contain executable content. "
            "Only open files from sources you trust."
        )
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dialog.add_button("Open", Gtk.ResponseType.ACCEPT)

        def on_response(_dialog, response):
            _dialog.destroy()
            if response != Gtk.ResponseType.ACCEPT:
                return
            try:
                subprocess.Popen(["xdg-open", filepath])
            except OSError:
                log.debug("Failed to open downloaded file", exc_info=True)

        dialog.connect("response", on_response)
        try:
            dialog.present()
        except Exception:
            log.debug("Exception suppressed", exc_info=True)
    def _reveal_download_file(self, filepath):
        directory = os.path.dirname(filepath) if filepath else None
        if not directory:
            return
        try:
            subprocess.Popen(["xdg-open", directory])
        except OSError:
            log.debug("Failed to reveal download", exc_info=True)
    def _clear_finished_downloads(self):
        download_manager = getattr(self, "download_manager", None)
        if download_manager is not None:
            try:
                download_manager.clear_finished()
            except Exception:
                log.debug("Exception suppressed", exc_info=True)
        self._refresh_downloads_dialog()
    def _schedule_download_callback(self, func, *args):
        if getattr(self, "_shutting_down", False):
            return
        GLib.idle_add(func, *args)
    def _is_safe_download_url(self, url):
        if self._tor_fail_closed_blocked():
            return False
        if not is_safe_http_url(url, block_internal=True):
            return False
        if self._tor_or_pending():
            # Traffic is (or will be) proxied through Tor which resolves
            # DNS remotely; a local getaddrinfo would leak the hostname
            # to the resolver.
            return True
        try:
            hostname = urlparse(url).hostname
        except ValueError:
            return False
        return not _hostname_resolves_to_private(hostname)

    def _open_safe_download_stream(self, session, url, max_redirects=5):
        current = url
        for _ in range(max_redirects + 1):
            if not self._is_safe_download_url(current):
                raise ValueError("Unsafe download URL")
            response = session.get(
                current, stream=True, timeout=30, allow_redirects=False
            )
            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("location")
                response.close()
                if not location:
                    raise ValueError("Redirect without location")
                current = urllib.parse.urljoin(current, location)
                continue
            return response
        raise ValueError("Too many redirects")
    def _open_safe_get_stream(self, session, url, *, timeout, headers=None, max_redirects=5):
        current = url
        for _ in range(max_redirects + 1):
            if not self._is_safe_download_url(current):
                return None
            try:
                response = session.get(
                    current,
                    timeout=timeout,
                    headers=headers,
                    stream=True,
                    allow_redirects=False,
                )
            except Exception:
                return None
            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("location")
                response.close()
                if not location:
                    return None
                current = urllib.parse.urljoin(current, location)
                continue
            return response
        return None
    def _confirm_manual_download(self, url, on_accept):
        """Ask the user before starting a programmatic download.

        Called on the GTK main thread from the policy decision handler;
        the actual download only starts if the user accepts.
        """
        try:
            parsed = urlparse(url)
            filename = _get_filename_from_download_url(parsed)
        except Exception:
            filename = "download"
        window = getattr(self, "window", None)
        if window is None:
            return

        confirm_download_dialog(window, filename, on_accept=on_accept)

    def start_manual_download(self, url):
        if not is_safe_http_url(url, block_internal=True):
            return
        self._confirm_manual_download(
            url, lambda: self._launch_manual_download(url)
        )

    def _launch_manual_download(self, url):
        def download_thread():
            progress_info = {}
            part_path = None
            download_manager = getattr(self, "download_manager", None)
            if download_manager is None:
                return
            try:
                parsed_url = urlparse(url)
                session = self._create_http_session()
                with self._open_safe_download_stream(session, url) as response:
                    response.raise_for_status()
                    parsed_url = urlparse(response.url)
                    content_disposition = response.headers.get("content-disposition", "")
                    filename = None
                    if content_disposition:
                        filename_match = re.search(r'filename[^;=]*=([^;\n]*)', content_disposition, flags=re.IGNORECASE)
                        if filename_match:
                            filename = filename_match.group(1).strip('\'" ')
                            filename = safe_filename(unquote(filename))
                    if not filename:
                        filename = _get_filename_from_download_url(parsed_url)
                    base_name, ext = os.path.splitext(filename)
                    if not ext:
                        content_type = response.headers.get('content-type', '')
                        ext = _get_extension_from_content_type(content_type)
                        if ext:
                            filename = f"{base_name}{ext}"
                    downloads_dir = GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOWNLOAD) or os.path.expanduser("~/Downloads")
                    os.makedirs(downloads_dir, exist_ok=True)
                    # FILEPATH_LOCK (shared with DownloadManager's
                    # decide-destination path) serializes destination
                    # selection; the .part + os.replace flow below
                    # ensures readers never see a partial file. Residual
                    # gap: a WebKit download writes its destination
                    # asynchronously after set_destination(), so its
                    # file may not exist yet when a later selection
                    # runs — in this app every WebKit download is
                    # redirected through start_manual_download anyway.
                    with FILEPATH_LOCK:
                        filepath = unique_filepath(downloads_dir, filename)
                        candidate_part = filepath + ".part"
                        fd = os.open(
                            candidate_part,
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                            0o600,
                        )
                        os.close(fd)
                        part_path = candidate_part
                    filename = os.path.basename(filepath)
                    try:
                        total_size = int(response.headers.get("content-length", 0))
                    except (TypeError, ValueError):
                        total_size = 0
                    if total_size > MAX_MANUAL_DOWNLOAD_BYTES:
                        raise ValueError("Download exceeds size limit")
                    progress_info = {
                        "filename": filename,
                        "total_size": total_size,
                        "cancelled": False,
                        "done": False,
                    }
                    with self._manual_download_threads_lock:
                        self._active_manual_downloads.add(progress_info)
                    self._schedule_download_callback(
                        download_manager.add_progress_bar, progress_info
                    )
                    last_progress_update = 0.0
                    last_sent_progress = -1.0
                    with open(part_path, "wb") as f:
                        downloaded = 0
                        for chunk in response.iter_content(chunk_size=65536):
                            if progress_info["cancelled"]:
                                break
                            if chunk:
                                f.write(chunk)
                                downloaded += len(chunk)
                                if downloaded > MAX_MANUAL_DOWNLOAD_BYTES:
                                    raise ValueError(
                                        "Download exceeds size limit"
                                    )
                                progress = downloaded / total_size if total_size > 0 else 0
                                now = time.monotonic()
                                if (
                                    progress - last_sent_progress >= 0.01
                                    or now - last_progress_update >= 0.25
                                ):
                                    last_sent_progress = progress
                                    last_progress_update = now
                                    self._schedule_download_callback(
                                        download_manager.update_progress,
                                        progress_info, progress,
                                    )
                    if progress_info["cancelled"]:
                        progress_info["done"] = True
                        self._schedule_download_callback(
                            download_manager.download_cancelled,
                            progress_info,
                        )
                    else:
                        os.replace(part_path, filepath)
                        part_path = None
                        progress_info["done"] = True
                        self._schedule_download_callback(
                            download_manager.download_finished, progress_info
                        )
            except requests.exceptions.RequestException as e:
                progress_info["done"] = True
                if progress_info.get("filename"):
                    self._schedule_download_callback(
                        download_manager.download_failed,
                        progress_info, f"Download request failed: {e}",
                    )
                else:
                    self._schedule_download_callback(
                        self.show_error_message,
                        f"Download failed: {e}",
                    )
            except Exception as e:
                progress_info["done"] = True
                if progress_info.get("filename"):
                    self._schedule_download_callback(
                        download_manager.download_failed,
                        progress_info, f"Unexpected download error: {e}",
                    )
                else:
                    self._schedule_download_callback(
                        self.show_error_message,
                        f"Download failed: {e}",
                    )
            finally:
                with self._manual_download_threads_lock:
                    self._active_manual_downloads.discard(progress_info)
                if part_path:
                    try:
                        os.unlink(part_path)
                    except OSError:
                        pass
                try:
                    with self._http_session_lock:
                        entry = self._http_sessions.pop(threading.get_ident(), None)
                    if entry is not None:
                        entry[1].close()
                except Exception:
                    log.debug("Exception suppressed", exc_info=True)
                if progress_info and not progress_info.get("done"):
                    download_key = progress_info.get("key") or progress_info.get("filename")
                    if download_key:
                        self._schedule_download_callback(
                            download_manager.cleanup_download, download_key
                        )
        try:
            thread_host = urlparse(url).hostname or "file"
        except (ValueError, AttributeError):
            thread_host = "file"
        def tracked_download():
            try:
                download_thread()
            finally:
                with self._manual_download_threads_lock:
                    self._manual_download_threads.discard(thread)
        thread = threading.Thread(
            target=tracked_download, daemon=True, name=f"download-{thread_host}"
        )
        with self._manual_download_threads_lock:
            self._manual_download_threads.add(thread)
        thread.start()
        return thread.ident
