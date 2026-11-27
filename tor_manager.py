import os
import shutil
import socket
import subprocess
import time

import gi
import psutil
from stem.control import Controller

gi.require_version("Gtk", "4.0")
gi.require_version("WebKit", "6.0")
from gi.repository import GLib, Gtk, WebKit

from browser_config import log


class TorManager:
    def __init__(self, tor_port=None, control_port=9051):
        self.tor_port = tor_port or self.detect_tor_port()
        self.control_port = control_port
        self.controller = None
        self.is_running_flag = False
        self.tor_data_dir = os.path.join(os.path.expanduser('~'), '.tor', 'shadow-browser')
        self.torrc_path = os.path.join(self.tor_data_dir, 'torrc')
        self.password = None
        self.use_bridges = False
        self.proxy_settings = None
        self.use_system_tor = True
        self.network_session = None
        self._external_check_at = 0.0

    @staticmethod
    def _socks5_available(port, timeout=1.0):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
                sock.sendall(b"\x05\x01\x00")
                return sock.recv(2) == b"\x05\x00"
        except OSError:
            return False

    @staticmethod
    def detect_tor_port():
        for port in (9050, 9150):
            if TorManager._socks5_available(port, timeout=0.5):
                return port
        return None

    def _is_tor_already_running(self):
        now = time.monotonic()
        if now - self._external_check_at < 2.0:
            return False
        self._external_check_at = now
        detected_port = self.detect_tor_port()
        if detected_port:
            self.tor_port = detected_port
            self.use_system_tor = True
            self.is_running_flag = True
            return True
        for port in (9050, 9150):
            if self._socks5_available(port, timeout=0.5):
                self.tor_port = port
                self.use_system_tor = True
                self.is_running_flag = True
                return True
        for port in (9051, 9151):
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                    self.use_system_tor = True
                    self.is_running_flag = True
                    return True
            except OSError:
                continue
        for proc in psutil.process_iter(['name', 'cmdline', 'pid']):
            try:
                if proc.info['name'] and 'tor' in proc.info['name'].lower():
                    cmdline = proc.info['cmdline'] or []
                    if any(self.tor_data_dir in arg for arg in cmdline):
                        return True
                    if any('9050' in arg or '9051' in arg for arg in cmdline):
                        return True
                    try:
                        for conn in proc.net_connections(kind='inet'):
                            if conn.laddr.port in [9050, 9051]:
                                return True
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        continue
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return False

    def stop(self):
        try:
            if self.controller:
                self.controller.close()
                self.controller = None
            if hasattr(self, 'process') and self.process:
                try:
                    self.process.terminate()
                    self.process.wait(timeout=5)
                except (subprocess.TimeoutExpired, ProcessLookupError):
                    try:
                        self.process.kill()
                    except (ProcessLookupError, subprocess.SubprocessError):
                        self.process = None
            self.is_running_flag = False
            self.tor_port = None
            self._external_check_at = 0.0
            return True
        except Exception:
            return False

    def is_running(self):
        if self.is_running_flag:
            try:
                if self._socks5_available(self.tor_port or 9050):
                    return True
                self.is_running_flag = False
            except Exception:
                self.is_running_flag = False
        if self._is_tor_already_running():
            self.is_running_flag = True
            return True
        return False

    def start(self):
        if self.is_running():
            return True
        if not shutil.which("tor"):
            return False
        if hasattr(self, 'process') and self.process:
            try:
                self.process.terminate()
                self.process.wait(timeout=5)
            except (subprocess.TimeoutExpired, ProcessLookupError):
                try:
                    self.process.kill()
                except (ProcessLookupError, subprocess.SubprocessError):
                        self.process = None
        if self._is_tor_already_running():
            self.use_system_tor = True
            self.is_running_flag = True
            return True
        if not self.is_running_flag:
            return self._start_new_tor_instance()
        return False

    @staticmethod
    def _get_network_session(webview):
        if isinstance(webview, WebKit.NetworkSession):
            return webview
        session = None
        if webview is not None:
            getter = getattr(webview, "get_network_session", None)
            if callable(getter):
                try:
                    session = getter()
                except Exception:
                    session = None
            if session is None:
                try:
                    session = webview.get_property("network-session")
                except Exception:
                    session = None
        if session is None:
            session = WebKit.NetworkSession.get_default()
        return session

    def setup_proxy(self, webview):
        if not self.is_running() and not self.start():
            return False
        if not self.tor_port:
            self.tor_port = self.detect_tor_port()
            if not self.tor_port:
                return False
        session = self._get_network_session(webview)
        if session is None:
            return False
        proxy_uri = f"socks5h://127.0.0.1:{self.tor_port}"
        schemes = ["http", "https", "ftp", "ws", "wss"]
        try:
            proxy_settings = WebKit.NetworkProxySettings()
            for scheme in schemes:
                proxy_settings.add_proxy_for_scheme(scheme, proxy_uri)
            session.set_proxy_settings(
                WebKit.NetworkProxyMode.CUSTOM,
                proxy_settings
            )
            return True
        except (TypeError, GLib.Error, AttributeError):
            log.debug("Failed to configure WebKit proxy settings", exc_info=True)
            return False

    def _start_new_tor_instance(self):
        for control_port in (9051, 9151, 9152, 9153):
            try:
                controller = Controller.from_port(port=control_port)
                try:
                    controller.authenticate()
                except Exception:
                    try:
                        controller.authenticate(password="shadow-browser")
                    except Exception:
                        controller.close()
                        continue
                self.controller = controller
                self.control_port = control_port
                self.is_running_flag = True
                try:
                    socks_ports = controller.get_conf("SocksPort", multiple=True)
                    if socks_ports:
                        self.tor_port = int(socks_ports[0].split(":")[0])
                    else:
                        self.tor_port = 9050
                except Exception:
                    self.tor_port = 9050
                return True
            except Exception:
                log.debug("Tor control port %s unavailable", control_port, exc_info=True)
                continue
        self._external_check_at = 0.0
        if self._is_tor_already_running():
            self.tor_port = self.tor_port or 9050
            self.control_port = self.control_port or 9051
            return True
        return False

    def _print_bootstrap_lines(self, line=None):
        if not hasattr(self, 'bootstrap_status'):
            self.bootstrap_status = {
                'progress': 0,
                'tag': None,
                'summary': 'Starting Tor...',
                'warning': None,
                'last_update': 0
            }
        current_time = time.time()
        if line:
            line = line.strip()
            if not line:
                return
            if 'Bootstrapped' in line and '%' in line:
                try:
                    progress = int(line.split('%')[0].split()[-1])
                    self.bootstrap_status['progress'] = min(100, max(0, progress))
                    if '[' in line and ']' in line:
                        tag_start = line.find('[') + 1
                        tag_end = line.find(']')
                        if tag_start < tag_end:
                            self.bootstrap_status['tag'] = line[tag_start:tag_end].lower()
                    if ':' in line:
                        summary = line.split(':', 1)[1].strip()
                        self.bootstrap_status['summary'] = summary
                except (ValueError, IndexError):
                    self.bootstrap_status['summary'] = line
            elif any(w in line.lower() for w in ['warn', 'error', 'failed']):
                self.bootstrap_status['warning'] = line
        if current_time - self.bootstrap_status['last_update'] < 1.0 and line is not None:
            return
        self.bootstrap_status['last_update'] = current_time

        def update_ui():
            if not hasattr(self, 'status_bar'):
                return
            status_text = f"Tor: {self.bootstrap_status['summary']}"
            if self.bootstrap_status['progress'] > 0:
                status_text = f"[{self.bootstrap_status['progress']}%] {status_text}"
            self.status_bar.push(0, status_text)
            if self.bootstrap_status.get('warning'):
                show_error = getattr(self, 'show_error_message', None)
                if callable(show_error):
                    try:
                        show_error(self.bootstrap_status['warning'])
                    except TypeError:
                        show_error(
                            self.bootstrap_status['warning'],
                            title="Tor Warning"
                        )
                self.bootstrap_status['warning'] = None
        if Gtk.main_level() > 0:
            GLib.idle_add(update_ui)
        else:
            update_ui()

