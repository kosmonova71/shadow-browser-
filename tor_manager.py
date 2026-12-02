import os
import re
import shutil
import socket
import subprocess
import threading
import time

import gi
import psutil
from stem import Signal
from stem.control import Controller

gi.require_version("Gtk", "4.0")
gi.require_version("WebKit", "6.0")
from gi.repository import GLib, WebKit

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
        self.process = None
        self.bootstrap_complete = False
        self._lock = threading.RLock()
        self._stop_requested = False
        self._shutdown_requested = False
        self._launch_generation = 0
        # True only when this manager launched or authenticated a Tor
        # instance itself; False for foreign SOCKS5 responders detected
        # on the probe ports, which may not be Tor at all.
        self.started_instance = False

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
        for port in (9050, 9150, 9250, 9251, 9260, 9270, 9280):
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
            self.bootstrap_complete = True
            return True
        for port in (9051, 9151):
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                    self.use_system_tor = True
                    self.is_running_flag = True
                    return True
            except OSError:
                continue
        # Two passes: process_iter with cmdline reads /proc/*/cmdline for
        # every process, which can stall callers on the GTK thread. Fetch
        # names first (cheap) and only inspect processes actually named
        # "tor".
        for proc in psutil.process_iter(['name']):
            try:
                name = (proc.info['name'] or '').lower().split('.')[0]
                if name != 'tor':
                    continue
                cmdline = proc.cmdline() or []
                if any(self.tor_data_dir in arg for arg in cmdline):
                    detected = self.detect_tor_port()
                    if detected:
                        self.tor_port = detected
                    return True
                if any(
                    arg in {"9050", "9051"}
                    or arg.endswith(("=9050", ":9050", "=9051", ":9051"))
                    for arg in cmdline
                ):
                    return True
                try:
                    for conn in proc.net_connections(kind='inet'):
                        if conn.laddr.port in [9050, 9051]:
                            return True
                except (
                    psutil.AccessDenied,
                    psutil.NoSuchProcess,
                    psutil.ZombieProcess,
                ):
                    continue
            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess,
            ):
                continue
        return False

    def stop(self):
        with self._lock:
            self._stop_requested = True
            self._launch_generation += 1
            try:
                if self.controller:
                    self.controller.close()
            except Exception:
                log.debug("Failed to close Tor controller", exc_info=True)
            finally:
                self.controller = None
            process = self.process
            self.process = None
            if process is not None:
                try:
                    process.terminate()
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        process.kill()
                        process.wait(timeout=5)
                    except (ProcessLookupError, subprocess.SubprocessError, OSError):
                        pass
                except (ProcessLookupError, OSError):
                    pass
            self.is_running_flag = False
            self.tor_port = None
            self._external_check_at = 0.0
            self._probe_result = None
            self.bootstrap_complete = False
            self.started_instance = False
            return True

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

    # Navigation decisions call probe_running() several times per policy
    # check; a short memoization collapses those into one SOCKS handshake.
    _PROBE_CACHE_TTL = 0.5

    def probe_running(self):
        """Cheap liveness check for hot paths.

        Unlike ``is_running()`` the fallback path only probes the known
        SOCKS ports — no psutil process scan — so it is safe to call from
        the GTK main thread on every navigation decision. Localhost
        refused connects return immediately. Results are memoized for
        ``_PROBE_CACHE_TTL`` seconds; drop detection is already delayed
        by the verify loop, so sub-second staleness is acceptable.
        """
        now = time.monotonic()
        cached = getattr(self, "_probe_result", None)
        if cached is not None and now - cached[0] < self._PROBE_CACHE_TTL:
            return cached[1]
        result = self._probe_running_uncached()
        self._probe_result = (now, result)
        return result

    def _probe_running_uncached(self):
        try:
            if self.is_running_flag and self.tor_port:
                return self._socks5_available(self.tor_port)
            detected = self.detect_tor_port()
            if detected:
                self.tor_port = detected
                self.is_running_flag = True
                return True
            return False
        except Exception:
            return False

    def is_ready(self):
        if not self.is_running():
            return False
        return bool(self.use_system_tor or self.bootstrap_complete)

    def new_circuit(self):
        """Request a fresh Tor circuit via NEWNYM.

        Returns 0 on success, the number of seconds to wait when Tor
        rate-limits circuit changes, or None when no control connection
        is available.
        """
        controller = self.controller
        temporary = False
        if controller is None:
            for port in (
                self.control_port, 9051, 9151, 9152, 9153,
                9351, 9352, 9353, 9354,
            ):
                if not port:
                    continue
                candidate = self._open_authenticated_controller(port)
                if candidate is None:
                    log.debug("Tor control port %s unavailable", port)
                    continue
                controller = candidate
                temporary = True
                break
        if controller is None:
            return None
        try:
            wait = controller.get_newnym_wait()
            if wait > 0:
                return wait
            controller.signal(Signal.NEWNYM)
            return 0
        except Exception:
            log.debug("NEWNYM signal failed", exc_info=True)
            return None
        finally:
            if temporary:
                try:
                    controller.close()
                except Exception:
                    log.debug("Failed to close temporary Tor controller", exc_info=True)

    def start(self):
        if self._shutdown_requested:
            return False
        with self._lock:
            self._stop_requested = False
        if self.is_running():
            return True
        if not shutil.which("tor"):
            return False
        with self._lock:
            process = self.process
            self.process = None
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                    process.wait(timeout=5)
                except (ProcessLookupError, subprocess.SubprocessError, OSError):
                    pass
            except (ProcessLookupError, OSError):
                pass
        if self._is_tor_already_running():
            self.use_system_tor = True
            self.is_running_flag = True
            return True
        if not self.is_running_flag:
            if self._start_new_tor_instance():
                return True
            return self._launch_tor_process()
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
        # probe_running() only does SOCKS handshakes; is_running() falls
        # back to a psutil process scan that can stall the GTK thread.
        if not self.probe_running():
            return False
        if not self.tor_port:
            self.tor_port = self.detect_tor_port()
            if not self.tor_port:
                return False
        session = self._get_network_session(webview)
        if session is None:
            return False
        proxy_uri = f"socks5://127.0.0.1:{self.tor_port}"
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

    def _control_cookie_path(self):
        return os.path.join(
            self.tor_data_dir, "data", "control_auth_cookie"
        )

    def _open_authenticated_controller(self, port):
        """Return an authenticated Controller for ``port``, or None.

        Instances launched by this manager use CookieAuthentication with
        the cookie inside our custom DataDirectory, which stem's default
        ``authenticate()`` does not find. Try the default lookup first
        (covers no-auth and system-Tor cookie paths), then our own cookie.
        """
        cookie_path = self._control_cookie_path()
        if os.path.exists(cookie_path):
            # Instances launched by this manager always use
            # CookieAuthentication. When our cookie exists, require it:
            # an unauthenticated local responder must not be adoptable
            # as a controller (it could feed a spoofed version string
            # and a chosen SocksPort).
            attempts = [cookie_path]
        else:
            attempts = [None]
        for cookie in attempts:
            controller = None
            try:
                controller = Controller.from_port(port=port)
                if cookie is None:
                    controller.authenticate()
                else:
                    controller.authenticate(cookie_path=cookie)
                return controller
            except Exception:
                log.debug(
                    "Tor control port %s auth attempt failed",
                    port, exc_info=True,
                )
                if controller is not None:
                    try:
                        controller.close()
                    except Exception:
                        log.debug("Failed to close Tor controller", exc_info=True)
        return None

    def _start_new_tor_instance(self):
        for control_port in (9051, 9151, 9152, 9153):
            controller = self._open_authenticated_controller(control_port)
            if controller is None:
                continue
            try:
                # An unauthenticated control port proves nothing: any local
                # process can answer the handshake. Require a plausible Tor
                # version string ("Tor 0.4.x" or a bare dotted version)
                # before trusting the instance.
                try:
                    version = (
                        controller.get_info("version") or ""
                    ).strip().lower()
                except Exception:
                    version = ""
                if not (
                    version.startswith("tor")
                    or re.match(r"^\d+\.\d+", version)
                ):
                    log.debug(
                        "Control port %s did not report a Tor version",
                        control_port,
                    )
                    controller.close()
                    continue
                self.controller = controller
                self.control_port = control_port
                self.is_running_flag = True
                self.bootstrap_complete = False
                try:
                    phase = controller.get_info("status/bootstrap-phase") or ""
                    self.bootstrap_complete = phase.startswith("100%")
                except Exception:
                    self.bootstrap_complete = False
                try:
                    socks_ports = controller.get_conf("SocksPort", multiple=True)
                    socks_entry = socks_ports[0] if socks_ports else ""
                    # Only trust loopback SOCKS addresses; a hostile
                    # controller must not be able to redirect browser
                    # traffic to a remote proxy.
                    host_part = (
                        socks_entry.rsplit(":", 1)[0]
                        if ":" in socks_entry
                        else ""
                    )
                    if host_part and host_part not in (
                        "127.0.0.1", "localhost", "::1"
                    ):
                        raise ValueError("non-loopback SocksPort")
                    self.tor_port = int(socks_entry.rsplit(":", 1)[-1])
                except Exception:
                    self.tor_port = 9050
                self.started_instance = True
                return True
            except Exception:
                try:
                    controller.close()
                except Exception:
                    log.debug("Failed to close Tor controller", exc_info=True)
                if self.controller is controller:
                    self.controller = None
                log.debug("Tor control port %s unavailable", control_port, exc_info=True)
                continue
        self._external_check_at = 0.0
        if self._is_tor_already_running():
            self.tor_port = self.tor_port or 9050
            self.control_port = self.control_port or 9051
            return True
        return False

    @staticmethod
    def _port_in_use(port, timeout=0.5):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=timeout):
                return True
        except OSError:
            return False

    def _launch_tor_process(self):
        tor_bin = shutil.which("tor")
        if not tor_bin or self._stop_requested:
            return False
        socks_port = None
        control_port = None
        for port in (9250, 9251, 9260, 9270, 9280):
            if not self._port_in_use(port):
                socks_port = port
                break
        for port in (9351, 9352, 9353, 9354):
            if not self._port_in_use(port):
                control_port = port
                break
        if socks_port is None or control_port is None:
            return False
        try:
            os.makedirs(self.tor_data_dir, mode=0o700, exist_ok=True)
            os.chmod(self.tor_data_dir, 0o700)
            data_dir = os.path.join(self.tor_data_dir, "data")
            os.makedirs(data_dir, mode=0o700, exist_ok=True)
            os.chmod(data_dir, 0o700)
            torrc_path = os.path.join(self.tor_data_dir, "torrc")
            with open(torrc_path, "w", encoding="utf-8") as f:
                f.write("\n".join([
                    f"SocksPort 127.0.0.1:{socks_port}",
                    f"ControlPort 127.0.0.1:{control_port}",
                    "CookieAuthentication 1",
                    f"DataDirectory {data_dir}",
                    "ClientOnly 1",
                    "AvoidDiskWrites 1",
                    "SafeLogging 1",
                    "Log notice stdout",
                    "",
                ]))
            os.chmod(torrc_path, 0o600)
        except OSError:
            log.debug("Failed to write torrc", exc_info=True)
            return False
        try:
            process = subprocess.Popen(
                [tor_bin, "-f", torrc_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
        except OSError:
            log.debug("Failed to launch tor process", exc_info=True)
            return False
        with self._lock:
            if self._stop_requested:
                try:
                    process.terminate()
                    process.wait(timeout=5)
                except (subprocess.TimeoutExpired, ProcessLookupError, OSError):
                    try:
                        process.kill()
                        process.wait(timeout=5)
                    except (ProcessLookupError, subprocess.SubprocessError, OSError):
                        pass
                return False
            self.process = process
            self.tor_port = socks_port
            self.control_port = control_port
        threading.Thread(
            target=self._tor_output_reader,
            args=(process,),
            daemon=True,
            name="tor-log",
        ).start()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            with self._lock:
                stopped = self._stop_requested
                current = self.process
            if stopped:
                return False
            if current is None:
                return False
            if current.poll() is not None:
                log.debug("Tor process exited during startup")
                return False
            if self._socks5_available(socks_port, timeout=0.5):
                with self._lock:
                    if self._stop_requested or self.process is not current:
                        return False
                    self.is_running_flag = True
                    self.use_system_tor = False
                    self.started_instance = True
                    self.bootstrap_complete = False
                return True
            time.sleep(0.5)
        with self._lock:
            current = self.process
            if current is not None and current.poll() is None:
                try:
                    current.terminate()
                    current.wait(timeout=5)
                except (subprocess.TimeoutExpired, ProcessLookupError, OSError):
                    try:
                        current.kill()
                        current.wait(timeout=5)
                    except (ProcessLookupError, subprocess.SubprocessError, OSError):
                        pass
                self.process = None
        return False

    def _tor_output_reader(self, process):
        try:
            for line in process.stdout:
                self._print_bootstrap_lines(line)
        except Exception:
            log.debug("Tor output reader failed", exc_info=True)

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
                    if self.bootstrap_status['progress'] >= 100:
                        self.bootstrap_complete = True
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
            # AUDIT: self.status_bar and self.show_error_message are never
            # assigned on TorManager anywhere in the codebase, so the
            # bootstrap progress UI and warning dialogs below are dead
            # code — warnings parsed from tor's log are silently dropped.
            # Either wire these up (e.g. tor_manager.status_bar = ...) or
            # remove the dead path.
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
        GLib.idle_add(update_ui)

