import logging
import os
import shutil
import tempfile
from urllib.parse import parse_qs, unquote

from url_policy import safe_filename


def safe_widget_append(container, widget):
    if not container or not widget:
        return False
    try:
        current_parent = widget.get_parent()
        if current_parent is not None and current_parent != container:
            widget.unparent()
        container.append(widget)
        return True
    except Exception:
        log.debug("Widget append failed", exc_info=True)
        return False


def atomic_write_file(filename, write, prefix=".tmp_", suffix="", mode=None):
    """Atomically replace ``filename`` with content from ``write``.

    ``write`` is a callable receiving a text-mode file object backed by a
    temp file in the same directory; the file is fsynced and
    ``os.replace``d into place so readers never see a partial write.
    """
    dirname = os.path.dirname(filename) or "."
    fd, tmp_path = tempfile.mkstemp(dir=dirname, prefix=prefix, suffix=suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            write(f)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, filename)
        try:
            dir_fd = os.open(
                dirname, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            )
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

# Extensions that should trigger a download instead of in-browser rendering.
# Web-renderable types (html, css, js, json, txt, images, audio/video) are
# intentionally excluded so links to them navigate normally.
DOWNLOAD_EXTENSIONS = [
    ".7z", ".aac", ".apk", ".appimage", ".bat", ".bin", ".bz2", ".c", ".cmd",
    ".cpp", ".cs", ".deb", ".dll", ".dmg", ".doc", ".docx",
    ".eot", ".exe", ".gz", ".h", ".img", ".iso",
    ".jar", ".java", ".lua", ".lz", ".lzma",
    ".msi", ".odp", ".ods", ".odt",
    ".otf", ".pdf", ".pkg", ".pl", ".pps", ".ppt", ".pptx", ".ps1",
    ".py", ".rar", ".rb", ".rpm", ".rtf", ".run", ".sh", ".so",
    ".tar", ".tar.bz2", ".tar.gz", ".tbz2", ".tgz", ".tiff",
    ".ttf", ".vhd", ".vmdk", ".woff", ".woff2", ".xls", ".xlsx", ".zip"
]

DATA_DIR = os.path.join(os.path.expanduser("~"), ".shadowbrowser")
BOOKMARKS_FILE = os.path.join(DATA_DIR, "bookmarks.json")
HISTORY_FILE = os.path.join(DATA_DIR, "history.json")
SESSION_FILE = os.path.join(DATA_DIR, "session.json")
TABS_FILE = os.path.join(DATA_DIR, "tabs.json")
SETTINGS_FILE = os.path.join(
    os.path.expanduser("~"), ".config", "shadowbrowser", "settings.json"
)
FILTER_STORE_DIR = os.path.join(DATA_DIR, "filter-store")
CONTENT_BLOCKER_FILE = os.path.join(DATA_DIR, "content-blocker.json")
CONTENT_BLOCKER_ID = "shadowblocker"
MAX_FILTER_RULES = 150000
log = logging.getLogger(__name__)
if not logging.getLogger().handlers:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")
_FALLBACK_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) "
    "Gecko/20100101 Firefox/128.0"
)


def _detect_user_agent():
    override = os.environ.get("SHADOW_BROWSER_USER_AGENT")
    if override:
        return override
    try:
        import gi
        gi.require_version("WebKit", "6.0")
        from gi.repository import WebKit
        settings = WebKit.Settings()
        ua = settings.get_user_agent()
        if ua:
            return ua
    except Exception:
        log.debug("Could not detect WebKit user agent", exc_info=True)
    return _FALLBACK_USER_AGENT


BROWSER_USER_AGENT = _detect_user_agent()
HISTORY_LIMIT = 100


def _migrate_legacy_data_files():
    os.makedirs(DATA_DIR, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass
    legacy_names = [
        "bookmarks.json",
        "history.json",
        "session.json",
        "tabs.json",
        "easylist_cache.txt",
        "easylist_parsed.json",
    ]
    script_dir = os.path.dirname(os.path.abspath(__file__))
    search_dirs = [script_dir]
    for legacy_name in legacy_names:
        dest = os.path.join(DATA_DIR, legacy_name)
        if os.path.exists(dest):
            continue
        for base in search_dirs:
            src = os.path.join(base, legacy_name)
            if os.path.abspath(src) != os.path.abspath(dest) and os.path.isfile(src):
                try:
                    shutil.move(src, dest)
                except OSError:
                    log.debug("Could not migrate %s", src, exc_info=True)
                break


class ShadowBrowserError(Exception):
    pass


_DOWNLOAD_CONTENT_TYPE_EXTENSIONS = {
    'video/mp4': '.mp4',
    'video/webm': '.webm',
    'video/quicktime': '.mov',
    'video/x-msvideo': '.avi',
    'video/x-matroska': '.mkv',
    'video/3gpp': '.3gp',
    'video/mpeg': '.mpeg',
    'video/ogg': '.ogv',
    'video/x-flv': '.flv',
    'application/x-mpegURL': '.m3u8',
    'application/dash+xml': '.mpd',
    'application/octet-stream': '.bin',
    'application/zip': '.zip',
    'application/x-rar-compressed': '.rar',
    'application/x-7z-compressed': '.7z',
    'application/x-tar': '.tar',
    'application/gzip': '.gz',
    'application/x-bzip2': '.bz2',
    'application/pdf': '.pdf',
    'application/msword': '.doc',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document': '.docx',
    'application/vnd.ms-excel': '.xls',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': '.xlsx',
    'application/vnd.ms-powerpoint': '.ppt',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation': '.pptx',
    'text/plain': '.txt',
    'text/html': '.html',
    'text/css': '.css',
    'text/csv': '.csv',
    'application/json': '.json',
    'application/javascript': '.js',
    'image/jpeg': '.jpg',
    'image/png': '.png',
    'image/gif': '.gif',
    'image/webp': '.webp',
    'image/svg+xml': '.svg',
    'audio/mpeg': '.mp3',
    'audio/wav': '.wav',
    'audio/ogg': '.ogg',
    'audio/webm': '.weba',
}


def _get_extension_from_content_type(content_type):
    content_type = (content_type or '').split(';')[0].lower()
    return _DOWNLOAD_CONTENT_TYPE_EXTENSIONS.get(content_type, '')


def _get_filename_from_download_url(parsed_url):
    path = unquote(parsed_url.path)
    filename = os.path.basename(path)
    if not filename and parsed_url.path.endswith('/'):
        hostname = parsed_url.hostname or ""
        labels = [label for label in hostname.split('.') if label]
        filename = labels[-2] if len(labels) >= 2 else 'file'
    query = parse_qs(parsed_url.query)
    if 'download' in query:
        dl_param = query['download'][0]
        if dl_param:
            filename = unquote(dl_param)
    return safe_filename(filename)
