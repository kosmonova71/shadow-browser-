import logging
import os
import shutil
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
    except (AttributeError, TypeError):
        return False

DOWNLOAD_EXTENSIONS = [
    ".3gp", ".7z", ".aac", ".apk", ".appimage", ".avi", ".bat", ".bin", ".bmp",
    ".bz2", ".c", ".cmd", ".cpp", ".cs", ".deb", ".dmg", ".dll", ".doc", ".docx",
    ".eot", ".exe", ".flac", ".flv", ".gif", ".gz", ".h", ".ico", ".img", ".iso",
    ".jar", ".java", ".jpeg", ".jpg", ".js", ".lua", ".lz", ".lzma", ".m4a", ".mkv",
    ".mov", ".mp3", ".mp4", ".mpg", ".mpeg", ".msi", ".odp", ".ods", ".odt", ".ogg",
    ".otf", ".pdf", ".pkg", ".pl", ".png", ".pps", ".ppt", ".pptx", ".ps1",
    ".py", ".rar", ".rb", ".rpm", ".rtf", ".run", ".sh", ".so", ".svg", ".tar",
    ".tar.bz2", ".tar.gz", ".tbz2", ".tgz", ".tiff", ".ttf", ".txt", ".vhd", ".vmdk",
    ".wav", ".webm", ".webp", ".wma", ".woff", ".woff2", ".wmv", ".xls", ".xlsx", ".zip"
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
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) "
    "Gecko/20100101 Firefox/128.0"
)
HISTORY_LIMIT = 100
GST_AVAILABLE = True
log = logging.getLogger(__name__)
if not logging.getLogger().handlers:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s:%(message)s")


def _migrate_legacy_data_files():
    os.makedirs(DATA_DIR, exist_ok=True)
    legacy_names = [
        "bookmarks.json",
        "history.json",
        "session.json",
        "tabs.json",
        "easylist_cache.txt",
        "easylist_parsed.json",
    ]
    search_dirs = [os.getcwd(), os.path.dirname(os.path.abspath(__file__))]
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
        filename = (
            parsed_url.netloc.split('.')[-2]
            if '.' in parsed_url.netloc
            else 'file'
        )
    query = parse_qs(parsed_url.query)
    if 'download' in query:
        dl_param = query['download'][0]
        if dl_param:
            filename = unquote(dl_param)
    return safe_filename(filename)
