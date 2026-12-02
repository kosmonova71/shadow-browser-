# Shadow Browser

A privacy-focused web browser built with Python, GTK4, and WebKitGTK.
Experimental Browser not recommended for daily use.

## Features

### Privacy & Security
- **Advanced Ad-Blocking**: Multiple filter lists (EasyList, EasyPrivacy, Fanboy Annoyance, Fanboy Social, Peter Lowe)
- **Social Tracker Blocking**: Blocks trackers from Facebook, Twitter/X, Instagram, LinkedIn, Google Analytics, and more
- **Anti-Fingerprinting**: Do-Not-Track, biometric API blocking, and randomized geolocation masking
- **Adware & Malware Removal**: Injects scripts to remove malicious links and adware
- **Biometric Protection**: Disables biometric authentication APIs (WebAuthn public-key flows)
- **Cross-Origin Frame Blocking**: Optional blocking of cross-origin iframes
- **URL Policy Enforcement**: Blocks non-http(s) schemes, credential-bearing URLs,
  internal/private network targets (including DNS-resolved private IPs), and
  oversized URLs
- **Fail-Closed Tor Mode**: Optional setting that blocks all web and download
  traffic unless Tor is verified, instead of falling back to clearnet

### Browsing Features
- **Modern GTK4 Interface**: Clean, native GTK4 user interface
- **Tabbed Browsing**: Multiple tabs with favicon support and tab management
- **Incognito Mode**: Ephemeral browsing with no history or session persistence
- **Tor Integration**: Optional Tor network support for anonymous browsing
- **Download Manager**: Progress tracking and organized downloads
- **Bookmarks & History**: Persistent bookmarks and browsing history
- **Session Persistence**: Save and restore tabs and session state
- **Search Engine Support**: Configurable default search engine
- **Home Page Configuration**: Customizable start page
- **Zoom Controls**: Adjustable zoom levels
- **Screenshot Capability**: Capture web page screenshots
- **Tab Search**: Quickly find and switch between tabs (Ctrl+F)
- **Tab Context Menus**: Close others/right, duplicate, reload (right-click a tab)
- **Popup Window Handling**: window.open()/target=_blank open as related tabs
- **Context Menu Integration**: Right-click context menus (Inspect Element when
  developer extras are enabled)
- **Local File Opening**: Open local files via command line or file manager
  (single-use `file://` navigation)
- **Masked Location**: Random city-based geolocation spoofing with a "New
  Masked Location" button in Settings

### Media & Hardware
- **Hardware Acceleration**: VAAPI support for video playback
- **GStreamer Integration**: Hardware-accelerated media playback
- **WebRTC Support**: WebRTC with hardware acceleration when Tor is disabled
- **Media Streaming**: Support for various media formats (MP4, WebM, HLS, DASH)

## Requirements

### System Dependencies
- Python 3.10+
- GTK4
- WebKitGTK 6.0
- GStreamer 1.0
- GStreamer plugins (good, bad, ugly)
- Tor (optional, for Tor support)

### Python Dependencies
- PyGObject >= 3.42.0
- stem >= 1.8.0 (for Tor support)
- requests >= 2.31.0
- urllib3 >= 2.0.0
- PySocks >= 1.7.1 (for Tor proxy)
- psutil >= 5.9.0

## Installation

### Ubuntu/Debian
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo apt-get install python3-gi python3-gi-cairo gir1.2-gtk-4.0 gir1.2-webkit-6.0 gir1.2-gstreamer-1.0
python shadowbrowser.py
```

### Fedora/RHEL/CentOS
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo dnf install python3-gobject python3-cairo gtk4 webkitgtk-6.0 gstreamer1 gstreamer1-plugins-good gstreamer1-plugins-bad-free gstreamer1-plugins-ugly-free
python shadowbrowser.py
```

### Arch Linux
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo pacman -S python-gobject gtk4 webkitgtk-6.0 gstreamer gst-plugins-good
python shadowbrowser.py
```

### openSUSE
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo zypper install python3-gobject python3-cairo gtk4 webkitgtk6 gstreamer gstreamer-plugins-good
python shadowbrowser.py
```

### macOS
```bash
# Install Homebrew if not already installed
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install dependencies
brew install python@3.11 gtk4 webkitgtk-6.0 gstreamer gst-plugins-good

# Clone and run
git clone <repository-url>
cd shadowbrowser
pip3 install -r requirements.txt
python3 shadowbrowser.py
```

### Windows
```bash
# Install MSYS2 from https://www.msys2.org/

# In MSYS2 terminal:
pacman -Syu
pacman -S mingw-w64-x86_64-python3 mingw-w64-x86_64-gtk4 mingw-w64-x86_64-webkitgtk-6.0 mingw-w64-x86_64-gstreamer mingw-w64-x86_64-gst-plugins-good

# Clone and run:
git clone <repository-url>
cd shadowbrowser
python -m pip install -r requirements.txt
python shadowbrowser.py
```

### Solus
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo eopkg install python3-gobject python3-cairo gtk4 webkitgtk-6.0 gstreamer gstreamer-plugins-good
python shadowbrowser.py
```

### Void Linux
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo xbps-install -S python3-gobject python3-cairo gtk4 webkitgtk-6.0 gstreamer1 gst-plugins-good1
python shadowbrowser.py
```

### Alpine Linux
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo apk add py3-gobject3 py3-cairo gtk4 webkitgtk-6.0 gstreamer gst-plugins-good
python shadowbrowser.py
```

## Configuration

Settings are stored in `~/.config/shadowbrowser/settings.json`. The following options are available:

### Privacy Settings
- **Enable AdBlocker**: Toggle ad-blocking on/off
- **Block social media trackers (embeds/widgets)**: Block tracker domains
- **Block cross-origin subframes (iframes)**: Prevent loading of cross-origin iframes
- **Enable Incognito Mode**: Browse without saving history, cookies, or session data
- **Enable Anti-Fingerprinting**: Do-Not-Track and geolocation masking
- **Enable Web Inspector (F12 / Ctrl+Shift+I)**: Developer extras, off by default
- **Enable Tor**: Route traffic through Tor network (requires Tor installed)
- **Block all traffic unless Tor is verified (fail closed)**: No clearnet fallback
- **New Masked Location**: Re-randomize the spoofed geolocation

### Browsing Settings
- **Default Search Engine URL**: Custom search engine template (default: DuckDuckGo)
- **Home Page URL**: Custom start page URL

### Network Settings
- **Disable accelerated compositing**: Software rendering fallback for GPU driver issues (requires restart)
- **Disable dmabuf renderer**: Fixes frame timing warnings on some drivers (requires restart)

### Data Storage
- Bookmarks: `~/.shadowbrowser/bookmarks.json`
- History: `~/.shadowbrowser/history.json` (sensitive query params and fragments stripped)
- Session data: `~/.shadowbrowser/session.json`
- Tab state: `~/.shadowbrowser/tabs.json`
- Ad-blocker cache and compiled content blocker: `~/.shadowbrowser/`
- Favicon cache: `~/.shadowbrowser/favicons/`
- Screenshots: `~/Pictures/ShadowBrowser/`
- Tor data (torrc, auth cookie): `~/.tor/shadow-browser/` (mode 0700/0600)

## Usage

### Basic Navigation
- Use the address bar to enter URLs or search terms
- Navigate with back/forward/reload buttons
- Open new tabs with the + button or Ctrl+T
- Search tabs with the tab search dialog
- Access settings via the Settings button

### Privacy Features
- **Ad-Blocking**: Enabled by default with multiple filter lists
- **Social Tracker Blocking**: Blocks major social media trackers
- **Anti-Fingerprinting**: Do-Not-Track, biometric API blocking, and
  randomized geolocation masking (see Known Limitations — canvas/WebGL
  fingerprinting is not spoofed)
- **Incognito Mode**: Ephemeral network session; no history, cookies, or
  session persistence
- **Tor Integration**: Anonymous browsing through Tor network, verified
  against check.torproject.org before traffic is routed

### Downloads
- Downloads require confirmation before starting
- Files are saved to your Downloads folder with sanitized, de-duplicated names
- Partial downloads use a `.part` file and are atomically renamed on completion
- Downloads are size-capped (2 GiB for manual downloads)
- Download URLs are re-validated on every redirect hop; internal/private
  targets are blocked
- Progress bars show download status in the Downloads dialog (Ctrl+J)
- "Open Downloads Folder" and per-file Open/Folder actions are available

### Clearing Data
- **Clear Data** button opens a dialog to clear cookies/site data, cache,
  browsing history, and local storage. Clearing also removes persisted
  session/tab files and the favicon cache, and suppresses session re-saving
  until you browse again.

### Bookmarks & History
- Bookmark pages with the bookmark button or Ctrl+D
- View bookmarks from the bookmarks menu
- Browsing history is saved (except in incognito mode)
- Session and tab state are automatically saved

### Keyboard Shortcuts
- Ctrl+T: New tab
- Ctrl+W: Close tab
- Ctrl+D: Bookmark current page
- Ctrl+L: Focus address bar
- Ctrl+R: Reload page
- Ctrl+F: Search tabs
- Ctrl+J: Show downloads
- Ctrl+Shift+B: Show bookmarks
- Ctrl+Tab / Ctrl+Shift+Tab: Next / previous tab
- Ctrl+1..9: Jump to tab
- F12 or Ctrl+Shift+I: Web Inspector (requires developer extras in Settings)

## Security Features

- **Ad Blocking**: Blocks ads and trackers using multiple filter lists
- **Social Tracker Blocking**: Blocks trackers from major social media platforms
- **Anti-Fingerprinting**: Do-Not-Track and randomized geolocation masking
- **Adware & Malware Removal**: Injects scripts to remove malicious content
- **Biometric Protection**: Disables biometric authentication APIs
- **Cross-Origin Frame Blocking**: Optional blocking of cross-origin iframes
- **URL Policy Enforcement**: Validates URLs, blocks private/internal targets,
  and restricts navigation to http/https/about schemes
- **WebRTC Privacy**: WebRTC IP handling restricted to relay-only when Tor is
  enabled or pending
- **Hardened Fetching**: All programmatic fetches (favicons, block lists,
  downloads) re-validate every redirect hop, enforce HTTPS, cap response
  sizes, and ignore proxy/netrc environment configuration
- **Tor Hardening**: Cookie-authenticated control port (no unauthenticated
  adoption when our cookie exists), loopback-only SOCKS trust, NEWNYM circuit
  rotation, and bootstrap progress tracking

### Known Limitations

- **DNS-rebinding (TOCTOU)**: private/internal hosts are checked by resolving
  the hostname at policy-decision time, but WebKit resolves it again when it
  connects. A hostile DNS server can answer differently for the two lookups.
  IP literals, internal TLD suffixes (`.local`, `.internal`, `.lan`, etc.)
  and non-canonical IP notations are always blocked regardless.
- **Ad-block verdicts are best-effort under extreme rule counts**: URL
  rule-matching is time-boxed (~250 ms) on the GTK thread; beyond that,
  remaining block rules are skipped for that navigation.
- **Anti-fingerprinting is partial**: it currently covers Do-Not-Track,
  geolocation masking, and biometric API blocking. Canvas/WebGL/audio
  fingerprinting surfaces are not spoofed.
- **Downloads always require confirmation**: WebKit downloads are re-fetched
  through the app's downloader (which re-validates every redirect hop), so
  servers see two requests per download and `blob:`/`data:` downloads are
  unsupported.

## Tor Integration

Shadow Browser supports Tor for anonymous browsing. To use Tor:

1. Install Tor on your system:
   - Ubuntu/Debian: `sudo apt-get install tor`
   - Fedora: `sudo dnf install tor`
   - Arch: `sudo pacman -S tor`

2. Enable Tor in the browser settings

3. The browser will automatically detect running Tor instances or attempt to start one

4. When Tor is enabled:
   - All traffic is routed through the Tor network (verified via
     check.torproject.org before the connection is trusted)
   - WebRTC IP handling is restricted to relay-only mode
   - HTTP sessions are configured for Tor proxy (`socks5h://`, remote DNS)
   - The ⟳ button requests a fresh circuit (NEWNYM) for a new exit IP
   - With "fail closed" enabled, no traffic leaves the machine while Tor
     is unavailable

## Project Structure

```
shadow-browser--main/
├── shadowbrowser.py          # Application object, startup, and main()
├── browser_common.py         # Shared GTK/WebKit imports and URL helpers
├── browser_webview.py        # WebView creation, security, script injection
├── browser_navigation.py     # Navigation policy and URL loading
├── browser_tor.py            # Tor integration and HTTP sessions
├── browser_tabs.py           # Tab lifecycle and management
├── browser_downloads.py      # Download handling and downloads dialog
├── browser_data.py           # Bookmarks, history, and persistence
├── browser_favicons.py       # Favicon fetching and caching
├── browser_ui.py             # Toolbar, menus, and settings dialog
├── adblocker.py               # Ad-blocker, filter lists, content blocker
├── page_scripts.py            # JavaScript payloads injected into pages
├── browser_config.py          # Configuration, constants, atomic writes
├── download_manager.py        # Download UI state and WebKit download handling
├── tor_manager.py             # Tor process, control port, proxy setup
├── url_policy.py              # URL validation, SSRF guards, filename safety
├── tab.py                     # Tab data object
├── test_url_policy.py         # URL policy tests
├── test_security_fixes.py     # Ad-blocker/content-blocker tests
├── requirements.txt           # Python dependencies
├── pyproject.toml             # Project configuration (ruff, pytest)
└── README.md                  # This file
```

## Development

### Running from Source
```bash
python shadowbrowser.py
```

### Code Style
The project uses Ruff for linting. Configuration is in `pyproject.toml`.

### Testing
Tests live in `test_url_policy.py` and `test_security_fixes.py`. Run with:
```bash
pytest
```
Lint with:
```bash
ruff check .
```

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is licensed under the MIT License.

## Support

For issues, feature requests, or questions, please open an issue on the project repository.

## Acknowledgments

- Built with PyGObject and WebKitGTK
- Uses GTK4 for the user interface
- Ad-blocking powered by multiple filter lists
- Tor integration via Stem library
