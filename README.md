# Shadow Browser

A privacy-focused web browser built with Python, GTK4, and WebKitGTK.
Experimental Browser not recommended for daily use.

## Features

### Privacy & Security
- **Advanced Ad-Blocking**: Multiple filter lists (EasyList, EasyPrivacy, Fanboy Annoyance, Fanboy Social, Peter Lowe)
- **Social Tracker Blocking**: Blocks trackers from Facebook, Twitter/X, Instagram, LinkedIn, Google Analytics, and more
- **Anti-Fingerprinting**: Canvas, WebGL, and other fingerprinting vector protection
- **Adware & Malware Removal**: Injects scripts to remove malicious links and adware
- **Biometric Protection**: Disables biometric authentication APIs
- **SSL Certificate Validation**: Checks certificate expiration and validity
- **Cross-Origin Frame Blocking**: Optional blocking of cross-origin iframes
- **Content Security Policies**: Enforces strict security headers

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
- **Tab Search**: Quickly find and switch between tabs
- **Popup Window Handling**: Support for popup windows
- **Context Menu Integration**: Right-click context menus

### Media & Hardware
- **Hardware Acceleration**: VAAPI support for video playback
- **GStreamer Integration**: Hardware-accelerated media playback
- **WebRTC Support**: WebRTC with hardware acceleration when Tor is disabled
- **Media Streaming**: Support for various media formats (MP4, WebM, HLS, DASH)
- **Video.js Support**: Enhanced video player compatibility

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
- cryptography >= 41.0.0
- stem >= 1.8.0 (for Tor support)
- requests >= 2.31.0
- urllib3 >= 2.0.0
- PySocks >= 1.7.1 (for Tor proxy)
- psutil >= 5.9.0
- PyYAML >= 6.0.0
- typing-extensions >= 4.0.0

## Installation

### Ubuntu/Debian
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo apt-get install python3-gi python3-gi-cairo gir1.2-gtk-4.0 gir1.2-webkit2-4.1 gir1.2-gstreamer-1.0
python shadowbrowser.py
```

### Fedora/RHEL/CentOS
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo dnf install python3-gobject python3-cairo gtk4 webkitgtk6.0 gstreamer1 gstreamer1-plugins-good gstreamer1-plugins-bad-free gstreamer1-plugins-ugly-free
python shadowbrowser.py
```

### Arch Linux
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo pacman -S python-gobject gtk4 webkit2gtk-4.1 gstreamer gst-plugins-good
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
brew install python@3.11 gtk4 webkit2gtk gstreamer gst-plugins-good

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
pacman -S mingw-w64-x86_64-python3 mingw-w64-x86_64-gtk4 mingw-w64-x86_64-webkit2gtk-4.1 mingw-w64-x86_64-gstreamer mingw-w64-x86_64-gst-plugins-good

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
sudo eopkg install python3-gobject python3-cairo gtk4 webkit2gtk-4.1 gstreamer gstreamer-plugins-good
python shadowbrowser.py
```

### Void Linux
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo xbps-install -S python3-gobject python3-cairo gtk4 webkit2gtk-4.1 gstreamer1 gst-plugins-good1
python shadowbrowser.py
```

### Alpine Linux
```bash
git clone <repository-url>
cd shadowbrowser
pip install -r requirements.txt
sudo apk add py3-gobject3 py3-cairo gtk4 webkit2gtk-4.1 gstreamer gst-plugins-good
python shadowbrowser.py
```

## Configuration

Settings are stored in `~/.config/shadowbrowser/settings.json`. The following options are available:

### Privacy Settings
- **Enable AdBlocker**: Toggle ad-blocking on/off
- **Enable Incognito Mode**: Browse without saving history, cookies, or session data
- **Enable Anti-Fingerprinting**: Protect against browser fingerprinting
- **Enable Tor**: Route traffic through Tor network (requires Tor installed)
- **Block cross-origin subframes (iframes)**: Prevent loading of cross-origin iframes

### Browsing Settings
- **Default Search Engine URL**: Custom search engine template (default: DuckDuckGo)
- **Home Page URL**: Custom start page URL

### Data Storage
- Bookmarks: `~/.shadowbrowser/bookmarks.json`
- History: `~/.shadowbrowser/history.json`
- Session data: `~/.shadowbrowser/session.json`
- Tab state: `~/.shadowbrowser/tabs.json`
- Ad-blocker cache: `~/.shadowbrowser/`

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
- **Anti-Fingerprinting**: Canvas and WebGL fingerprinting protection
- **Incognito Mode**: No history, cookies, or session persistence
- **Tor Integration**: Anonymous browsing through Tor network

### Downloads
- Downloads are automatically saved to your Downloads folder
- Progress bars show download status
- Download spinner indicates active downloads
- Duplicate filenames are automatically renamed
- Download history is maintained

### Bookmarks & History
- Bookmark pages with the bookmark button or Ctrl+D
- View bookmarks from the bookmarks menu
- Browsing history is saved (except in incognito mode)
- Session and tab state are automatically saved

### Keyboard Shortcuts
- Ctrl+T: New tab
- Ctrl+D: Bookmark current page
- Ctrl+H: View history
- Ctrl+L: Focus address bar
- Ctrl+R: Reload page
- Ctrl+F: Find in page
- Ctrl+Plus/Minus: Zoom in/out
- Ctrl+0: Reset zoom

## Security Features

- **SSL Certificate Validation**: Checks certificate expiration and validity
- **Content Security Policy**: Enforces strict CSP headers
- **Ad Blocking**: Blocks ads and trackers using multiple filter lists
- **Social Tracker Blocking**: Blocks trackers from major social media platforms
- **Anti-Fingerprinting**: Protects against browser fingerprinting techniques
- **Adware & Malware Removal**: Injects scripts to remove malicious content
- **Biometric Protection**: Disables biometric authentication APIs
- **Cross-Origin Frame Blocking**: Optional blocking of cross-origin iframes
- **URL Policy Enforcement**: Validates URLs and blocks unsafe navigation
- **JavaScript Control**: Configurable JavaScript execution
- **WebRTC Privacy**: WebRTC IP handling policy when Tor is enabled

## Tor Integration

Shadow Browser supports Tor for anonymous browsing. To use Tor:

1. Install Tor on your system:
   - Ubuntu/Debian: `sudo apt-get install tor`
   - Fedora: `sudo dnf install tor`
   - Arch: `sudo pacman -S tor`

2. Enable Tor in the browser settings

3. The browser will automatically detect running Tor instances or attempt to start one

4. When Tor is enabled:
   - All traffic is routed through the Tor network
   - WebRTC IP handling is restricted to relay-only mode
   - HTTP sessions are configured for Tor proxy

## Project Structure

```
shadow-browser--main/
├── shadowbrowser.py          # Main application and UI
├── adblocker.py               # Ad-blocker and content filtering
├── browser_config.py          # Configuration and constants
├── download_manager.py        # Download handling
├── tor_manager.py             # Tor integration
├── url_policy.py              # URL validation and security
├── tab.py                     # Tab management
├── requirements.txt           # Python dependencies
├── pyproject.toml            # Project configuration
└── README.md                 # This file
```

## Development

### Running from Source
```bash
python shadowbrowser.py
```

### Code Style
The project uses Ruff for linting. Configuration is in `pyproject.toml`.

### Testing
Basic tests are included in `test_url_policy.py`. Run with:
```bash
pytest
```

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is licensed under the MIT License. See the LICENSE file for details.

## Support

For issues, feature requests, or questions, please open an issue on the project repository.

## Acknowledgments

- Built with PyGObject and WebKitGTK
- Uses GTK4 for the user interface
- Ad-blocking powered by multiple filter lists
- Tor integration via Stem library
