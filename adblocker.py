import hashlib
import json
import os
import re
import tempfile
import threading
import time
from urllib.parse import urlparse

import gi
import requests

gi.require_version("WebKit", "6.0")
from gi.repository import Gio, GLib, WebKit

from browser_config import (
    BROWSER_USER_AGENT,
    CONTENT_BLOCKER_FILE,
    CONTENT_BLOCKER_ID,
    DATA_DIR,
    FILTER_STORE_DIR,
    MAX_FILTER_RULES,
    log,
)


class AdBlocker:
    def __init__(self, popup_whitelist=None):
        self.enabled = True
        self.block_list_url = {
            "easylist": "https://easylist.to/easylist/easylist.txt",
            "easyprivacy": "https://easylist.to/easylist/easyprivacy.txt",
            "fanboy_annoyance": "https://secure.fanboy.co.nz/fanboy-annoyance.txt",
            "fanboy_social": "https://secure.fanboy.co.nz/fanboy-social.txt",
            "peter_lowe": "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"
        }
        self.cache_file = os.path.join(DATA_DIR, "easylist_cache.txt")
        self.parsed_cache_file = os.path.join(DATA_DIR, "easylist_parsed.json")
        self.filter_json_path = CONTENT_BLOCKER_FILE
        self._cf_store = None
        self._content_filter = None
        self._filter_file_mtime = 0.0
        self._pending_filter_ucms = []
        self._filter_lock = threading.Lock()
        self.cache_max_age = 86400
        self.adult_patterns = []
        self.popup_whitelist = popup_whitelist or []
        self._rules = None
        self._rules_lock = threading.Lock()
        self.session_provider = None
        self.load_block_lists()

    def inject_to_webview(self, user_content_manager):
        self.attach_filter(user_content_manager)
        self.inject_adblock_script_to_ucm(user_content_manager)

    def attach_filter(self, user_content_manager):
        if user_content_manager is None:
            return
        with self._filter_lock:
            filt = self._content_filter
            if filt is None:
                if user_content_manager not in self._pending_filter_ucms:
                    self._pending_filter_ucms.append(user_content_manager)
                return
        try:
            user_content_manager.add_filter(filt)
        except Exception:
            log.debug("Failed to attach content filter", exc_info=True)

    _CF_RESOURCE_TYPES = (
        "document", "image", "style-sheet", "script", "font",
        "raw", "svg-document", "media", "popup",
    )

    @staticmethod
    def _cf_block_rule(url_filter):
        return {
            "trigger": {
                "url-filter": url_filter,
                "resource-type": AdBlocker._CF_RESOURCE_TYPES,
            },
            "action": {"type": "block"},
        }

    @staticmethod
    def _domain_url_filter(domain):
        return (
            r"[a-zA-Z][a-zA-Z0-9+.-]*://"
            r"([^@/?#]*@)?([^/?#]*\.)?"
            + re.escape(domain)
            + r"[/:?#]"
        )

    def _build_content_blocker_rules(self, rules):
        out = []
        for domain in rules["domains"]:
            if len(out) >= MAX_FILTER_RULES:
                break
            out.append(self._cf_block_rule(self._domain_url_filter(domain)))
        for pattern, literal in rules["regexes"]:
            if len(out) >= MAX_FILTER_RULES:
                break
            source = pattern.pattern
            if not source or source in (".*", "^.*$"):
                continue
            if source.startswith("(?:^|//)"):
                source = "//" + source[len("(?:^|//)"):]
            if "|" in source:
                continue
            out.append(self._cf_block_rule(source))
        return out

    def _rules_fingerprint(self, rules):
        h = hashlib.sha256()
        for domain in sorted(rules["domains"]):
            h.update(domain.encode("utf-8"))
            h.update(b"\0")
        for pattern, _literal in rules["regexes"]:
            h.update(pattern.pattern.encode("utf-8", "ignore"))
            h.update(b"\0")
        return h.hexdigest()

    def _write_content_blocker_file(self, rules):
        try:
            fingerprint = self._rules_fingerprint(rules)
            fingerprint_path = self.filter_json_path + ".sha"
            try:
                with open(fingerprint_path, "r", encoding="utf-8") as f:
                    unchanged = f.read().strip() == fingerprint
            except OSError:
                unchanged = False
            if unchanged and os.path.exists(self.filter_json_path):
                GLib.idle_add(self._ensure_content_filter, False)
                return
            blocker_rules = self._build_content_blocker_rules(rules)
            if not blocker_rules:
                return
            payload = json.dumps(blocker_rules, separators=(",", ":"))
            os.makedirs(os.path.dirname(self.filter_json_path), exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(
                dir=os.path.dirname(self.filter_json_path),
                prefix=".content-blocker_",
                suffix=".tmp",
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(payload)
                os.replace(tmp_path, self.filter_json_path)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
            try:
                with open(fingerprint_path, "w", encoding="utf-8") as f:
                    f.write(fingerprint)
            except OSError:
                pass
            log.info(
                "Wrote content blocker filter with %d rules", len(blocker_rules)
            )
            GLib.idle_add(self._ensure_content_filter, True)
        except Exception:
            log.debug("Failed to write content blocker filter", exc_info=True)

    def _ensure_content_filter(self, force_reload=False):
        try:
            if not os.path.exists(self.filter_json_path):
                return
            mtime = os.path.getmtime(self.filter_json_path)
            if self._cf_store is None:
                self._cf_store = WebKit.UserContentFilterStore.new(
                    FILTER_STORE_DIR
                )
            if (
                not force_reload
                and self._content_filter is not None
                and abs(mtime - self._filter_file_mtime) < 1.0
            ):
                return
            self._cf_store.fetch_identifiers(
                None, self._on_filter_ids, (mtime, force_reload)
            )
        except Exception:
            log.debug("Content filter setup failed", exc_info=True)

    def _on_filter_ids(self, store, result, user_data):
        mtime, force_reload = user_data or (0.0, False)
        try:
            identifiers = store.fetch_identifiers_finish(result) or []
        except Exception:
            identifiers = []
        normalized = {
            i.decode() if isinstance(i, (bytes, bytearray)) else str(i)
            for i in identifiers
        }
        if CONTENT_BLOCKER_ID in normalized and not force_reload:
            store.load(CONTENT_BLOCKER_ID, None, self._on_filter_loaded, mtime)
            return
        if CONTENT_BLOCKER_ID in normalized:
            store.remove(
                CONTENT_BLOCKER_ID, None, self._on_filter_removed, mtime
            )
            return
        self._save_filter_from_file(store, mtime)

    def _on_filter_removed(self, store, result, user_data):
        try:
            store.remove_finish(result)
        except Exception:
            log.debug("Filter store remove_finish failed", exc_info=True)
        self._save_filter_from_file(store, user_data)

    def _save_filter_from_file(self, store, mtime):
        try:
            store.save_from_file(
                CONTENT_BLOCKER_ID,
                Gio.File.new_for_path(self.filter_json_path),
                None,
                self._on_filter_saved,
                mtime,
            )
        except Exception:
            log.debug("Failed to save content filter", exc_info=True)

    def _on_filter_saved(self, store, result, user_data):
        try:
            store.save_from_file_finish(result)
        except Exception as e:
            log.debug("Content filter save failed: %s", e)
            return
        store.load(CONTENT_BLOCKER_ID, None, self._on_filter_loaded, user_data)

    def _on_filter_loaded(self, store, result, user_data):
        try:
            filt = store.load_finish(result)
        except Exception as e:
            log.debug("Content filter load failed: %s", e)
            return
        if filt is None:
            return
        self._content_filter = filt
        self._filter_file_mtime = user_data or 0.0
        with self._filter_lock:
            pending = self._pending_filter_ucms
            self._pending_filter_ucms = []
        for ucm in pending:
            try:
                ucm.add_filter(filt)
            except Exception:
                log.debug("Failed to attach pending content filter", exc_info=True)

    def inject_adblock_script_to_ucm(self, user_content_manager):
        adblock_script = r"""
        (function() {
            const selectorsToHide = [
                '.ad', '.ads', '.advert', '.advertisement', '.banner', '.promo', '.sponsored',
                '[id*="ad-"]', '[id*="ads-"]', '[id*="advert-"]', '[id*="banner"]',
                '[class*="-ad"]', '[class*="-ads"]', '[class*="-advert"]', '[class*="-banner"]',
                '[class*="adbox"]', '[class*="adframe"]', '[class*="adwrapper"]', '[class*="bannerwrapper"]',
                '[class*="__wrap"]','[class*="__content"]','[class*="__btn-block"]',
                '[src*="cdn.creative-sb1.com"]','[src*="cdn.storageimagedisplay.com"]',
                'iframe[src*="ad"], iframe[src*="ads"]',
                'div[id^="google_ads_"]',
                'div[class^="adsbygoogle"]',
                'ins.adsbygoogle'
            ];
            function hideElements() {
                selectorsToHide.forEach(selector => {
                    try {
                        document.querySelectorAll(selector).forEach(el => {
                            if (el.dataset.adblockHidden) return;
                            if (el.style.display !== 'none' || el.style.visibility !== 'hidden') {
                                el.dataset.adblockHidden = '1';
                                el.style.setProperty('display', 'none', 'important');
                                el.style.setProperty('visibility', 'hidden', 'important');
                            }
                        });
                    } catch (e) {
                        console.error('AdBlock: Error querying selector', selector, e);
                    }
                });
            }
            function isUrlBlocked(url) {
                if (!url) return false;
                const patterns = [
                    /doubleclick\.net/,
                    /googlesyndication\.com/,
                    /\/ads\//,
                    /adframe\./,
                    /bannerads\./
                ];
                // Whitelist Java video player domains
                const whitelist = __WHITELIST_JSON__;
                for (let i = 0; i < whitelist.length; i++) {
                    if (url.includes(whitelist[i])) {
                        return false;
                    }
                }
                return patterns.some(p => p.test(url));
            }
            const OriginalXHR = window.XMLHttpRequest;
            window.XMLHttpRequest = function() {
                const xhr = new OriginalXHR();
                const originalOpen = xhr.open;
                xhr.open = function(method, url) {
                    if (isUrlBlocked(url)) {
                        // Don't modify arguments - return early instead
                        return;
                    }
                    return originalOpen.apply(this, arguments);
                };
                return xhr;
            };
            if (window.fetch) {
                const originalFetch = window.fetch;
                window.fetch = function(input, init) {
                    const url = typeof input === 'string' ? input : (input && input.url);
                    if (isUrlBlocked(url)) {
                        return Promise.reject(new Error('AdBlock: Request blocked'));
                    }
                    return originalFetch.apply(this, arguments);
                };
            }
            const originalOpen = window.open;
            window.open = function(url, name, features) {
                if (isUrlBlocked(url)) return null;
                return originalOpen.apply(this, arguments);
            };
            hideElements();
            let hideTimer = null;
            const scheduleHide = () => {
                if (hideTimer !== null) return;
                hideTimer = setTimeout(() => {
                    hideTimer = null;
                    hideElements();
                }, 250);
            };
            const observer = new MutationObserver(scheduleHide);
            if (document.body instanceof Node) {
                observer.observe(document.body, { childList: true, subtree: true });
            }
        })();
        """.replace("__WHITELIST_JSON__", json.dumps(["java.com", "oracle.com", "javaplugin.com", "javaplayer.com"]))
        custom_script = r"""
        (function() {
            window.addEventListener('click', function(event) {
                let target = event.target;
                while (target && target.tagName !== 'A') {
                    target = target.parentElement;
                }
                if (target && target.tagName === 'A') {
                    const href = target.getAttribute('href');
                    if (href && href.trim().toLowerCase() === 'javascript:void(0)') {
                        // Remove preventDefault and stopPropagation to allow click event
                        // event.preventDefault();
                        // event.stopPropagation();
                        const onclick = target.getAttribute('onclick');
                        if (onclick) {
                            const match = onclick.match(/dbneg\(['"]([^'"]+)['"]\)/);
                            if (match) {
                                const id = match[1];
                                const url = window.dbneg(id);
                                if (url && url !== 'about:blank' && url !== window.location.href) {
                                    if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.voidLinkClicked) {
                                        window.webkit.messageHandlers.voidLinkClicked.postMessage(url);
                                    }
                                }
                            }
                        }
                    }
                }
            }, true);
        })();
        """
        user_content_manager.add_script(
            WebKit.UserScript.new(
                adblock_script,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.START,
            )
        )
        user_content_manager.add_script(
            WebKit.UserScript.new(
                custom_script,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.END,
            )
        )

    def enable(self):
        self.enabled = True

    def disable(self):
        self.enabled = False

    _OPTION_TAIL = re.compile(r"\$[a-zA-Z0-9,~|=\-]*$")
    _DOMAIN_HOST_CHARS = re.compile(r"^[a-z0-9.\-_]+$")

    def load_block_lists(self):
        threading.Thread(target=self._load_block_lists_bg, daemon=True).start()

    def _load_block_lists_bg(self):
        rules = self._load_parsed_rules()
        if rules is None:
            rules = self._build_rules(self._read_cache_lines())
            self._save_parsed_rules(rules)
        with self._rules_lock:
            self._rules = rules
        self._write_content_blocker_file(rules)
        if self._cache_is_stale():
            self._refresh_block_lists()

    def _cache_is_stale(self):
        try:
            return (
                not os.path.exists(self.cache_file)
                or (time.time() - os.path.getmtime(self.cache_file)) >= self.cache_max_age
            )
        except OSError:
            return True

    def _read_cache_lines(self):
        try:
            if not os.path.exists(self.cache_file):
                return []
            with open(self.cache_file, "r", encoding="utf-8") as f:
                return [
                    line.strip() for line in f if line and not line.startswith("!")
                ]
        except OSError:
            return []

    def _get_fetch_session(self):
        if self.session_provider is None:
            return None
        try:
            return self.session_provider()
        except Exception:
            log.debug("Failed to create HTTP session for block lists", exc_info=True)
            return None

    def _refresh_block_lists(self):
        try:
            session = self._get_fetch_session()
            lines = []
            for url in self.block_list_url.values():
                lines.extend(self.fetch_block_list(url, session=session))
            if not lines:
                return
            with open(self.cache_file, "w", encoding="utf-8") as f:
                f.write("\n".join(lines))
            rules = self._build_rules(lines)
            self._save_parsed_rules(rules)
            with self._rules_lock:
                self._rules = rules
            self._write_content_blocker_file(rules)
        except Exception:
            log.debug("Block list refresh failed", exc_info=True)

    @staticmethod
    def _char_mask(text):
        mask = 0
        for ch in text:
            mask |= 1 << (ord(ch) & 63)
        return mask

    @staticmethod
    def _substring_index(substrings):
        return tuple(
            (AdBlocker._char_mask(token), token)
            for token in substrings
        )

    @staticmethod
    def _rule_literal(line):
        body = AdBlocker._OPTION_TAIL.sub("", line.strip())
        for prefix in ("@@", "||", "|"):
            if body.startswith(prefix):
                body = body[len(prefix):]
                break
        if body.endswith("|") and not body.endswith("||"):
            body = body[:-1]
        segments = [seg for seg in re.split(r"[*^|]", body) if len(seg) >= 4]
        if not segments:
            return None
        return max(segments, key=len).lower()

    def _load_parsed_rules(self):
        try:
            if not (
                os.path.exists(self.parsed_cache_file)
                and os.path.exists(self.cache_file)
            ):
                return None
            with open(self.parsed_cache_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("version") != 3:
                return None
            if data.get("text_mtime") != os.path.getmtime(self.cache_file):
                return None
            regexes = []
            for item in data.get("regexes", []):
                try:
                    source, literal = item
                    regexes.append((re.compile(source, re.IGNORECASE), literal))
                except (re.error, TypeError, ValueError):
                    continue
            substrings = frozenset(data.get("substrings", []))
            return {
                "domains": frozenset(data.get("domains", [])),
                "substrings": substrings,
                "substring_index": self._substring_index(substrings),
                "regexes": tuple(regexes),
            }
        except Exception:
            return None

    def _save_parsed_rules(self, rules):
        try:
            data = {
                "version": 3,
                "text_mtime": os.path.getmtime(self.cache_file),
                "domains": sorted(rules["domains"]),
                "substrings": sorted(rules["substrings"]),
                "regexes": [
                    [pattern.pattern, literal]
                    for pattern, literal in rules["regexes"]
                ],
            }
            fd, tmp_path = tempfile.mkstemp(
                dir=os.path.dirname(self.parsed_cache_file) or ".",
                prefix=".easylist_parsed_",
                suffix=".tmp",
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(data, f)
                os.replace(tmp_path, self.parsed_cache_file)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        except Exception:
            log.debug("Failed to write parsed block list cache", exc_info=True)

    def fetch_block_list(self, url, session=None):
        try:
            if session is None:
                session = self._get_fetch_session()
            if session is not None:
                response = session.get(
                    url,
                    timeout=10,
                    headers={"User-Agent": BROWSER_USER_AGENT},
                )
            else:
                response = requests.get(
                    url,
                    timeout=10,
                    headers={"User-Agent": BROWSER_USER_AGENT},
                )
            response.raise_for_status()
            return [
                line.strip()
                for line in response.text.splitlines()
                if line and not line.startswith("!")
            ]
        except Exception:
            return []

    @staticmethod
    def _rule_to_regex_source(rule):
        src = []
        i = 0
        if rule.startswith("||"):
            src.append(r"(?:^|//)(?:[a-z0-9-]+\.)*")
            i = 2
        elif rule.startswith("|"):
            src.append("^")
            i = 1
        body = rule[i:]
        anchored_end = body.endswith("|") and not body.endswith("||")
        if anchored_end:
            body = body[:-1]
        for ch in body:
            if ch == "*":
                src.append(".*")
            elif ch == "^":
                src.append(r"[^a-zA-Z0-9_\-%\.]")
            else:
                src.append(re.escape(ch))
        out = "".join(src)
        if anchored_end:
            out += "$"
        return out

    def _build_rules(self, lines):
        domains = set()
        substrings = set()
        regexes = []
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("!") or "#" in line:
                continue
            if "@@" in line:
                continue
            line = self._OPTION_TAIL.sub("", line)
            if not line:
                continue
            if line.startswith("||"):
                rest = line[2:]
                m = re.search(r"[\^/$|:]", rest)
                host = (
                    (rest[: m.start()] if m else rest)
                    .lower()
                    .lstrip("*.")
                )
                tail = rest[m.start():] if m else ""
                domain_only = tail.strip("^$|") == ""
                if domain_only and host and self._DOMAIN_HOST_CHARS.match(host):
                    domains.add(host)
                    continue
            if "*" not in line and "^" not in line and "|" not in line:
                token = line.lower()
                if len(token) >= 4:
                    substrings.add(token)
                    continue
            if not line.strip("*^|"):
                continue
            try:
                source = self._rule_to_regex_source(line)
                if source in ("", ".*", "^.*$"):
                    continue
                regexes.append(
                    (re.compile(source, re.IGNORECASE), self._rule_literal(line))
                )
            except re.error:
                pass
        substrings = frozenset(substrings)
        return {
            "domains": domains,
            "substrings": substrings,
            "substring_index": self._substring_index(substrings),
            "regexes": tuple(regexes),
        }

    def is_blocked(self, url: str) -> bool:
        if not self.enabled or not url:
            return False
        with self._rules_lock:
            rules = self._rules
        if not rules:
            return False
        url_lower = url.lower()
        try:
            parsed_url = urlparse(url_lower)
            target = (
                f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
            ).lower()
        except ValueError:
            target = url_lower
        url_lower = target
        for token in self.adult_patterns:
            if token in url_lower:
                return True
        try:
            host = (urlparse(target).hostname or "").rstrip(".")
        except ValueError:
            host = ""
        if host:
            labels = host.split(".")
            for i in range(len(labels) - 1):
                if ".".join(labels[i:]) in rules["domains"]:
                    return True
        substrings = rules["substrings"]
        if substrings:
            url_mask = 0
            for ch in url_lower:
                url_mask |= 1 << (ord(ch) & 63)
            for mask, token in rules["substring_index"]:
                if mask & ~url_mask:
                    continue
                if token in url_lower:
                    return True
        for pat, literal in rules["regexes"]:
            if literal is not None and literal not in url_lower:
                continue
            if pat.search(url_lower):
                return True
        return False

