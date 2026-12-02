import hashlib
import json
import os
import re
import secrets
import threading
import time
import weakref
from collections import OrderedDict
from typing import ClassVar
from urllib.parse import urljoin, urlparse
from weakref import WeakKeyDictionary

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
    atomic_write_file,
    log,
)
from page_scripts import ADBLOCK_SCRIPT_JS, VOID_LINK_CLICK_JS
from url_policy import is_safe_http_url

# Per-list download cap; EasyList is ~3 MB, so 16 MB is generous headroom.
_MAX_BLOCK_LIST_BYTES = 16 * 1024 * 1024


class SocialTrackerBlocker:
    def __init__(self):
        self.blocklist = [
            "facebook.com",
            "facebook.net",
            "fbcdn.net",
            "instagram.com",
            "t.co",
            "twitter.com",
            "x.com",
            "linkedin.com",
            "doubleclick.net",
            "google-analytics.com",
            "googletagmanager.com",
            "snapchat.com",
            "pixel.wp.com",
        ]

    def is_tracker(self, url):
        try:
            host = (urlparse(url).hostname or "").lower().rstrip(".")
        except ValueError:
            return False
        return any(
            host == domain or host.endswith("." + domain)
            for domain in self.blocklist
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
        self._verdict_cache = OrderedDict()
        self._verdict_lock = threading.Lock()
        self.session_provider = None
        self._attached_ucms = weakref.WeakSet()
        self._filtered_ucms = weakref.WeakSet()
        self._void_script_ucms = weakref.WeakSet()
        self._adb_script_ucms = weakref.WeakSet()
        self._adb_scripts = WeakKeyDictionary()
        self._load_generation = 0
        self._load_generation_lock = threading.Lock()
        # Shared secret embedded in VOID_LINK_CLICK_JS; the native
        # script-message handler rejects messages without it, since any
        # frame's JS can invoke registered message handlers.
        self.void_msg_token = secrets.token_urlsafe(32)

    def inject_to_webview(self, user_content_manager):
        self.attach_filter(user_content_manager)
        self.inject_adblock_script_to_ucm(user_content_manager)

    def attach_filter(self, user_content_manager):
        if user_content_manager is None:
            return
        self._attached_ucms.add(user_content_manager)
        with self._filter_lock:
            if not self.enabled:
                return
            filt = self._content_filter
            if filt is None:
                if user_content_manager not in self._pending_filter_ucms:
                    self._pending_filter_ucms.append(user_content_manager)
                return
        if user_content_manager in self._filtered_ucms:
            return
        try:
            user_content_manager.add_filter(filt)
            self._filtered_ucms.add(user_content_manager)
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
            r"[^/?#@]*://"
            r"([^@/?#]*@)?"
            r"([^/?#]*\.)?"
            + re.escape(domain)
            + r"[/:?#]"
        )

    # Characters that are metacharacters in JavaScript regular expressions.
    # url-filter is compiled by WebKit's Yarr engine as a regex subset,
    # NOT the "*"/"|"/"^" wildcard syntax — literals must be escaped.
    _YARR_REGEX_METACHARS = ".^$*+?()[]{}|\\"

    @classmethod
    def _escape_url_filter_literal(cls, token):
        return "".join(
            "\\" + ch if ch in cls._YARR_REGEX_METACHARS else ch
            for ch in token
        )

    @staticmethod
    def _substring_url_filter(token):
        """Build a url-filter matching a literal substring.

        Matching is unanchored (the engine implicitly allows the pattern
        to match anywhere in the URL), so the escaped token alone gives
        "contains" semantics. Non-ASCII tokens are rejected: WebKit only
        supports ASCII patterns.
        """
        if not token or len(token) > 200 or not token.isascii():
            return None
        return AdBlocker._escape_url_filter_literal(token)

    @staticmethod
    def _whitelist_cf_rule(domain):
        return {
            "trigger": {
                "url-filter": AdBlocker._domain_url_filter(domain),
                "resource-type": AdBlocker._CF_RESOURCE_TYPES,
            },
            "action": {"type": "ignore-previous-rules"},
        }

    @classmethod
    def _cf_rule_with_types(cls, source, options, action_type="block"):
        options = options or {}
        resource_types = cls._cf_resource_types_for_options(options)
        if not resource_types:
            return None
        trigger = {
            "url-filter": source,
            "resource-type": resource_types,
        }
        third_party = options.get("third_party")
        if third_party is True:
            trigger["load-type"] = ["third-party"]
        elif third_party is False:
            trigger["load-type"] = ["first-party"]
        if options.get("has_domain_option"):
            include = sorted(
                domain for domain in (options.get("domains_include") or ())
                if domain.isascii()
            )
            exclude = sorted(
                domain for domain in (options.get("domains_exclude") or ())
                if domain.isascii()
            )
            if include:
                trigger["if-domain"] = include
            elif exclude:
                trigger["unless-domain"] = exclude
            else:
                return None
        if options.get("match_case"):
            trigger["url-filter-is-case-sensitive"] = True
        return {
            "trigger": trigger,
            "action": {"type": action_type},
        }

    @classmethod
    def _option_rule_cf_source(cls, rule):
        kind = rule.get("kind")
        if kind == "domain":
            return cls._domain_url_filter(str(rule.get("value") or ""))
        if kind == "substring":
            options = rule.get("options") or {}
            token = (
                str(rule.get("value") or "")
                if options.get("match_case")
                else (rule.get("value_lower") or "")
            )
            return cls._substring_url_filter(token)
        if kind == "regex":
            pattern = rule.get("pattern")
            if pattern is None:
                source = rule.get("pattern_source")
                if not source:
                    return None
                flags = 0 if (rule.get("options") or {}).get("match_case") else re.IGNORECASE
                try:
                    pattern = re.compile(source, flags)
                except re.error:
                    return None
            return cls._rule_to_cf_source(pattern)
        return None

    @staticmethod
    def _url_filter_has_disjunction(source):
        """True if ``source`` uses ``|`` as alternation outside ``[...]``.

        WebKit's content blocker parser rejects disjunctions, and a single
        unsupported ``url-filter`` invalidates the entire filter list.
        ``|`` inside a character class is a literal and is fine.
        """
        in_class = False
        i = 0
        while i < len(source):
            ch = source[i]
            if ch == "\\":
                i += 2
                continue
            if in_class:
                if ch == "]":
                    in_class = False
            elif ch == "[":
                in_class = True
            elif ch == "|":
                return True
            i += 1
        return False

    @staticmethod
    def _url_filter_yarr_safe(source):
        """True if ``source`` stays inside WebKit's Yarr regex subset.

        url-filter is compiled by JavaScriptCore's Yarr parser. Constructs
        it rejects — and which abort compilation of the entire filter
        list — include: backslash-letter escapes (``\\d``, ``\\w``,
        ``\\b``, ``\\k``), backreferences, lookarounds/inline flags
        (``(?=``, ``(?i``), bounded quantifiers (``{2,3}``), possessive
        quantifiers (``a*+``), and quantifiers on ``^``/``$`` assertions.
        """
        in_class = False
        i = 0
        n = len(source)
        while i < n:
            ch = source[i]
            if not ch.isascii() or ord(ch) < 32 or ord(ch) == 127:
                return False
            nxt = source[i + 1] if i + 1 < n else ""
            if ch == "\\":
                # \<letter> covers \d \w \s \b \B \k \Q etc. — all
                # rejected or unsupported by the URLFilterParser delegate.
                if i + 1 >= n or nxt.isalpha():
                    return False
                i += 2
                continue
            if in_class:
                if ch == "]":
                    in_class = False
            elif ch == "[":
                in_class = True
            elif ch == "(":
                # "(?:" was normalized to "(" earlier; any remaining "(?"
                # is a lookaround, flag group, or named group.
                if nxt == "?":
                    return False
            elif ch == "{":
                if nxt.isdigit():
                    return False
            elif ch in ("^", "$"):
                if nxt and nxt in "*+?":
                    return False
            elif ch in "*+?" and nxt == "+":
                # Possessive quantifier (a*+, a?+, a++) — unsupported.
                return False
            elif ch == "|":
                return False
            i += 1
        return True

    @staticmethod
    def _rule_to_cf_source(pattern):
        """Translate a Python regex source into a WebKit-safe url-filter."""
        source = pattern.pattern
        if not source or source in (".*", "^.*$"):
            return None
        anchored_host = source.startswith("(?:^|//)")
        if anchored_host:
            source = source[len("(?:^|//)"):]
        anchored_end = source.endswith("$") and not source.endswith("\\$")
        if anchored_end:
            source = source[:-1]
        source = source.replace("(?:", "(")
        if anchored_host:
            source = (
                r"[^/?#@]*://([^@/?#]*@)?"
                r"([^/?#]*\.)?(" + source + ")"
            )
        if anchored_end:
            source += "$"
        if not source or AdBlocker._url_filter_has_disjunction(source):
            return None
        if not AdBlocker._url_filter_yarr_safe(source):
            return None
        return source

    def _build_content_blocker_rules(self, rules):
        out = []

        def append_simple(source, action_type="block"):
            if not source or len(out) >= MAX_FILTER_RULES:
                return
            if action_type == "block":
                if not self._url_filter_yarr_safe(source):
                    return
                out.append(self._cf_block_rule(source))
            else:
                out.append(self._cf_rule_with_types(source, {}, action_type))

        for domain in rules["domains"]:
            append_simple(self._domain_url_filter(domain))
        for token in rules["substrings"]:
            append_simple(self._substring_url_filter(token) or "")
        for pattern, _literal in rules["regexes"]:
            append_simple(self._rule_to_cf_source(pattern) or "")

        option_rules = rules.get("option_rules", ())

        def append_option_rule(rule, exception=False):
            if len(out) >= MAX_FILTER_RULES:
                return
            options = rule.get("options") or {}
            if not self._options_supported_for_cf(options):
                return
            source = self._option_rule_cf_source(rule)
            if not source or not self._url_filter_yarr_safe(source):
                return
            action = "ignore-previous-rules" if exception else "block"
            cf_rule = self._cf_rule_with_types(source, options, action)
            if cf_rule is not None:
                out.append(cf_rule)

        # Option-bearing block rules that CF can express come before
        # exceptions; rules with options WebKit cannot represent (for
        # example combined domain include+exclude lists) are still enforced
        # by is_blocked() for navigation decisions.
        for rule in option_rules:
            if not rule.get("exception") and not (rule.get("options") or {}).get("important"):
                append_option_rule(rule)
        # Whitelist exceptions must come last: "ignore-previous-rules"
        # only overrides rules emitted before it.
        for domain in rules.get("whitelist", ()):
            if len(out) >= MAX_FILTER_RULES + 10000:
                break
            source = self._domain_url_filter(domain)
            if self._url_filter_yarr_safe(source):
                out.append(self._whitelist_cf_rule(domain))
        for rule in option_rules:
            if rule.get("exception"):
                append_option_rule(rule, exception=True)
        # ABP "important" block rules override exceptions, so emit them
        # after every ignore-previous-rules entry.
        for rule in option_rules:
            if not rule.get("exception") and (rule.get("options") or {}).get("important"):
                append_option_rule(rule)
        return out

    def _rules_fingerprint(self, rules):
        h = hashlib.sha256()
        # Schema version: bump when the url-filter translation changes so
        # the cached content-blocker.json is regenerated even though the
        # parsed rules themselves are unchanged.
        h.update(b"content-blocker-v4")
        for domain in sorted(rules["domains"]):
            h.update(domain.encode("utf-8"))
            h.update(b"\0")
        for domain in sorted(rules.get("whitelist", (()))):
            h.update(b"!\0")
            h.update(domain.encode("utf-8"))
            h.update(b"\0")
        for token in sorted(rules.get("substrings", ())):
            h.update(token.encode("utf-8", "ignore"))
            h.update(b"\0")
        for pattern, _literal in rules["regexes"]:
            h.update(pattern.pattern.encode("utf-8", "ignore"))
            h.update(b"\0")
        for rule in rules.get("option_rules", ()):
            h.update(rule["kind"].encode("ascii"))
            h.update(b"|")
            h.update(str(rule.get("value", "")).encode("utf-8", "ignore"))
            h.update(b"|")
            h.update(b"1" if rule.get("exception") else b"0")
            h.update(b"|")
            h.update(rule.get("pattern_source", "").encode("utf-8", "ignore") if rule.get("pattern_source") else b"")
            h.update(b"|")
            h.update(str(rule.get("literal") or "").encode("utf-8", "ignore"))
            h.update(b"|")
            h.update(json.dumps(
                self._options_to_json(rule.get("options") or {}),
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8"))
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
                try:
                    os.unlink(self.filter_json_path)
                    os.unlink(fingerprint_path)
                except OSError:
                    pass
                filt = self._content_filter
                self._content_filter = None
                self._filter_file_mtime = 0.0
                with self._filter_lock:
                    ucms = list(self._filtered_ucms)
                    self._filtered_ucms.clear()
                    self._pending_filter_ucms.clear()
                for ucm in ucms:
                    try:
                        if filt is not None:
                            ucm.remove_filter(filt)
                    except Exception:
                        log.debug("Failed to detach empty content filter", exc_info=True)
                GLib.idle_add(self._remove_loaded_content_filter, filt)
                return
            payload = json.dumps(blocker_rules, separators=(",", ":"))
            os.makedirs(os.path.dirname(self.filter_json_path), exist_ok=True)
            atomic_write_file(
                self.filter_json_path,
                lambda f: f.write(payload),
                prefix=".content-blocker_",
                suffix=".tmp",
            )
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

    def _remove_loaded_content_filter(self, filt):
        store = self._cf_store
        if store is None or filt is None:
            return
        def finish_remove(_store, result, _data):
            try:
                store.remove_finish(result)
            except Exception:
                log.debug("Content filter remove_finish failed", exc_info=True)
        try:
            store.remove(CONTENT_BLOCKER_ID, None, finish_remove, None)
        except Exception:
            log.debug("Failed to remove empty content filter", exc_info=True)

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
        if not self.enabled:
            return
        for ucm in pending:
            try:
                ucm.add_filter(filt)
                self._filtered_ucms.add(ucm)
            except Exception:
                log.debug("Failed to attach pending content filter", exc_info=True)

    def inject_adblock_script_to_ucm(self, user_content_manager):
        if user_content_manager is None:
            return
        if user_content_manager not in self._void_script_ucms:
            user_content_manager.add_script(
                WebKit.UserScript.new(
                    VOID_LINK_CLICK_JS.replace(
                        "__VOID_MSG_TOKEN__", self.void_msg_token
                    ),
                    WebKit.UserContentInjectedFrames.ALL_FRAMES,
                    WebKit.UserScriptInjectionTime.END,
                )
            )
            self._void_script_ucms.add(user_content_manager)
        if self.enabled and user_content_manager not in self._adb_script_ucms:
            adblock_script = ADBLOCK_SCRIPT_JS.replace("__WHITELIST_JSON__", json.dumps(["java.com", "oracle.com", "javaplugin.com", "javaplayer.com"]))
            script = WebKit.UserScript.new(
                adblock_script,
                WebKit.UserContentInjectedFrames.ALL_FRAMES,
                WebKit.UserScriptInjectionTime.START,
            )
            self._adb_scripts[user_content_manager] = script
            user_content_manager.add_script(script)
            self._adb_script_ucms.add(user_content_manager)

    def set_enabled(self, enabled):
        enabled = bool(enabled)
        if enabled == self.enabled:
            return
        self.enabled = enabled
        with self._filter_lock:
            ucms = list(self._attached_ucms)
            filt = self._content_filter
        for ucm in ucms:
            try:
                if enabled:
                    if filt is not None and ucm not in self._filtered_ucms:
                        ucm.add_filter(filt)
                        self._filtered_ucms.add(ucm)
                    self.inject_adblock_script_to_ucm(ucm)
                    continue
                if ucm in self._filtered_ucms:
                    if filt is not None:
                        ucm.remove_filter(filt)
                    self._filtered_ucms.discard(ucm)
                script = self._adb_scripts.pop(ucm, None)
                if script is not None:
                    try:
                        ucm.remove_script(script)
                    except Exception:
                        log.debug("Failed to remove adblock script", exc_info=True)
                self._adb_script_ucms.discard(ucm)
            except Exception:
                log.debug("Failed to update adblock state", exc_info=True)

    def forget_injected_scripts(self, user_content_manager):
        self._void_script_ucms.discard(user_content_manager)
        self._adb_script_ucms.discard(user_content_manager)

    def enable(self):
        self.set_enabled(True)

    def disable(self):
        self.set_enabled(False)

    # AUDIT: the option-tail char class omits '_' and a few other
    # characters, so tails like "$domain=foo_bar.com" or options
    # containing '/' won't match and the whole "$..." suffix is treated
    # as part of the URL pattern — the rule is then silently dropped or
    # mis-parsed. Consider a negated-class match instead.
    _OPTION_TAIL = re.compile(r"\$[a-zA-Z0-9,~|=\-\.]*$")
    _DOMAIN_HOST_CHARS = re.compile(r"^[a-z0-9.\-_]+$")
    _SUBSTRING_NGRAM = 3
    _MAX_OPTION_RULES = 50000
    _ABP_TYPE_OPTIONS = frozenset({
        "document", "subdocument", "script", "image", "stylesheet",
        "font", "media", "object", "xmlhttprequest", "websocket",
        "ping", "other", "popup",
    })
    _ABP_COSMETIC_OPTIONS = frozenset({
        "elemhide", "generichide", "jsinject", "urlblock", "csp",
    })
    _ABP_UNSUPPORTED_OPTIONS = frozenset({
        "rewrite", "replace", "redirect", "redirect-rule", "snippet",
        "removeparam", "removeheader", "addheader", "content", "denyallow",
        "method", "to", "from", "webrequest", "permissions",
        "popup-only", "background", "cookie", "object-subrequest",
        "webrtc", "french", "invalidate", "network-only",
    })
    _ABP_TO_CF_TYPES: ClassVar[dict[str, frozenset[str]]] = {
        "document": frozenset({"document"}),
        "subdocument": frozenset({"document"}),
        "script": frozenset({"script"}),
        "image": frozenset({"image", "svg-document"}),
        "stylesheet": frozenset({"style-sheet"}),
        "font": frozenset({"font"}),
        "media": frozenset({"media"}),
        "object": frozenset({"raw"}),
        "xmlhttprequest": frozenset({"raw"}),
        "websocket": frozenset({"raw"}),
        "ping": frozenset({"raw"}),
        "other": frozenset({"raw", "popup"}),
        "popup": frozenset({"popup"}),
    }
    # ReDoS guards: blocklist regexes run on the GTK main thread inside
    # decide-policy, so pathological backtracking would freeze the UI.
    _MAX_REGEX_SOURCE_LENGTH = 500
    _MAX_REGEX_RULES = 30000
    _NESTED_QUANTIFIER = re.compile(r"\([^()]*[*+?{][^()]*\)\s*[*+?{]")

    def _next_load_generation(self):
        with self._load_generation_lock:
            self._load_generation += 1
            return self._load_generation

    def _is_current_load_generation(self, generation):
        with self._load_generation_lock:
            return generation == self._load_generation

    def load_block_lists(self):
        generation = self._next_load_generation()
        threading.Thread(
            target=self._load_block_lists_bg,
            args=(generation,),
            daemon=True,
        ).start()

    def _load_block_lists_bg(self, generation):
        rules = self._load_parsed_rules()
        if rules is None:
            rules = self._build_rules(self._read_cache_lines())
            self._save_parsed_rules(rules)
        if not self._is_current_load_generation(generation):
            return
        with self._rules_lock:
            self._rules = rules
            self._verdict_cache.clear()
        self._write_content_blocker_file(rules)
        if self._cache_is_stale():
            self._refresh_block_lists(generation)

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

    def _refresh_block_lists(self, generation):
        try:
            session = self._get_fetch_session()
            lines = []
            for url in self.block_list_url.values():
                lines.extend(self.fetch_block_list(url, session=session))
            if not lines or not self._is_current_load_generation(generation):
                return
            atomic_write_file(
                self.cache_file,
                lambda f: f.write("\n".join(lines) + "\n"),
                prefix=".easylist_cache_",
                suffix=".tmp",
            )
            rules = self._build_rules(lines)
            if not self._is_current_load_generation(generation):
                return
            self._save_parsed_rules(rules)
            with self._rules_lock:
                self._rules = rules
                self._verdict_cache.clear()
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
        ngram = AdBlocker._SUBSTRING_NGRAM
        char_freq = {}
        tokens = list(substrings)
        for token in tokens:
            for ch in set(token):
                char_freq[ch] = char_freq.get(ch, 0) + 1
        buckets = {}
        for token in tokens:
            mask = AdBlocker._char_mask(token)
            best_key = None
            best_score = None
            for i in range(len(token) - ngram + 1):
                gram = token[i:i + ngram]
                score = sum(char_freq.get(ch, 0) for ch in gram)
                if best_score is None or score < best_score:
                    best_score = score
                    best_key = gram
            if best_key is None:
                continue
            buckets.setdefault(best_key, []).append((mask, token))
        return buckets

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
            if data.get("version") != 6:
                return None
            if data.get("text_mtime") != os.path.getmtime(self.cache_file):
                return None
            regexes = []
            for item in data.get("regexes", []):
                try:
                    source, literal = item
                    # Re-apply the build-time ReDoS guards: the cache file
                    # could have been written by an older version or edited.
                    if (
                        not isinstance(source, str)
                        or len(source) > self._MAX_REGEX_SOURCE_LENGTH
                        or self._NESTED_QUANTIFIER.search(source)
                    ):
                        continue
                    regexes.append((re.compile(source, re.IGNORECASE), literal))
                except (re.error, TypeError, ValueError):
                    continue
            option_rules = []
            for item in data.get("option_rules", []):
                rule = self._option_rule_from_json(item)
                if rule is not None:
                    option_rules.append(rule)
            substrings = frozenset(data.get("substrings", []))
            return {
                "domains": frozenset(data.get("domains", [])),
                "whitelist": frozenset(data.get("whitelist", [])),
                "substrings": substrings,
                "substring_buckets": self._substring_index(substrings),
                "regexes": tuple(regexes),
                "option_rules": tuple(option_rules[: self._MAX_OPTION_RULES]),
            }
        except Exception:
            return None

    def _save_parsed_rules(self, rules):
        try:
            data = {
                "version": 6,
                "text_mtime": os.path.getmtime(self.cache_file),
                "domains": sorted(rules["domains"]),
                "whitelist": sorted(rules.get("whitelist", ())),
                "substrings": sorted(rules["substrings"]),
                "regexes": [
                    [pattern.pattern, literal]
                    for pattern, literal in rules["regexes"]
                ],
                "option_rules": [
                    self._option_rule_to_json(rule)
                    for rule in rules.get("option_rules", ())
                ],
            }
            atomic_write_file(
                self.parsed_cache_file,
                lambda f: json.dump(data, f),
                prefix=".easylist_parsed_",
                suffix=".tmp",
            )
        except Exception:
            log.debug("Failed to write parsed block list cache", exc_info=True)

    def fetch_block_list(self, url, session=None):
        try:
            session = session if session is not None else self._get_fetch_session()
            if session is None and self.session_provider is not None:
                return []
            fallback_session = None
            if session is None:
                # Standalone use: never honor http_proxy env vars or
                # ~/.netrc for block list fetches.
                fallback_session = requests.Session()
                fallback_session.trust_env = False
                session = fallback_session
            try:
                # Follow redirects manually: requests' default handling
                # would let a list endpoint redirect to cleartext HTTP or
                # an internal address without any check.
                current = url
                for _ in range(4):
                    # Literal/internal-host check only — no DNS lookup,
                    # which could leak the hostname when Tor is active.
                    if not is_safe_http_url(current, block_internal=True):
                        return []
                    response = session.get(
                        current,
                        timeout=10,
                        headers={"User-Agent": BROWSER_USER_AGENT},
                        stream=True,
                        allow_redirects=False,
                    )
                    if not (
                        response.is_redirect
                        or response.is_permanent_redirect
                    ):
                        break
                    location = response.headers.get("location")
                    response.close()
                    if not location:
                        return []
                    current = urljoin(current, location)
                    if urlparse(current).scheme != "https":
                        return []
                else:
                    return []
            finally:
                if fallback_session is not None:
                    fallback_session.close()
            response.raise_for_status()
            # Bound the download: a hostile or compromised list endpoint
            # must not be able to exhaust memory with an endless body.
            chunks = []
            total = 0
            try:
                for chunk in response.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > _MAX_BLOCK_LIST_BYTES:
                        log.warning(
                            "Block list %s exceeded %d bytes; truncated",
                            url, _MAX_BLOCK_LIST_BYTES,
                        )
                        break
                    chunks.append(chunk)
            finally:
                response.close()
            text = b"".join(chunks).decode("utf-8", "replace")
            return [
                line.strip()
                for line in text.splitlines()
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

    @staticmethod
    def _split_option_tail(line):
        """Split an ABP pattern from its ``$`` option tail.

        Returns ``(body, options)``. ``options`` is a dict with sets/lists
        for the modifiers we understand; unknown or unsupported modifiers
        are marked so callers can skip rules whose semantics we cannot
        preserve safely.
        """
        option_match = AdBlocker._OPTION_TAIL.search(line)
        if option_match is None:
            return line, {}
        body = line[: option_match.start()].strip()
        option_text = line[option_match.start() + 1 :]
        if not option_text:
            return line, {}
        options = {
            "types": set(),
            "neg_types": set(),
            "domains_include": set(),
            "domains_exclude": set(),
            "has_domain_option": False,
            "third_party": None,
            "popup": False,
            "important": False,
            "match_case": False,
            "badfilter": False,
            "cosmetic": False,
            "unsupported": False,
            "unknown": False,
        }
        for raw_option in option_text.split(","):
            option = raw_option.strip().lower()
            if not option:
                continue
            negated = option.startswith("~")
            if negated:
                option = option[1:]
            name, separator, value = option.partition("=")
            name = name.strip()
            value = value.strip() if separator else ""
            if name == "domain" and value:
                options["has_domain_option"] = True
                for item in value.split("|"):
                    item = item.strip().lower().lstrip("*.")
                    if not item:
                        continue
                    if item.startswith("~"):
                        options["domains_exclude"].add(item[1:])
                    else:
                        options["domains_include"].add(item)
                continue
            if name in AdBlocker._ABP_TYPE_OPTIONS:
                target = "neg_types" if negated else "types"
                options[target].add(name)
                continue
            if name == "third-party" or name == "thirdparty":
                options["third_party"] = not negated
                continue
            if name == "popup":
                options["popup"] = True
                continue
            if name == "important":
                options["important"] = True
                continue
            if name == "match-case" or name == "matchcase":
                options["match_case"] = True
                continue
            if name == "badfilter":
                options["badfilter"] = True
                continue
            if name in AdBlocker._ABP_COSMETIC_OPTIONS:
                options["cosmetic"] = True
                continue
            if name in AdBlocker._ABP_UNSUPPORTED_OPTIONS or separator:
                options["unsupported"] = True
                continue
            options["unknown"] = True
        return body, options

    @staticmethod
    def _options_have_network_semantics(options):
        return bool(
            options.get("types")
            or options.get("neg_types")
            or options.get("has_domain_option")
            or options.get("third_party") is not None
            or options.get("popup")
            or options.get("important")
            or options.get("match_case")
        )

    @staticmethod
    def _options_supported_for_cf(options):
        """True when WebKit content-blocker triggers can express options."""
        if not options:
            return True
        if (
            options.get("badfilter")
            or options.get("cosmetic")
            or options.get("unsupported")
            or options.get("unknown")
        ):
            return False
        # WebKit cannot combine if-domain and unless-domain in one trigger.
        return not (
            options.get("has_domain_option")
            and options.get("domains_include")
            and options.get("domains_exclude")
        )

    @staticmethod
    def _cf_resource_types_for_options(options):
        """Map ABP type modifiers to WebKit content-blocker types."""
        if not options:
            return list(AdBlocker._CF_RESOURCE_TYPES)
        positive = set(options.get("types") or ())
        negative = set(options.get("neg_types") or ())
        if options.get("popup"):
            positive.add("popup")
        if not positive and not negative:
            return list(AdBlocker._CF_RESOURCE_TYPES)
        selected = set()
        if positive:
            for option in positive:
                selected.update(AdBlocker._ABP_TO_CF_TYPES.get(option, ()))
        else:
            selected.update(AdBlocker._CF_RESOURCE_TYPES)
        for option in negative:
            selected.difference_update(AdBlocker._ABP_TO_CF_TYPES.get(option, ()))
        # Preserve ordering for deterministic filter output.
        return [name for name in AdBlocker._CF_RESOURCE_TYPES if name in selected]

    @staticmethod
    def _options_to_json(options):
        if not options:
            return {}
        return {
            "types": sorted(options.get("types") or ()),
            "neg_types": sorted(options.get("neg_types") or ()),
            "domains_include": sorted(options.get("domains_include") or ()),
            "domains_exclude": sorted(options.get("domains_exclude") or ()),
            "has_domain_option": bool(options.get("has_domain_option")),
            "third_party": options.get("third_party"),
            "popup": bool(options.get("popup")),
            "important": bool(options.get("important")),
            "match_case": bool(options.get("match_case")),
        }

    @staticmethod
    def _options_from_json(data):
        if not isinstance(data, dict):
            return {}
        return {
            "types": set(data.get("types") or ()),
            "neg_types": set(data.get("neg_types") or ()),
            "domains_include": set(data.get("domains_include") or ()),
            "domains_exclude": set(data.get("domains_exclude") or ()),
            "has_domain_option": bool(data.get("has_domain_option")),
            "third_party": data.get("third_party"),
            "popup": bool(data.get("popup")),
            "important": bool(data.get("important")),
            "match_case": bool(data.get("match_case")),
            "badfilter": False,
            "cosmetic": False,
            "unsupported": False,
            "unknown": False,
        }

    @staticmethod
    def _option_rule_to_json(rule):
        data = {
            "kind": rule.get("kind"),
            "value": rule.get("value"),
            "exception": bool(rule.get("exception")),
            "options": AdBlocker._options_to_json(rule.get("options") or {}),
            "literal": rule.get("literal"),
        }
        if rule.get("kind") == "substring":
            data["value_lower"] = rule.get("value_lower")
        elif rule.get("kind") == "regex":
            data["pattern_source"] = rule.get("pattern_source")
        return data

    def _option_rule_from_json(self, data):
        if not isinstance(data, dict):
            return None
        kind = data.get("kind")
        value = data.get("value")
        options = self._options_from_json(data.get("options"))
        rule = {
            "kind": kind,
            "value": value,
            "exception": bool(data.get("exception")),
            "options": options,
            "literal": data.get("literal"),
        }
        try:
            if kind == "domain":
                if not isinstance(value, str):
                    return None
            elif kind == "substring":
                rule["value_lower"] = data.get("value_lower") or str(value).lower()
            elif kind == "regex":
                source = data.get("pattern_source")
                if not isinstance(source, str):
                    return None
                rule["pattern_source"] = source
                flags = 0 if options.get("match_case") else re.IGNORECASE
                rule["pattern"] = re.compile(source, flags)
            else:
                return None
        except (re.error, TypeError, ValueError):
            return None
        return rule

    def _build_rules(self, lines):
        domains = set()
        whitelist = set()
        substrings = set()
        regexes = []
        option_rules = []

        def classify_pattern(body):
            if body.startswith("||"):
                rest = body[2:]
                m = re.search(r"[\^/$|:]", rest)
                host = (
                    (rest[: m.start()] if m else rest)
                    .lower()
                    .lstrip("*.")
                )
                tail = rest[m.start():] if m else ""
                if (
                    tail.strip("^$|") == ""
                    and host
                    and self._DOMAIN_HOST_CHARS.match(host)
                ):
                    return ("domain", host, None, None)
            if "*" not in body and "^" not in body and "|" not in body:
                token = body.lower()
                if len(token) >= 4:
                    return ("substring", body, None, None)
            if not body.strip("*^|"):
                return None
            try:
                source = self._rule_to_regex_source(body)
                if source in ("", ".*", "^.*$"):
                    return None
                # The generated "||" host prefix is a fixed, linear-safe
                # pattern; only rule-derived text needs the ReDoS check.
                check_source = source
                host_prefix = r"(?:^|//)(?:[a-z0-9-]+\.)*"
                if check_source.startswith(host_prefix):
                    check_source = check_source.removeprefix(host_prefix)
                if (
                    len(source) > self._MAX_REGEX_SOURCE_LENGTH
                    or self._NESTED_QUANTIFIER.search(check_source)
                ):
                    return None
                return (
                    "regex",
                    body,
                    source,
                    self._rule_literal(body),
                )
            except re.error:
                return None

        def add_option_rule(kind, value, exception, options, source=None, literal=None):
            if len(option_rules) >= self._MAX_OPTION_RULES:
                return
            rule = {
                "kind": kind,
                "value": value,
                "exception": bool(exception),
                "options": options,
                "literal": literal,
            }
            if kind == "substring":
                rule["value_lower"] = str(value).lower()
            elif kind == "regex":
                rule["pattern_source"] = source
                flags = 0 if options.get("match_case") else re.IGNORECASE
                try:
                    rule["pattern"] = re.compile(source, flags)
                except re.error:
                    return
            option_rules.append(rule)

        for raw in lines:
            line = raw.strip()
            if (
                not line
                or line.startswith(("!", "#"))
                or "##" in line
                or "#@#" in line
            ):
                continue
            if line.startswith("@@"):
                exception_body, options = self._split_option_tail(
                    line[2:].strip()
                )
                if (
                    options.get("badfilter")
                    or options.get("unsupported")
                    or options.get("unknown")
                    or options.get("cosmetic")
                ):
                    continue
                classified = classify_pattern(exception_body)
                if classified is None:
                    continue
                kind, value, source, literal = classified
                if not options and kind == "domain":
                    whitelist.add(value)
                    continue
                add_option_rule(kind, value, True, options, source, literal)
                continue
            if "@@" in line:
                continue
            body, options = self._split_option_tail(line)
            if not body:
                continue
            if (
                options.get("badfilter")
                or options.get("unsupported")
                or options.get("unknown")
                or options.get("cosmetic")
            ):
                continue
            classified = classify_pattern(body)
            if classified is None:
                continue
            kind, value, source, literal = classified
            if self._options_have_network_semantics(options):
                add_option_rule(kind, value, False, options, source, literal)
                continue
            if kind == "domain":
                domains.add(value)
            elif kind == "substring":
                substrings.add(value.lower())
            elif kind == "regex":
                if len(regexes) >= self._MAX_REGEX_RULES:
                    continue
                regexes.append((re.compile(source, re.IGNORECASE), literal))
        substrings = frozenset(substrings)
        return {
            "domains": domains,
            "whitelist": frozenset(whitelist),
            "substrings": substrings,
            "substring_buckets": self._substring_index(substrings),
            "regexes": tuple(regexes),
            "option_rules": tuple(option_rules),
        }

    _VERDICT_CACHE_LIMIT = 32768

    @staticmethod
    def _domain_suffix_match(host, domain):
        host = (host or "").lower().rstrip(".")
        domain = (domain or "").lower().rstrip(".")
        return bool(host and domain) and (
            host == domain or host.endswith("." + domain)
        )

    def _option_rule_matches(
        self,
        rule,
        url_original,
        url_lower,
        host,
        top_host,
        resource_type,
        is_popup,
        is_third_party,
    ):
        options = rule.get("options") or {}
        effective_type = "popup" if is_popup else (resource_type or "document")
        types = options.get("types") or set()
        neg_types = options.get("neg_types") or set()
        if effective_type == "popup":
            if types:
                # Only an explicit $popup type (or the popup flag) matches
                # popups when the rule lists positive types.
                if "popup" not in types and not options.get("popup"):
                    return False
            elif neg_types and "popup" in neg_types:
                # Negated types only: matches every type except those
                # listed, so popups match unless ~popup was specified.
                return False
            # No type options at all: the rule applies to every type,
            # including popups — this is what makes bare @@ exceptions
            # (and $~type rules) exempt window.open requests.
        else:
            if options.get("popup"):
                return False
            if effective_type in neg_types:
                return False
            if types and effective_type not in types:
                return False
        if options.get("has_domain_option"):
            if not top_host:
                return False
            include = options.get("domains_include") or set()
            exclude = options.get("domains_exclude") or set()
            if include and not any(
                self._domain_suffix_match(top_host, domain) for domain in include
            ):
                return False
            if exclude and any(
                self._domain_suffix_match(top_host, domain) for domain in exclude
            ):
                return False
        third_party = options.get("third_party")
        if (
            third_party is not None
            and (is_third_party is None or bool(is_third_party) != bool(third_party))
        ):
            return False
        match_case = bool(options.get("match_case"))
        haystack = url_original if match_case else url_lower
        kind = rule.get("kind")
        if kind == "domain":
            return self._domain_suffix_match(host, str(rule.get("value") or ""))
        if kind == "substring":
            needle = (
                str(rule.get("value") or "")
                if match_case
                else str(rule.get("value_lower") or rule.get("value") or "").lower()
            )
            return bool(needle) and needle in haystack
        if kind == "regex":
            pattern = rule.get("pattern")
            if pattern is None:
                source = rule.get("pattern_source")
                if not source:
                    return False
                flags = 0 if match_case else re.IGNORECASE
                try:
                    pattern = re.compile(source, flags)
                except re.error:
                    return False
            literal = rule.get("literal")
            if literal and not match_case and literal not in url_lower:
                return False
            if literal and match_case and literal.lower() not in url_lower:
                return False
            return bool(pattern.search(haystack))
        return False

    def is_blocked(
        self,
        url: str,
        *,
        top_url: str | None = None,
        resource_type: str = "document",
        is_popup: bool = False,
    ) -> bool:
        if not self.enabled or not url or len(url) > 65536:
            return False
        with self._rules_lock:
            rules = self._rules
        if not rules:
            return False
        url_original = url.split("#", 1)[0]
        try:
            parsed_original = urlparse(url_original)
            target_original = (
                f"{parsed_original.scheme}://{parsed_original.netloc}"
                f"{parsed_original.path}"
            )
            if parsed_original.query:
                target_original += "?" + parsed_original.query
        except ValueError:
            target_original = url_original
        url_lower = url_original.lower()
        host = ""
        top_host = ""
        try:
            parsed_url = urlparse(url_lower)
            host = (parsed_url.hostname or "").rstrip(".")
            target = (
                f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"
            )
            if parsed_url.query:
                target += "?" + parsed_url.query
        except ValueError:
            target = url_lower
        url_lower = target
        if target_original.lower() == url_original.lower():
            target_original = url_original
        try:
            if top_url:
                top_host = (urlparse(top_url).hostname or "").rstrip(".")
        except ValueError:
            top_host = ""
        is_third_party = None
        if host and top_host:
            is_third_party = not (
                self._domain_suffix_match(host, top_host)
                or self._domain_suffix_match(top_host, host)
            )
        cache_key = (
            url_lower,
            top_host,
            resource_type or "document",
            bool(is_popup),
            is_third_party,
        )
        with self._verdict_lock:
            verdict = self._verdict_cache.get(cache_key)
            if verdict is not None:
                self._verdict_cache.move_to_end(cache_key)
                return verdict
        result = self._check_rules(
            target_original,
            url_lower,
            rules,
            host,
            top_host,
            resource_type,
            is_popup,
            is_third_party,
        )
        with self._verdict_lock:
            self._verdict_cache[cache_key] = result
            self._verdict_cache.move_to_end(cache_key)
            while len(self._verdict_cache) > self._VERDICT_CACHE_LIMIT:
                self._verdict_cache.popitem(last=False)
        return result

    def _check_rules(
        self,
        url_original,
        url_lower,
        rules,
        host="",
        top_host="",
        resource_type="document",
        is_popup=False,
        is_third_party=None,
    ):
        for token in self.adult_patterns:
            if token in url_lower:
                return True
        option_important = []
        option_exceptions = []
        option_blocks = []
        for rule in rules.get("option_rules") or ():
            if rule.get("exception"):
                option_exceptions.append(rule)
            elif (rule.get("options") or {}).get("important"):
                option_important.append(rule)
            else:
                option_blocks.append(rule)
        # ReDoS guard: this runs on the GTK main thread inside
        # decide-policy, so cap total rule-matching time. On expiry the
        # remaining rules are skipped (fail open for blocking purposes)
        # rather than freezing the UI.
        match_deadline = time.monotonic() + 0.25

        def _expired():
            return time.monotonic() > match_deadline

        for rule in option_important:
            if _expired():
                return False
            if self._option_rule_matches(
                rule, url_original, url_lower, host, top_host,
                resource_type, is_popup, is_third_party,
            ):
                return True
        if host:
            labels = host.split(".")
            whitelist = rules.get("whitelist") or ()
            if whitelist:
                for i in range(len(labels) - 1):
                    if ".".join(labels[i:]) in whitelist:
                        return False
        for rule in option_exceptions:
            if _expired():
                return False
            if self._option_rule_matches(
                rule, url_original, url_lower, host, top_host,
                resource_type, is_popup, is_third_party,
            ):
                return False
        if host:
            labels = host.split(".")
            for i in range(len(labels) - 1):
                if ".".join(labels[i:]) in rules["domains"]:
                    return True
        buckets = rules["substring_buckets"]
        ngram = AdBlocker._SUBSTRING_NGRAM
        if buckets and len(url_lower) >= ngram:
            url_mask = 0
            for ch in url_lower:
                url_mask |= 1 << (ord(ch) & 63)
            for i in range(len(url_lower) - ngram + 1):
                for mask, token in buckets.get(
                    url_lower[i:i + ngram], ()
                ):
                    if mask & ~url_mask:
                        continue
                    if token in url_lower:
                        return True
        for pat, literal in rules["regexes"]:
            if literal is not None and literal not in url_lower:
                continue
            # AUDIT: residual ReDoS risk — the build-time guards reject
            # nested quantifiers and >500-char sources, but ABP "*"
            # wildcards translate to ".*", so rules like "a*b*c*" yield
            # ".*.*.*" chains that can backtrack polynomially on a
            # crafted 64KB URL. The literal prefilter above mitigates
            # (regex only runs when its >=4-char literal is present),
            # and this runs on the GTK thread inside decide-policy — a
            # hostile/compromised filter list could still stall the UI.
            if pat.search(url_lower):
                return True
            if _expired():
                return False
        for rule in option_blocks:
            if _expired():
                return False
            if self._option_rule_matches(
                rule, url_original, url_lower, host, top_host,
                resource_type, is_popup, is_third_party,
            ):
                return True
        return False

