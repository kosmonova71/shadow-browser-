"""JavaScript payloads injected into web pages via WebKit user scripts.

These were extracted from shadowbrowser.py and adblocker.py so the injected
scripts live in one place. All strings are plain JavaScript source; they are
whitespace-insensitive, so they are stored dedented at column 0.
"""

WAU_TRACKER_REMOVAL_JS = """
(function() {
    var wauScript = document.getElementById('_wau3wa');
    if (wauScript) {
        var parentDiv = wauScript.parentElement;
        if (parentDiv && parentDiv.style && parentDiv.style.display === 'none') {
            parentDiv.remove();
        } else {
            wauScript.remove();
        }
    }
    var scripts = document.getElementsByTagName('script');
    for (var i = scripts.length - 1; i >= 0; i--) {
        var src = scripts[i].getAttribute('src');
        if (src && src.indexOf('waust.at') !== -1) {
            scripts[i].remove();
        }
    }
})();
"""

PAGE_CLEANUP_JS = """
document.querySelectorAll('a').forEach(a => {
    if (!a.textContent.trim() && !a.innerHTML.trim() && a.attributes.length === 0) {
        a.remove();
    }
});
"""

ADWARE_CLEANER_JS = """
(function() {
    const playerSelectors = [
        '[class*="player" i]',
        '[id*="player" i]',
        '[class*="video" i]',
        '[id*="video" i]',
        '[class*="media" i]',
        '[id*="media" i]',
        'video', 'audio', 'object', 'embed',
        '[class*="jwplayer" i]',
        '[class*="vjs-" i]',
        '[class*="video-js" i]',
        '[class*="mejs-" i]',
        '[class*="flowplayer" i]',
        '[class*="plyr" i]',
        '[class*="shaka-" i]',
        '[class*="dash-" i]',
        '[class*="hls-" i]',
        '[class*="youtube" i]',
        '[class*="vimeo" i]',
        '[class*="netflix" i]',
        '[class*="hulu" i]',
        '[class*="amazon" i]',
        '[class*="disney" i]',
        '[class*="crunchyroll" i]',
        '[class*="funimation" i]',
        '[class*="tubi" i]',
        '[class*="peacock" i]',
        '[class*="paramount" i]',
        '[class*="hbomax" i]',
        '[class*="roku" i]',
        '[class*="twitch" i]',
        '[class*="kick" i]',
        '[class*="tiktok" i]',
        '[class*="instagram" i]',
        '[class*="facebook" i]',
        '[class*="twitter" i]',
        '[class*="snapchat" i]',
        '[class*="linkedin" i]',
        '[class*="pinterest" i]',
        '[class*="reddit" i]',
        '[class*="tumblr" i]',
        '[class*="discord" i]',
        '[class*="mixer" i]',
        '[class*="beam" i]',
        '[class*="hitbox" i]',
        '[class*="smashcast" i]',
        '[class*="azubu" i]',
        '[class*="dailymotion" i]',
        '[class*="vevo" i]',
        '[class*="mtv" i]',
        '[class*="vh1" i]'
    ];
    const whitelistedClasses = [
        'java', 'javaplayer', 'javaplugin', 'jvplayer', 'jwplayer',
        'video', 'player', 'mediaplayer', 'html5-video-player',
        'vjs-', 'mejs-', 'flowplayer', 'plyr', 'mediaelement',
        'shaka-', 'dash-', 'hls-', 'video-js',
        'youtube', 'vimeo', 'netflix', 'hulu', 'amazon', 'disney',
        'crunchyroll', 'funimation', 'tubi', 'peacock', 'paramount',
        'hbomax', 'max', 'roku', 'twitch', 'kick', 'tiktok', 'instagram',
        'facebook', 'twitter', 'snapchat', 'linkedin', 'pinterest',
        'reddit', 'tumblr', 'discord', 'dailymotion', 'vevo', 'mtv', 'vh1',
        'mute', 'pause', 'stop', 'cancel'
    ];
    function classMatchesWhitelist(className) {
        const norm = '-' + className.toLowerCase().replace(/[^a-z0-9]+/g, '-') + '-';
        for (const entry of whitelistedClasses) {
            const e = entry.toLowerCase();
            if (e.endsWith('-')) {
                if (norm.indexOf('-' + e) !== -1) return true;
            } else if (norm.indexOf('-' + e + '-') !== -1) {
                return true;
            }
        }
        return false;
    }
    const blockedSelectors = [
        'iframe[src*="doubleclick.net" i]',
        'iframe[src*="googlesyndication.com" i]',
        'iframe[src*="adsystem.amazon" i]',
        'iframe[src*="adsystem" i]',
        'div[class*="ad-container" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])',
        'div[class*="ad_wrapper" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])',
        'div[class*="ad-wrapper" i]:not([class*="player" i]):not([class*="video" i]):not([class*="media" i])'
    ];
    function isInPlayer(element) {
        let parent = element;
        while (parent) {
            if (playerSelectors.some(selector => parent.matches && parent.matches(selector))) {
                return true;
            }
            parent = parent.parentElement;
        }
        return false;
    }
    function hasPlayerClass(element) {
        let parent = element;
        while (parent) {
            const classList = parent.classList || [];
            for (const className of classList) {
                if (classMatchesWhitelist(className)) {
                    return true;
                }
            }
            parent = parent.parentElement;
        }
        return false;
    }
    function removeAds() {
        blockedSelectors.forEach(selector => {
            try {
                document.querySelectorAll(selector).forEach(el => {
                    if (el.isConnected && el.getClientRects().length && !isInPlayer(el) && !hasPlayerClass(el)) {
                        if (!el.querySelector('video, audio, object, embed')) {
                            el.remove();
                        }
                    }
                });
            } catch (e) {
                console.warn('Error in ad blocker:', e);
            }
        });
    }
    document.addEventListener('DOMContentLoaded', removeAds);
    let adScanTimer = null;
    const scheduleAdScan = () => {
        if (adScanTimer !== null) return;
        adScanTimer = setTimeout(() => {
            adScanTimer = null;
            removeAds();
        }, 150);
    };
    const observer = new MutationObserver(scheduleAdScan);
    observer.observe(document.body || document.documentElement, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['class', 'id', 'src', 'style']
    });
})();
"""

REMOVE_MALICIOUS_LINKS_JS = """
function sanitizeLinks() {
    document.querySelectorAll('a[href]').forEach(link => {
        const href = (link.getAttribute('href') || '').trim().toLowerCase();
        if (!href.startsWith('javascript:') || href.startsWith('javascript:void(0)')) return;
        ['onclick', 'onmousedown', 'onmouseup', 'onpointerdown', 'onpointerup'].forEach(attr => link.removeAttribute(attr));
        link.href = '#';
        link.title = 'Potentially harmful link blocked';
    });
}
document.addEventListener('DOMContentLoaded', sanitizeLinks);
let linkScanTimer = null;
const scheduleLinkScan = () => {
    if (linkScanTimer !== null) return;
    linkScanTimer = setTimeout(() => {
        linkScanTimer = null;
        sanitizeLinks();
    }, 150);
};
const observer = new MutationObserver(scheduleLinkScan);
observer.observe(document.body || document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['href']
});
"""

BIOMETRICS_BLOCK_JS = """
(function() {
    if (navigator.credentials) {
        const originalGet = navigator.credentials.get;
        const originalCreate = navigator.credentials.create;
        navigator.credentials.get = function(options) {
            if (options && options.publicKey) {
                return Promise.reject(new DOMException("Biometric login blocked by user", "NotAllowedError"));
            }
            return originalGet.apply(this, arguments);
        };
        navigator.credentials.create = function(options) {
            if (options && options.publicKey) {
                return Promise.reject(new DOMException("Biometric credential creation blocked", "NotAllowedError"));
            }
            return originalCreate.apply(this, arguments);
        };
    }
})();
"""

DNT_SCRIPT_JS = """
Object.defineProperty(navigator, 'doNotTrack', {
    get: function() { return '1'; }
});
"""

# Kept as a raw string: adblocker.py substitutes __WHITELIST_JSON__ before
# injecting this script.
ADBLOCK_SCRIPT_JS = r"""
(function() {
    const selectorsToHide = [
        '.ad', '.ads', '.advert', '.advertisement', '.promo', '.sponsored',
        '[id^="google_ads_"]',
        'div[class^="adsbygoogle"]',
        'ins.adsbygoogle',
        'iframe[src*="doubleclick.net"]',
        'iframe[src*="googlesyndication.com"]',
        'iframe[src*="adservice.google."]',
        '[src*="cdn.creative-sb1.com"]',
        '[src*="cdn.storageimagedisplay.com"]'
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
        let hostname = '';
        try {
            hostname = new URL(url, location.href).hostname.toLowerCase();
        } catch (e) {
            hostname = String(url).toLowerCase();
        }
        for (let i = 0; i < whitelist.length; i++) {
            const domain = String(whitelist[i]).toLowerCase();
            if (hostname === domain || hostname.endsWith('.' + domain)) {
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
    window.XMLHttpRequest.prototype = OriginalXHR.prototype;
    Object.setPrototypeOf(window.XMLHttpRequest, OriginalXHR);
    ['UNSENT', 'OPENED', 'HEADERS_RECEIVED', 'LOADING', 'DONE'].forEach(name => {
        if (OriginalXHR[name] !== undefined) window.XMLHttpRequest[name] = OriginalXHR[name];
        if (OriginalXHR.prototype[name] !== undefined) window.XMLHttpRequest.prototype[name] = OriginalXHR.prototype[name];
    });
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
    if (typeof document.addEventListener === 'function') {
        document.addEventListener('DOMContentLoaded', hideElements);
    }
    let hideTimer = null;
    const scheduleHide = () => {
        if (hideTimer !== null) return;
        hideTimer = setTimeout(() => {
            hideTimer = null;
            hideElements();
        }, 250);
    };
    const observerTarget = document.body || document.documentElement;
    if (observerTarget) {
        const observer = new MutationObserver(scheduleHide);
        observer.observe(observerTarget, {
            childList: true,
            subtree: true,
            attributes: true,
            attributeFilter: ['class', 'id', 'src', 'style']
        });
    }
})();
"""

# Kept as a raw string: shadowbrowser.py substitutes __MASK_LAT__,
# __MASK_LON__ and __MASK_ACCURACY__ before injecting this script.
GEOLOCATION_MASK_JS = r"""
(function() {
    'use strict';
    var FAKE_LAT = __MASK_LAT__;
    var FAKE_LON = __MASK_LON__;
    var FAKE_ACCURACY = __MASK_ACCURACY__;

    function makePosition() {
        var coords = {
            latitude: FAKE_LAT,
            longitude: FAKE_LON,
            altitude: null,
            altitudeAccuracy: null,
            accuracy: FAKE_ACCURACY,
            heading: null,
            speed: null,
            toJSON: function() {
                return {
                    latitude: FAKE_LAT,
                    longitude: FAKE_LON,
                    altitude: null,
                    altitudeAccuracy: null,
                    accuracy: FAKE_ACCURACY,
                    heading: null,
                    speed: null
                };
            }
        };
        return { coords: coords, timestamp: Date.now() };
    }

    function asyncSuccess(cb, position) {
        setTimeout(function() {
            try { cb(position); } catch (e) {}
        }, 20 + Math.random() * 120);
    }

    var watchIds = {};
    var nextWatchId = 1;

    function fakeGetCurrentPosition(success, error, options) {
        if (typeof success !== 'function') return;
        asyncSuccess(success, makePosition());
    }

    function fakeWatchPosition(success, error, options) {
        if (typeof success !== 'function') return 0;
        var id = nextWatchId++;
        watchIds[id] = setInterval(function() {
            try { success(makePosition()); } catch (e) {}
        }, 30000 + Math.random() * 30000);
        asyncSuccess(success, makePosition());
        return id;
    }

    function fakeClearWatch(watchId) {
        if (watchIds[watchId]) {
            clearInterval(watchIds[watchId]);
            delete watchIds[watchId];
        }
    }

    var geo = navigator.geolocation;
    if (geo) {
        var overrides = {
            getCurrentPosition: fakeGetCurrentPosition,
            watchPosition: fakeWatchPosition,
            clearWatch: fakeClearWatch
        };
        Object.keys(overrides).forEach(function(key) {
            try {
                Object.defineProperty(geo, key, {
                    value: overrides[key],
                    writable: true,
                    configurable: true
                });
            } catch (e) {
                try { geo[key] = overrides[key]; } catch (e2) {}
            }
        });
    } else {
        try {
            Object.defineProperty(navigator, 'geolocation', {
                value: {
                    getCurrentPosition: fakeGetCurrentPosition,
                    watchPosition: fakeWatchPosition,
                    clearWatch: fakeClearWatch
                },
                configurable: true
            });
        } catch (e) {}
    }

    if (navigator.permissions && navigator.permissions.query) {
        try {
            var origQuery = navigator.permissions.query.bind(navigator.permissions);
            var fakeQuery = function(desc) {
                if (desc && desc.name === 'geolocation') {
                    return Promise.resolve({
                        state: 'granted',
                        name: 'geolocation',
                        onchange: null,
                        addEventListener: function() {},
                        removeEventListener: function() {},
                        dispatchEvent: function() { return false; }
                    });
                }
                return origQuery(desc);
            };
            try {
                Object.defineProperty(navigator.permissions, 'query', {
                    value: fakeQuery,
                    writable: true,
                    configurable: true
                });
            } catch (e) {
                navigator.permissions.query = fakeQuery;
            }
        } catch (e) {}
    }
})();
"""

VOID_LINK_CLICK_JS = r"""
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
                    if (match && typeof window.dbneg === 'function') {
                        const id = match[1];
                        const url = window.dbneg(id);
                        if (url && url !== 'about:blank' && url !== window.location.href) {
                            if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.voidLinkClicked) {
                                // AUDIT: the session token lives in
                                // page-world script; WebKitGTK user
                                // scripts share the page's JS world, so
                                // hostile page JS could wrap postMessage
                                // and recover it, then forge
                                // voidLinkClicked messages. Bounded by
                                // URL policy + the 0.5s open throttle —
                                // obfuscation, not authentication.
                                window.webkit.messageHandlers.voidLinkClicked.postMessage(JSON.stringify({t: "__VOID_MSG_TOKEN__", url: url}));
                            }
                        }
                    }
                }
            }
        }
    }, true);
})();
"""
