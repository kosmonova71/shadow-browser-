import os

from adblocker import AdBlocker
from url_policy import unique_filepath


def _rules(substrings=()):
    return {
        "domains": set(),
        "whitelist": set(),
        "substrings": frozenset(substrings),
        "regexes": (),
    }


def test_content_blocker_fingerprint_includes_substrings():
    blocker = AdBlocker()
    assert blocker._rules_fingerprint(_rules({"ads.example"})) != blocker._rules_fingerprint(
        _rules({"tracker.example"})
    )


def test_content_blocker_rejects_non_ascii_url_filter():
    blocker = AdBlocker()
    assert not blocker._url_filter_yarr_safe("ads-€.example")
    assert not blocker._url_filter_yarr_safe("ads\n.example")


def test_unique_filepath_avoids_in_progress_download(tmp_path):
    part_path = tmp_path / "report.pdf.part"
    part_path.write_bytes(b"partial")
    assert os.path.basename(unique_filepath(tmp_path, "report.pdf")) == "report_1.pdf"


def _blocker_with_rules(lines):
    blocker = AdBlocker()
    blocker._rules = blocker._build_rules(lines)
    blocker._verdict_cache.clear()
    return blocker


def test_abp_type_options_limit_blocking_to_matching_resource():
    blocker = _blocker_with_rules(["||tracker.example^$script"])
    assert blocker.is_blocked(
        "https://tracker.example/x.js", resource_type="script"
    )
    assert not blocker.is_blocked(
        "https://tracker.example/page", resource_type="document"
    )


def test_abp_popup_option_only_blocks_popup_requests():
    blocker = _blocker_with_rules(["||popup.example^$popup"])
    assert blocker.is_blocked(
        "https://popup.example/", resource_type="popup", is_popup=True
    )
    assert not blocker.is_blocked(
        "https://popup.example/", resource_type="document"
    )


def test_abp_domain_and_third_party_options_use_page_context():
    blocker = _blocker_with_rules(
        [
            "||domain.example^$domain=site.example",
            "||third.example^$third-party",
        ]
    )
    assert blocker.is_blocked(
        "https://domain.example/x",
        resource_type="script",
        top_url="https://site.example/",
    )
    assert not blocker.is_blocked(
        "https://domain.example/x",
        resource_type="script",
        top_url="https://other.example/",
    )
    assert blocker.is_blocked(
        "https://third.example/x",
        resource_type="script",
        top_url="https://site.example/",
    )
    assert not blocker.is_blocked(
        "https://third.example/x",
        resource_type="script",
        top_url="https://third.example/",
    )


def test_generic_exception_rules_cover_popup_requests():
    blocker = _blocker_with_rules(
        ["||y.com^$popup", "@@/allowed-path/"]
    )
    assert not blocker.is_blocked(
        "https://y.com/allowed-path/1",
        resource_type="popup",
        is_popup=True,
        top_url="https://top.com/",
    )
    assert blocker.is_blocked(
        "https://y.com/other",
        resource_type="popup",
        is_popup=True,
        top_url="https://top.com/",
    )


def test_negated_type_rules_cover_popups():
    blocker = _blocker_with_rules(["||z.com^$~script"])
    assert blocker.is_blocked(
        "https://z.com/open",
        resource_type="popup",
        is_popup=True,
        top_url="https://top.com/",
    )
    assert not blocker.is_blocked(
        "https://z.com/app.js",
        resource_type="script",
        top_url="https://top.com/",
    )


def test_document_typed_rules_do_not_match_popups():
    blocker = _blocker_with_rules(["||w.com^$document"])
    assert not blocker.is_blocked(
        "https://w.com/open",
        resource_type="popup",
        is_popup=True,
        top_url="https://top.com/",
    )


def test_abp_exception_options_only_whitelist_matching_context():
    blocker = _blocker_with_rules(
        ["||ads.example^", "@@||ads.example^$document"]
    )
    assert not blocker.is_blocked(
        "https://ads.example/page", resource_type="document"
    )
    assert blocker.is_blocked(
        "https://ads.example/app.js", resource_type="script"
    )


def test_abp_badfilter_and_cosmetic_rules_are_not_network_blocks():
    blocker = _blocker_with_rules(
        [
            "||badfilter.example^$badfilter",
            "||cosmetic.example^$elemhide",
        ]
    )
    assert not blocker.is_blocked(
        "https://badfilter.example/", resource_type="document"
    )
    assert not blocker.is_blocked(
        "https://cosmetic.example/", resource_type="document"
    )


def test_content_blocker_emits_resource_types_for_option_rules():
    blocker = _blocker_with_rules(
        ["||tracker.example^$script", "@@||ads.example^$document"]
    )
    rules = blocker._build_content_blocker_rules(blocker._rules)
    tracker = next(
        rule for rule in rules
        if "tracker" in rule["trigger"]["url-filter"]
        and rule["action"]["type"] == "block"
    )
    assert tracker["trigger"]["resource-type"] == ["script"]
    ads = next(
        rule for rule in rules
        if "ads" in rule["trigger"]["url-filter"]
        and rule["action"]["type"] == "ignore-previous-rules"
    )
    assert ads["trigger"]["resource-type"] == ["document"]


def test_content_blocker_emits_domain_load_type_and_case_triggers():
    blocker = _blocker_with_rules(
        [
            "||domain.example^$domain=site.example",
            "||third.example^$third-party",
            "||case.example^$match-case",
        ]
    )
    rules = blocker._build_content_blocker_rules(blocker._rules)

    def trigger_for(fragment):
        return next(
            rule["trigger"] for rule in rules
            if fragment in rule["trigger"]["url-filter"]
            and rule["action"]["type"] == "block"
        )

    assert trigger_for("domain")["if-domain"] == ["site.example"]
    assert trigger_for("third")["load-type"] == ["third-party"]
    assert trigger_for("case")["url-filter-is-case-sensitive"] is True
