"""B2 — парсер правил исключений и матчинг (без БД).

- parse_rules: построчный разбор (ip / cidr / hostname), дедуп по (kind, value),
  ошибки по строкам с номерами (с 1), лимит непустых строк; inline-комментарии
  (`# ...`) отрезаются до разбора, лимит считает строки после очистки;
- ip_matches: матчинг IPv4 по диапазону [ip_lo, ip_hi];
- host_matches: IP ИЛИ hostname (case-insensitive).
"""
from collector.services.exclusions_service import (
    Rule,
    RuleError,
    host_matches,
    ip_matches,
    parse_rules,
)


def test_parse_skips_empty_and_comment_lines():
    rules, errors = parse_rules("\n\n  \n# комментарий\n   # с отступом\n")
    assert rules == []
    assert errors == []


def test_inline_comment_stripped_before_parsing():
    """`10.0.0.5 # office` и `10.0.1.0/24 #range` — правила без ошибок."""
    rules, errors = parse_rules("10.0.0.5 # office\n10.0.1.0/24 #range\n")
    assert errors == []
    assert [(r.kind, r.value) for r in rules] == [
        ("ip", "10.0.0.5"),
        ("cidr", "10.0.1.0/24"),
    ]


def test_line_limit_counts_lines_after_comment_strip():
    """Комментарии (и полные, и inline) не занимают лимит строк."""
    rules, errors = parse_rules("# a\n# b\nh1 # note\nh2\nh3", max_lines=2)
    assert [r.value for r in rules] == ["h1", "h2"]
    assert len(errors) == 1
    assert errors[0].line_no == 5
    assert errors[0].text == "h3"
    assert "2" in errors[0].reason


def test_parse_dedup_keeps_first_in_order():
    rules, errors = parse_rules("host-a\n10.0.0.1\nHOST-A\n10.0.0.1\n10.0.0.2\n")
    assert errors == []
    assert [(r.kind, r.value) for r in rules] == [
        ("hostname", "host-a"),
        ("ip", "10.0.0.1"),
        ("ip", "10.0.0.2"),
    ]


def test_cidr_normalized_to_network_address():
    rules, errors = parse_rules("10.0.0.5/24")
    assert errors == []
    assert rules == [Rule("cidr", "10.0.0.0/24", 167772160, 167772415)]


def test_cidr_boundaries_first_last_and_outside():
    rules, errors = parse_rules("10.0.0.0/24")
    assert errors == []
    assert ip_matches(rules, "10.0.0.0")
    assert ip_matches(rules, "10.0.0.255")
    assert not ip_matches(rules, "9.255.255.255")
    assert not ip_matches(rules, "10.0.1.0")


def test_invalid_cidr_reported_with_line_numbers():
    rules, errors = parse_rules("10.0.0.0/33\nabc/24")
    assert rules == []
    assert [e.line_no for e in errors] == [1, 2]
    for e in errors:
        assert isinstance(e, RuleError)
        assert e.text.strip()
        assert e.reason


def test_invalid_dotted_ip_reported():
    rules, errors = parse_rules("1.2.3.4.5")
    assert rules == []
    assert [e.line_no for e in errors] == [1]
    assert errors[0].text == "1.2.3.4.5"
    assert errors[0].reason


def test_ipv6_rejected_for_cidr_and_plain_address():
    rules, errors = parse_rules("2001:db8::/32\n2001:db8::1")
    assert rules == []
    assert [e.reason for e in errors] == [
        "IPv6 не поддерживается",
        "IPv6 не поддерживается",
    ]
    assert [e.line_no for e in errors] == [1, 2]


def test_hostname_case_insensitive_and_invalid_chars():
    rules, errors = parse_rules("HOST.Example.COM\nbad host\nплохой.хост\n")
    assert [(r.kind, r.value) for r in rules] == [("hostname", "host.example.com")]
    assert [e.line_no for e in errors] == [2, 3]
    assert all("hostname" in e.reason for e in errors)


def test_hostname_length_limits():
    ok = "a" * 253
    too_long = "b" * 254
    rules, errors = parse_rules(ok + "\n" + too_long)
    assert [r.value for r in rules] == [ok]
    assert [e.line_no for e in errors] == [2]
    assert "hostname" in errors[0].reason


def test_line_limit_stops_parsing_rest():
    rules, errors = parse_rules("h1\nh2\nh3\nh4\nh5", max_lines=3)
    assert [r.value for r in rules] == ["h1", "h2", "h3"]
    assert len(errors) == 1
    assert errors[0].line_no == 4
    assert errors[0].text == "h4"
    assert "3" in errors[0].reason


def test_mixed_list_with_dedup_and_error():
    text = (
        "# хосты\n"
        "10.0.0.5/24\n"
        "192.168.1.10\n"
        "\n"
        "SERVER-01\n"
        "10.0.0.5/24\n"
        "999.1.1.1\n"
    )
    rules, errors = parse_rules(text)
    assert [(r.kind, r.value, r.ip_lo, r.ip_hi) for r in rules] == [
        ("cidr", "10.0.0.0/24", 167772160, 167772415),
        ("ip", "192.168.1.10", 3232235786, 3232235786),
        ("hostname", "server-01", None, None),
    ]
    assert [e.line_no for e in errors] == [7]


def test_ip_matches_exact_cidr_and_invalid_input():
    rules, _ = parse_rules("192.168.1.10\n10.0.0.0/24")
    assert ip_matches(rules, "192.168.1.10")
    assert not ip_matches(rules, "192.168.1.11")
    assert ip_matches(rules, "10.0.0.7")
    assert not ip_matches(rules, "garbage")
    assert not ip_matches(rules, "2001:db8::1")


def test_host_matches_by_hostname_and_by_ip():
    rules, _ = parse_rules("10.0.0.0/24\nSERVER-01")
    assert host_matches(rules, "10.0.0.5")
    assert host_matches(rules, "10.0.0.5", "other")  # совпадение по IP
    assert host_matches(rules, "8.8.8.8", "server-01")
    assert host_matches(rules, "8.8.8.8", "SERVER-01")
    assert not host_matches(rules, "8.8.8.8", "other")


def test_host_matches_hostname_none_uses_ip_only():
    rules, _ = parse_rules("10.0.0.0/24\nSERVER-01")
    assert host_matches(rules, "10.0.0.5", None)
    assert not host_matches(rules, "8.8.8.8", None)
