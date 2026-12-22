from types import SimpleNamespace

import pytest

from loginllama.ip_extractor import IPExtractor


def django(meta):
    return SimpleNamespace(META=meta)


def flask(headers, remote="203.0.113.9"):
    return SimpleNamespace(headers=headers, environ={"REMOTE_ADDR": remote})


def test_no_request_gives_no_ip():
    assert IPExtractor.extract(None) is None


def test_forged_forwarded_for_is_ignored_by_default():
    request = flask({"X-Forwarded-For": "198.51.100.7, 8.8.8.8"})

    assert IPExtractor.extract(request) == "203.0.113.9"


def test_forwarding_headers_are_ignored_by_default():
    request = flask(
        {
            "CF-Connecting-IP": "198.51.100.7",
            "X-Real-IP": "198.51.100.7",
            "True-Client-IP": "198.51.100.7",
        }
    )

    assert IPExtractor.extract(request) == "203.0.113.9"


@pytest.mark.parametrize(
    "source,header",
    [
        ("cloudflare", "CF-Connecting-IP"),
        ("vercel", "X-Real-IP"),
        ("fly", "Fly-Client-IP"),
        ({"header": "X-My-IP"}, "X-My-IP"),
    ],
)
def test_named_sources_read_one_header(source, header):
    request = flask({"X-Forwarded-For": "198.51.100.7", header: "1.1.1.1"})

    assert IPExtractor.extract(request, source) == "1.1.1.1"


def test_named_source_with_invalid_value_gives_none():
    request = flask({"CF-Connecting-IP": "not-an-ip"})

    assert IPExtractor.extract(request, "cloudflare") is None


def test_trusted_proxies_counts_from_the_right():
    request = flask({"X-Forwarded-For": "198.51.100.7, 1.1.1.1, 2.2.2.2"})

    assert IPExtractor.extract(request, {"trusted_proxies": 1}) == "2.2.2.2"
    assert IPExtractor.extract(request, {"trusted_proxies": 2}) == "1.1.1.1"


def test_trusted_proxies_beyond_the_chain_never_reads_the_first_entry():
    request = flask({"X-Forwarded-For": "198.51.100.7"})

    assert IPExtractor.extract(request, {"trusted_proxies": 2}) is None


def test_django_reads_meta_headers_for_a_named_source():
    request = django({"HTTP_CF_CONNECTING_IP": "8.8.8.8", "REMOTE_ADDR": "5.5.5.5"})

    assert IPExtractor.extract(request, "cloudflare") == "8.8.8.8"


def test_django_ignores_forwarded_for_by_default():
    request = django({"HTTP_X_FORWARDED_FOR": "8.8.8.8", "REMOTE_ADDR": "5.5.5.5"})

    assert IPExtractor.extract(request) == "5.5.5.5"


def test_django_direct_ip_fallback():
    assert IPExtractor.extract(django({"REMOTE_ADDR": "5.5.5.5"})) == "5.5.5.5"


def test_flask_direct_ip_from_environ():
    assert IPExtractor.extract(flask({})) == "203.0.113.9"


def test_fastapi_direct_ip_from_client_host():
    request = SimpleNamespace(
        headers={}, client=SimpleNamespace(host="6.6.6.6"), url="http://x"
    )

    assert IPExtractor.extract(request) == "6.6.6.6"


def test_generic_remote_addr_fallback():
    assert IPExtractor.extract(SimpleNamespace(remote_addr="4.4.4.4")) == "4.4.4.4"


def test_fastapi_without_client_and_no_other_source_gives_none():
    assert IPExtractor.extract(SimpleNamespace(headers={}, client=None)) is None


def test_object_with_nothing_gives_none():
    assert IPExtractor.extract(SimpleNamespace()) is None


@pytest.mark.parametrize(
    "ip,expected",
    [
        ("8.8.8.8", True),
        ("2001:db8::1", True),
        ("256.1.1.1", False),
        ("not-an-ip", False),
    ],
)
def test_ip_validation(ip, expected):
    assert IPExtractor._is_valid_ip(ip) is expected
