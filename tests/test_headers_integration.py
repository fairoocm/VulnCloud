from unittest.mock import Mock
from scanner import headers


def test_public_scan_requires_authorization():
    result = headers.analyze_headers("https://example.com")

    assert result["success"] is False
    assert "authorization" in result["error"].lower()


def test_public_scan_uses_same_validated_ip(monkeypatch):
    validated_ip = "93.184.216.34"

    monkeypatch.setattr(
        headers,
        "validate_target_with_ip",
        lambda url: (True, "Approved", validated_ip)
    )

    def fake_http(url, pinned_ip=None, allow_redirects=False):
        assert pinned_ip == validated_ip
        assert allow_redirects is True
        return {
            "status_code": 200,
            "headers": {},
            "target": url
        }

    def fake_tls(hostname, pinned_ip=None):
        assert hostname == "example.com"
        assert pinned_ip == validated_ip
        return {"success": True, "verification": "Valid"}

    monkeypatch.setattr(headers, "safe_https_headers", fake_http)
    monkeypatch.setattr(headers, "check_certificate", fake_tls)
    monkeypatch.setattr(headers, "calculate_security_score", lambda h, tls: 50)
    monkeypatch.setattr(headers, "generate_recommendations", lambda h, tls, target: [])

    result = headers.analyze_headers(
        "https://example.com",
        authorized=True
    )

    assert result["success"] is True
    assert result["status_code"] == 200
    assert result["score"] == 50


def test_public_scan_rejects_unapproved_target(monkeypatch):
    monkeypatch.setattr(
        headers,
        "validate_target_with_ip",
        lambda url: (False, "Target not authorized", None)
    )

    result = headers.analyze_headers(
        "https://example.com",
        authorized=True
    )

    assert result["success"] is False
    assert "authorized" in result["error"].lower()


def test_local_demo_scan(monkeypatch):
    response = Mock()
    response.status_code = 200
    response.headers = {
        "Content-Security-Policy": "default-src 'self'"
    }

    monkeypatch.setattr(
        headers.requests,
        "get",
        lambda *args, **kwargs: response
    )

    monkeypatch.setattr(headers, "calculate_security_score", lambda h, tls: 25)
    monkeypatch.setattr(headers, "generate_recommendations", lambda h, tls, target: [])

    result = headers.analyze_headers("http://localhost:5000")

    assert result["success"] is True
    assert result["status_code"] == 200
    assert result["tls"] is None
    response.close.assert_called_once()

def test_redirect_destination_is_revalidated_before_following(monkeypatch):
    validation_calls = []
    http_calls = []

    def fake_validate(url):
        validation_calls.append(url)

        if url == "https://example.com/start":
            return True, "Approved", "93.184.216.34"

        return False, "Redirect destination is not approved.", None

    def fake_https(url, pinned_ip=None, allow_redirects=False):
        http_calls.append(url)

        return {
            "status_code": 302,
            "headers": {},
            "location": "https://internal.example/",
            "target": url,
        }

    monkeypatch.setattr(
        headers, "validate_target_with_ip", fake_validate
    )
    monkeypatch.setattr(
        headers, "safe_https_headers", fake_https
    )

    result = headers.analyze_headers(
        "https://example.com/start",
        authorized=True,
    )

    assert result["success"] is False
    assert "not approved" in result["error"].lower()

    assert validation_calls == [
        "https://example.com/start",
        "https://internal.example/",
    ]

    # The rejected destination must never receive an HTTP request.
    assert http_calls == ["https://example.com/start"]

def test_public_scan_rejects_excessive_redirects(monkeypatch):
    validation_calls = []
    request_calls = []

    def fake_validate(url):
        validation_calls.append(url)
        return True, "Approved", "93.184.216.34"

    locations = [
        "https://example.com/one",
        "https://example.com/two",
        "https://example.com/three",
        "https://example.com/four",
    ]

    def fake_https(url, pinned_ip=None, allow_redirects=False):
        request_calls.append(url)
        return {
            "status_code": 302,
            "headers": {},
            "location": locations[len(request_calls) - 1],
            "target": url,
        }

    monkeypatch.setattr(headers, "validate_target_with_ip", fake_validate)
    monkeypatch.setattr(headers, "safe_https_headers", fake_https)

    result = headers.analyze_headers(
        "https://example.com/start",
        authorized=True,
    )

    assert result["success"] is False
    assert "maximum of 3 redirects" in result["error"].lower()
    assert len(request_calls) == 4
    assert len(validation_calls) == 4
    assert "https://example.com/four" not in request_calls