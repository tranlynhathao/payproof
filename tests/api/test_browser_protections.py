"""TH-13 browser-side attacks: headers that limit script, framing and leakage."""

EXPECTED = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def test_page_and_api_send_protective_headers(anonymous):
    for path in ("/", "/api/me"):
        r = anonymous.get(path)
        for header, value in EXPECTED.items():
            assert value in r.headers.get(header, ""), (path, header)
        assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
        assert r.headers.get("X-Request-Id")


def test_api_responses_are_not_cached(alice):
    r = alice.get("/api/me")
    assert "no-store" in r.headers.get("Cache-Control", "")


def test_page_has_no_inline_script(anonymous):
    html = anonymous.get("/").text
    assert "<script src=" in html
    assert "<script>" not in html and "onclick=" not in html.lower()
