"""Offline dashboard and Content Security Policy tests."""

import re

from pathlib import Path

import pytest

from dashboard.web_app import create_app


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def client(tmp_path):
    app = create_app(
        db_path=tmp_path / "offline_dashboard.db"
    )

    app.config["TESTING"] = True

    return app.test_client()


@pytest.mark.parametrize(
    "endpoint",
    [
        "/",
        "/events",
        "/alerts",
        "/analytics",
        "/health",
        "/api/stats",
        "/api/analytics",
        "/missing-page",
    ],
)
def test_csp_header_present(client, endpoint):
    response = client.get(endpoint)

    assert "Content-Security-Policy" in response.headers


@pytest.mark.parametrize(
    "directive",
    [
        "default-src 'none'",
        "script-src 'self'",
        "script-src-attr 'none'",
        "connect-src 'self'",
        "object-src 'none'",
        "frame-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "worker-src 'none'",
    ],
)
def test_csp_directives(client, directive):
    response = client.get("/")

    policy = response.headers[
        "Content-Security-Policy"
    ]

    directives = {
        item.strip()
        for item in policy.split(";")
    }

    assert directive in directives


def test_inline_javascript_not_allowed(client):
    response = client.get("/")

    policy = response.headers[
        "Content-Security-Policy"
    ]

    script_directives = [
        item.strip()
        for item in policy.split(";")
        if item.strip().startswith("script-src")
    ]

    assert script_directives

    for directive in script_directives:
        assert "'unsafe-inline'" not in directive
        assert "'unsafe-eval'" not in directive


def test_chart_library_available(client):
    response = client.get(
        "/static/vendor/chart.umd.js"
    )

    assert response.status_code == 200
    assert len(response.data) > 10000
    assert b"4.4.8" in response.data[:4096]


def test_analytics_uses_local_chart_library(client):
    response = client.get("/analytics")

    assert response.status_code == 200

    html = response.get_data(as_text=True)

    assert "/static/vendor/chart.umd.js" in html
    assert "cdn.jsdelivr.net" not in html


def test_event_filter_script_available(client):
    response = client.get(
        "/static/js/event_filters.js"
    )

    assert response.status_code == 200
    assert b"addEventListener" in response.data
    assert b"requestSubmit" in response.data


def test_event_filters_use_external_handlers(client):
    response = client.get("/events")

    assert response.status_code == 200

    html = response.get_data(as_text=True)

    assert html.count('data-auto-submit="true"') == 2
    assert "/static/js/event_filters.js" in html
    assert 'onchange="this.form.submit()"' not in html


def test_chart_license_present():
    license_path = (
        ROOT
        / "packaging"
        / "licenses"
        / "Chart.js-4.4.8-LICENSE.txt"
    )

    assert license_path.is_file()

    content = license_path.read_text(
        encoding="utf-8-sig"
    )

    assert "MIT" in content
    assert "Permission is hereby granted" in content


def test_chart_license_in_generated_notices():
    notices = (
        ROOT / "THIRD_PARTY_NOTICES.txt"
    ).read_text(encoding="utf-8-sig")

    assert "Chart.js-4.4.8-LICENSE.txt" in notices

    original = (
        ROOT
        / "packaging"
        / "licenses"
        / "Chart.js-4.4.8-LICENSE.txt"
    ).read_text(encoding="utf-8-sig")

    assert original.strip() in notices


def test_templates_have_no_external_scripts():
    for path in (
        ROOT / "dashboard" / "templates"
    ).rglob("*.html"):

        content = path.read_text(
            encoding="utf-8-sig"
        )

        assert not re.search(
            r"""<script\b[^>]*\bsrc\s*=\s*["'](?:https?:)?//""",
            content,
            flags=re.IGNORECASE,
        ), str(path)


def test_templates_have_no_inline_event_handlers():
    for path in (
        ROOT / "dashboard" / "templates"
    ).rglob("*.html"):

        content = path.read_text(
            encoding="utf-8-sig"
        )

        assert not re.search(
            r"""\s+on[a-z]+\s*=\s*["']""",
            content,
            flags=re.IGNORECASE,
        ), str(path)
