"""Regression tests for local dashboard security."""

import re
from datetime import datetime

import pytest

from dashboard.web_app import create_app
from database.db_manager import (
    save_alerts,
    get_alert_management_summary,
)


@pytest.fixture
def environment(tmp_path):
    db_path = tmp_path / "dashboard_security.db"

    app = create_app(db_path=db_path)
    app.config["TESTING"] = True

    save_alerts(
        [{
            "alert_type": "POSSIBLE_BRUTE_FORCE",
            "severity": "HIGH",
            "risk_score": 65,
            "source_ip": "192.0.2.10",
            "target_account": "test-user",
            "failed_attempts": 5,
            "first_attempt": datetime(2026, 1, 1, 10, 0),
            "last_attempt": datetime(2026, 1, 1, 10, 1),
            "description": "Synthetic security test alert.",
        }],
        db_path,
    )

    return app, app.test_client(), db_path


def get_token(client):
    response = client.get("/alerts/1")

    assert response.status_code == 200

    match = re.search(
        r'name="csrf_token" value="([a-f0-9]{64})"',
        response.get_data(as_text=True),
    )

    assert match is not None

    return match.group(1)


def assert_alert_unchanged(db_path):
    summary = get_alert_management_summary(db_path)

    assert summary["OPEN"] == 1
    assert summary["INVESTIGATING"] == 0


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "localhost:5000",
        "127.0.0.1",
        "127.0.0.1:51245",
    ],
)
def test_trusted_hosts(environment, host):
    _, client, _ = environment

    response = client.get(
        "/health",
        headers={"Host": host},
    )

    assert response.status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "example.com",
        "example.com:5000",
        "127.0.0.1.example.com",
        "localhost.example.com",
        "192.168.1.10",
        "0.0.0.0",
    ],
)
def test_untrusted_hosts(environment, host):
    _, client, _ = environment

    response = client.get(
        "/health",
        headers={"Host": host},
    )

    assert response.status_code == 400


@pytest.mark.parametrize(
    "endpoint",
    [
        "/",
        "/alerts",
        "/alerts/1",
        "/events",
        "/analytics",
        "/health",
        "/api/stats",
        "/api/alerts",
        "/api/analytics",
        "/static/css/style.css",
        "/missing-page",
    ],
)
def test_security_headers(environment, endpoint):
    _, client, _ = environment

    response = client.get(endpoint)

    assert response.headers["X-Frame-Options"] == "DENY"

    assert (
        response.headers["X-Content-Type-Options"]
        == "nosniff"
    )

    assert (
        response.headers["Referrer-Policy"]
        == "no-referrer"
    )

    assert (
        response.headers["Cross-Origin-Resource-Policy"]
        == "same-origin"
    )

    assert response.headers["Cache-Control"] == "no-store"

    assert "camera=()" in response.headers["Permissions-Policy"]


def test_missing_csrf_token(environment):
    _, client, db_path = environment

    get_token(client)

    response = client.post(
        "/alerts/1/update",
        data={"status": "INVESTIGATING"},
    )

    assert response.status_code == 403
    assert_alert_unchanged(db_path)


@pytest.mark.parametrize(
    "token",
    [
        "",
        "invalid",
        "0" * 64,
        "x" * 1000,
        "\u00e9" * 64,
    ],
)
def test_invalid_csrf_token(environment, token):
    _, client, db_path = environment

    get_token(client)

    response = client.post(
        "/alerts/1/update",
        data={
            "csrf_token": token,
            "status": "INVESTIGATING",
        },
    )

    assert response.status_code == 403
    assert_alert_unchanged(db_path)


def test_valid_csrf_token(environment):
    _, client, db_path = environment

    response = client.post(
        "/alerts/1/update",
        data={
            "csrf_token": get_token(client),
            "status": "INVESTIGATING",
            "notes": "Authorized synthetic update.",
        },
        headers={
            "Origin": "http://localhost",
            "Sec-Fetch-Site": "same-origin",
        },
    )

    assert response.status_code == 302

    summary = get_alert_management_summary(db_path)

    assert summary["INVESTIGATING"] == 1


@pytest.mark.parametrize(
    "origin",
    [
        "https://example.com",
        "http://localhost:9999",
        "http://127.0.0.1",
        "null",
    ],
)
def test_cross_origin_rejected(environment, origin):
    _, client, db_path = environment

    response = client.post(
        "/alerts/1/update",
        data={
            "csrf_token": get_token(client),
            "status": "INVESTIGATING",
        },
        headers={"Origin": origin},
    )

    assert response.status_code == 403
    assert_alert_unchanged(db_path)


@pytest.mark.parametrize(
    "fetch_site",
    ["cross-site", "same-site"],
)
def test_cross_site_submission_rejected(
    environment,
    fetch_site,
):
    _, client, db_path = environment

    response = client.post(
        "/alerts/1/update",
        data={
            "csrf_token": get_token(client),
            "status": "INVESTIGATING",
        },
        headers={"Sec-Fetch-Site": fetch_site},
    )

    assert response.status_code == 403
    assert_alert_unchanged(db_path)


def test_csrf_tokens_are_session_specific(environment):
    app, client, db_path = environment

    first_token = get_token(client)

    second_client = app.test_client()
    second_token = get_token(second_client)

    assert first_token != second_token

    response = second_client.post(
        "/alerts/1/update",
        data={
            "csrf_token": first_token,
            "status": "INVESTIGATING",
        },
    )

    assert response.status_code == 403
    assert_alert_unchanged(db_path)


def test_session_cookie_protection(environment):
    _, client, _ = environment

    response = client.get("/alerts/1")

    cookie = response.headers["Set-Cookie"]

    assert "allamsec_session=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie


def test_single_investigation_form(environment):
    _, client, _ = environment

    response = client.get("/alerts/1")
    html = response.get_data(as_text=True)

    assert html.count("<h2>Alert Investigation</h2>") == 1
    assert html.count('name="csrf_token"') == 1
    assert html.count('id="status"') == 1
    assert html.count('id="notes"') == 1


def test_unsupported_method_remains_405(environment):
    _, client, _ = environment

    response = client.post("/api/stats")

    assert response.status_code == 405


def test_missing_post_route_remains_404(environment):
    _, client, _ = environment

    response = client.post("/missing-route")

    assert response.status_code == 404


def test_secret_key_unique_per_application(
    environment,
    tmp_path,
):
    app, _, _ = environment

    second_app = create_app(
        db_path=tmp_path / "second.db"
    )

    assert app.secret_key
    assert second_app.secret_key
    assert app.secret_key != second_app.secret_key
