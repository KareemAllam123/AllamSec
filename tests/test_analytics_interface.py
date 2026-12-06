"""Regression tests for the AllamSec analytics interface."""

from html.parser import HTMLParser
from pathlib import Path

import pytest

from dashboard.web_app import create_app


PROJECT_ROOT = Path(__file__).resolve().parents[1]

TEMPLATE_PATH = (
    PROJECT_ROOT / "dashboard/templates/analytics.html"
)

JS_PATH = (
    PROJECT_ROOT / "dashboard/static/js/analytics.js"
)

CSS_PATH = (
    PROJECT_ROOT / "dashboard/static/css/style.css"
)


class AnalyticsHTMLParser(HTMLParser):
    """Collect HTML element attributes for interface tests."""

    def __init__(self):
        super().__init__()
        self.elements = {}
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)

        element_id = attributes.get("id")

        if element_id:
            self.elements[element_id] = (tag, attributes)

        if tag == "script":
            self.scripts.append(attributes)


@pytest.fixture
def client(tmp_path):
    """Create an isolated dashboard and temporary database."""

    app = create_app(
        db_path=tmp_path / "analytics-test.db"
    )

    app.config["TESTING"] = True

    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def analytics_page(client):
    response = client.get("/analytics")

    assert response.status_code == 200

    return response.get_data(as_text=True)


@pytest.fixture
def parsed_page(analytics_page):
    parser = AnalyticsHTMLParser()
    parser.feed(analytics_page)

    return parser


@pytest.fixture
def analytics_data(client):
    response = client.get("/api/analytics")

    assert response.status_code == 200
    assert response.is_json

    return response.get_json()


def test_analytics_api_contract(analytics_data):
    assert isinstance(analytics_data, dict)

    assert {
        "severity",
        "attack_types",
        "event_activity",
        "investigation_status",
    }.issubset(analytics_data)


def test_empty_severity_counts(analytics_data):
    assert analytics_data["severity"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }


def test_empty_attack_types(analytics_data):
    assert analytics_data["attack_types"] == []


def test_empty_event_activity(analytics_data):
    assert analytics_data["event_activity"] == []


def test_investigation_status_contract(analytics_data):
    statuses = analytics_data["investigation_status"]

    assert isinstance(statuses, dict)

    for key in (
        "OPEN",
        "INVESTIGATING",
        "RESOLVED",
        "FALSE_POSITIVE",
    ):
        assert key in statuses
        assert type(statuses[key]) is int
        assert statuses[key] == 0


@pytest.mark.parametrize(
    "chart_id",
    [
        "severityChart",
        "attackChart",
        "activityChart",
    ],
)
def test_chart_initially_hidden(parsed_page, chart_id):
    tag, attributes = parsed_page.elements[chart_id]

    assert tag == "canvas"
    assert "hidden" in attributes
    assert attributes["role"] == "img"
    assert attributes["aria-label"]


@pytest.mark.parametrize(
    "chart_id",
    [
        "severityChart",
        "attackChart",
        "activityChart",
    ],
)
def test_empty_state_exists(parsed_page, chart_id):
    tag, attributes = parsed_page.elements[
        f"{chart_id}Empty"
    ]

    assert tag == "div"

    assert "analytics-empty-state" in (
        attributes["class"].split()
    )

    assert "hidden" not in attributes


def test_refresh_button(parsed_page):
    tag, attributes = parsed_page.elements[
        "refreshAnalytics"
    ]

    assert tag == "button"
    assert attributes["type"] == "button"


def test_initial_loading_state(parsed_page):
    _, attributes = parsed_page.elements[
        "analyticsGrid"
    ]

    assert attributes["aria-busy"] == "true"


def test_accessible_status_message(parsed_page):
    _, attributes = parsed_page.elements[
        "analyticsMessage"
    ]

    assert attributes["role"] == "status"
    assert attributes["aria-live"] == "polite"


def test_investigation_summary_exists(parsed_page):
    assert "investigationSummary" in parsed_page.elements


def test_local_chart_library(parsed_page):
    sources = [
        script.get("src", "")
        for script in parsed_page.scripts
    ]

    assert "/static/vendor/chart.umd.js" in sources

    assert "/static/js/analytics.js" in sources

    assert sources.index(
        "/static/vendor/chart.umd.js"
    ) < sources.index(
        "/static/js/analytics.js"
    )


def test_no_external_scripts(parsed_page):
    for script in parsed_page.scripts:
        source = script.get("src", "")

        assert not source.startswith(
            ("http://", "https://", "//")
        )


@pytest.mark.parametrize(
    "message",
    [
        "No security alerts",
        "No detected threats",
        "No security event history",
        "Analytics unavailable",
        "Analytics updated successfully.",
    ],
)
def test_analytics_state_messages(message):
    source = JS_PATH.read_text(encoding="utf-8-sig")

    assert message in source


def test_refresh_concurrency_guard():
    source = JS_PATH.read_text(encoding="utf-8-sig")

    assert "let analyticsLoading = false" in source
    assert "if (analyticsLoading)" in source
    assert "analyticsLoading = true" in source
    assert "analyticsLoading = false" in source


def test_request_timeout():
    source = JS_PATH.read_text(encoding="utf-8-sig")

    assert "new AbortController()" in source
    assert "controller.abort()" in source
    assert "clearTimeout(timeout)" in source
    assert "signal: controller.signal" in source


def test_safe_text_rendering():
    source = JS_PATH.read_text(encoding="utf-8-sig")

    assert ".innerHTML" not in source
    assert ".outerHTML" not in source
    assert "insertAdjacentHTML" not in source
    assert ".textContent" in source


def test_chart_cleanup():
    source = JS_PATH.read_text(encoding="utf-8-sig")

    assert "function destroyChart(" in source
    assert "chartInstances[id].destroy()" in source
    assert "delete chartInstances[id]" in source


def test_hidden_element_styles():
    source = CSS_PATH.read_text(encoding="utf-8-sig")

    assert ".analytics-empty-state[hidden]" in source
    assert ".chart-container canvas[hidden]" in source
    assert "display: none !important;" in source


@pytest.mark.parametrize(
    "state",
    [
        "success",
        "loading",
        "error",
    ],
)
def test_analytics_message_styles(state):
    source = CSS_PATH.read_text(encoding="utf-8-sig")

    assert f'.analytics-message[data-state="{state}"]' in source


def test_disabled_refresh_button_style():
    source = CSS_PATH.read_text(encoding="utf-8-sig")

    assert "#refreshAnalytics:disabled" in source


def test_analytics_source_files_exist():
    assert TEMPLATE_PATH.is_file()
    assert JS_PATH.is_file()
    assert CSS_PATH.is_file()