"""Configuration management for AllamSec."""

import json
from copy import deepcopy
from pathlib import Path

from app.paths import DATA_ROOT, DEFAULT_CONFIG_PATH


DEFAULT_CONFIG = {
    "monitoring": {
        "interval_seconds": 60,
        "max_events": 500,
        "checkpoint_path": "database/windows_checkpoint.json",
    },
    "detection": {
        "brute_force_threshold": 5,
        "window_seconds": 60,
    },
    "notifications": {
        "email_enabled": False,
        "minimum_severity": "HIGH",
    },
    "dashboard": {
        "host": "127.0.0.1",
        "port": 5000,
    },
    "network_monitoring": {
        "enabled": True,
        "interval_seconds": 10,
        "missing_tolerance": 2,
        "max_monitoring_gap": 180,
        "retention_days": 30,
        "max_observations": 500000,
        "max_snapshots": 200000,
        "max_closed_lifecycles": 100000,
        "cleanup_interval_seconds": 3600,
    },
}


def check_integer(value, name, minimum, maximum):
    """Validate a bounded integer configuration value."""

    if (
        type(value) is not int
        or not minimum <= value <= maximum
    ):
        raise ValueError(
            f"{name} must be an integer between "
            f"{minimum} and {maximum}."
        )


def check_boolean(value, name):
    """Validate a strict boolean configuration value."""

    if type(value) is not bool:
        raise ValueError(
            f"{name} must be true or false."
        )


def normalize_config(config):
    """Return an independent, backward-compatible configuration."""

    if not isinstance(config, dict):
        raise ValueError(
            "Configuration must be a JSON object."
        )

    normalized = deepcopy(config)

    required_sections = (
        set(DEFAULT_CONFIG) - {"network_monitoring"}
    )

    missing_sections = (
        required_sections - set(normalized)
    )

    unknown_sections = (
        set(normalized) - set(DEFAULT_CONFIG)
    )

    if missing_sections:
        raise ValueError(
            "Missing required configuration sections: "
            + ", ".join(sorted(missing_sections))
        )

    if unknown_sections:
        raise ValueError(
            "Unknown configuration sections: "
            + ", ".join(sorted(unknown_sections))
        )

    # Older AllamSec configurations do not contain
    # a network monitoring section.
    if "network_monitoring" not in normalized:
        normalized["network_monitoring"] = deepcopy(
            DEFAULT_CONFIG["network_monitoring"]
        )

    for section, expected in DEFAULT_CONFIG.items():
        actual = normalized[section]

        if not isinstance(actual, dict):
            raise ValueError(
                f"Configuration section '{section}' "
                "must be an object."
            )

        if set(actual) != set(expected):
            raise ValueError(
                f"Invalid or missing settings in '{section}'."
            )

    return normalized


def validate_network_monitoring(settings):
    """Validate network monitoring configuration."""

    if not isinstance(settings, dict):
        raise ValueError(
            "Network monitoring settings must be an object."
        )

    expected = DEFAULT_CONFIG["network_monitoring"]

    if set(settings) != set(expected):
        raise ValueError(
            "Invalid or missing network monitoring settings."
        )

    check_boolean(
        settings["enabled"],
        "network_monitoring.enabled",
    )

    check_integer(
        settings["interval_seconds"],
        "network_monitoring.interval_seconds",
        1,
        86399,
    )

    check_integer(
        settings["missing_tolerance"],
        "network_monitoring.missing_tolerance",
        1,
        86400,
    )

    check_integer(
        settings["max_monitoring_gap"],
        "network_monitoring.max_monitoring_gap",
        2,
        86400,
    )

    if (
        settings["max_monitoring_gap"]
        <= settings["interval_seconds"]
    ):
        raise ValueError(
            "network_monitoring.max_monitoring_gap "
            "must exceed the collection interval."
        )

    check_integer(
        settings["retention_days"],
        "network_monitoring.retention_days",
        1,
        3650,
    )

    check_integer(
        settings["max_observations"],
        "network_monitoring.max_observations",
        1,
        10000000,
    )

    check_integer(
        settings["max_snapshots"],
        "network_monitoring.max_snapshots",
        1,
        10000000,
    )

    check_integer(
        settings["max_closed_lifecycles"],
        "network_monitoring.max_closed_lifecycles",
        1,
        10000000,
    )

    check_integer(
        settings["cleanup_interval_seconds"],
        "network_monitoring.cleanup_interval_seconds",
        60,
        86400,
    )

    return deepcopy(settings)


def validate_config(config):
    """Validate and normalize AllamSec configuration."""

    config = normalize_config(config)

    monitoring = config["monitoring"]
    detection = config["detection"]
    notifications = config["notifications"]
    dashboard = config["dashboard"]

    check_integer(
        monitoring["interval_seconds"],
        "monitoring.interval_seconds",
        5,
        86400,
    )

    check_integer(
        monitoring["max_events"],
        "monitoring.max_events",
        1,
        10000,
    )

    checkpoint = monitoring["checkpoint_path"]

    if not isinstance(checkpoint, str) or not checkpoint.strip():
        raise ValueError(
            "monitoring.checkpoint_path must be a nonempty string."
        )

    check_integer(
        detection["brute_force_threshold"],
        "detection.brute_force_threshold",
        1,
        10000,
    )

    check_integer(
        detection["window_seconds"],
        "detection.window_seconds",
        1,
        86400,
    )

    check_boolean(
        notifications["email_enabled"],
        "notifications.email_enabled",
    )

    if notifications["minimum_severity"] not in (
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    ):
        raise ValueError(
            "Invalid notification minimum severity."
        )

    # Keep the dashboard local-only.
    if dashboard["host"] != "127.0.0.1":
        raise ValueError(
            "Dashboard host must be 127.0.0.1 for local mode."
        )

    check_integer(
        dashboard["port"],
        "dashboard.port",
        1,
        65535,
    )

    config["network_monitoring"] = (
        validate_network_monitoring(
            config["network_monitoring"]
        )
    )

    return config


def load_config(config_path=DEFAULT_CONFIG_PATH):
    """Load and validate the AllamSec configuration."""

    path = Path(config_path)

    if not path.exists():
        if path == DEFAULT_CONFIG_PATH:
            return validate_config(DEFAULT_CONFIG)

        raise FileNotFoundError(
            f"Configuration file not found: {path}"
        )

    try:
        with path.open("r", encoding="utf-8-sig") as file:
            config = json.load(file)

    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON configuration: {exc}"
        ) from exc

    return validate_config(config)


def get_network_monitoring_settings(config):
    """Return validated, independent network settings."""

    validated = validate_config(config)

    return deepcopy(
        validated["network_monitoring"]
    )


def resolve_checkpoint_path(config):
    """Resolve the checkpoint relative to writable application data."""

    value = Path(
        config["monitoring"]["checkpoint_path"]
    )

    if value.is_absolute():
        return value

    return DATA_ROOT / value
