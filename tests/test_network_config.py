"""Tests for AllamSec network monitoring configuration."""

import json
import sys

from copy import deepcopy
from unittest.mock import patch

import pytest

from app.config_manager import (
    DEFAULT_CONFIG,
    load_config,
    validate_config,
    validate_network_monitoring,
    get_network_monitoring_settings,
)

from app.network_monitor import main


@pytest.fixture
def config():
    return deepcopy(DEFAULT_CONFIG)


@pytest.fixture
def settings():
    return deepcopy(
        DEFAULT_CONFIG["network_monitoring"]
    )


def write_config(tmp_path, config):
    path = tmp_path / "config.json"

    path.write_text(
        json.dumps(config),
        encoding="utf-8",
    )

    return path


# ---------------------------------------------------------
# Default configuration
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "key, expected",
    [
        ("enabled", True),
        ("interval_seconds", 10),
        ("missing_tolerance", 2),
        ("max_monitoring_gap", 180),
        ("retention_days", 30),
        ("max_observations", 500000),
        ("max_snapshots", 200000),
        ("max_closed_lifecycles", 100000),
        ("cleanup_interval_seconds", 3600),
    ],
)
def test_network_defaults(settings, key, expected):
    assert settings[key] == expected


def test_default_configuration_valid(config):
    assert validate_config(config) == config


def test_default_settings_valid(settings):
    assert validate_network_monitoring(settings) == settings


# ---------------------------------------------------------
# Backward compatibility
# ---------------------------------------------------------


def test_legacy_configuration(config):
    del config["network_monitoring"]

    result = validate_config(config)

    assert result == DEFAULT_CONFIG


def test_legacy_configuration_not_modified(config):
    del config["network_monitoring"]

    original = deepcopy(config)

    validate_config(config)

    assert config == original


def test_load_legacy_configuration(tmp_path, config):
    del config["network_monitoring"]

    path = write_config(tmp_path, config)

    result = load_config(path)

    assert result == DEFAULT_CONFIG


def test_legacy_file_not_modified(tmp_path, config):
    del config["network_monitoring"]

    path = write_config(tmp_path, config)

    original = path.read_bytes()

    load_config(path)

    assert path.read_bytes() == original


def test_legacy_custom_settings_preserved(config):
    del config["network_monitoring"]

    config["monitoring"]["interval_seconds"] = 120
    config["detection"]["brute_force_threshold"] = 8
    config["dashboard"]["port"] = 5050

    result = validate_config(config)

    assert result["monitoring"]["interval_seconds"] == 120
    assert result["detection"]["brute_force_threshold"] == 8
    assert result["dashboard"]["port"] == 5050


@pytest.mark.parametrize(
    "section",
    [
        "monitoring",
        "detection",
        "notifications",
        "dashboard",
    ],
)
def test_missing_required_section(config, section):
    del config[section]

    with pytest.raises(ValueError):
        validate_config(config)


# ---------------------------------------------------------
# Configuration isolation
# ---------------------------------------------------------


def test_validated_configuration_independent(config):
    result = validate_config(config)

    result["network_monitoring"]["enabled"] = False

    assert config["network_monitoring"]["enabled"]


def test_network_settings_independent(config):
    result = get_network_monitoring_settings(config)

    result["interval_seconds"] = 30

    assert config["network_monitoring"]["interval_seconds"] == 10


def test_validated_network_settings_independent(settings):
    result = validate_network_monitoring(settings)

    result["enabled"] = False

    assert settings["enabled"]


def test_legacy_defaults_independent(config):
    del config["network_monitoring"]

    result = validate_config(config)

    result["network_monitoring"]["enabled"] = False

    assert DEFAULT_CONFIG["network_monitoring"]["enabled"]


# ---------------------------------------------------------
# Structural validation
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [None, [], "invalid", 123, True],
)
def test_invalid_configuration_type(value):
    with pytest.raises(ValueError):
        validate_config(value)


@pytest.mark.parametrize(
    "value",
    [None, [], "invalid", 123, True],
)
def test_invalid_network_section(config, value):
    config["network_monitoring"] = value

    with pytest.raises(ValueError):
        validate_config(config)


def test_unknown_configuration_section(config):
    config["unknown_section"] = {}

    with pytest.raises(ValueError):
        validate_config(config)


def test_unknown_network_setting(config):
    config["network_monitoring"]["unknown"] = 123

    with pytest.raises(ValueError):
        validate_config(config)


@pytest.mark.parametrize(
    "key",
    list(DEFAULT_CONFIG["network_monitoring"]),
)
def test_missing_network_setting(config, key):
    del config["network_monitoring"][key]

    with pytest.raises(ValueError):
        validate_config(config)


# ---------------------------------------------------------
# Boolean validation
# ---------------------------------------------------------


@pytest.mark.parametrize("value", [True, False])
def test_valid_enabled_setting(settings, value):
    settings["enabled"] = value

    result = validate_network_monitoring(settings)

    assert result["enabled"] is value


@pytest.mark.parametrize(
    "value",
    [None, 0, 1, "true", "false", "yes", []],
)
def test_invalid_enabled_setting(settings, value):
    settings["enabled"] = value

    with pytest.raises(ValueError):
        validate_network_monitoring(settings)


# ---------------------------------------------------------
# Numeric boundaries
# ---------------------------------------------------------


BOUNDS = [
    ("interval_seconds", 1, 86399),
    ("missing_tolerance", 1, 86400),
    ("max_monitoring_gap", 2, 86400),
    ("retention_days", 1, 3650),
    ("max_observations", 1, 10000000),
    ("max_snapshots", 1, 10000000),
    ("max_closed_lifecycles", 1, 10000000),
    ("cleanup_interval_seconds", 60, 86400),
]


def prepare_boundary(settings, key, value):
    settings[key] = value

    if key == "interval_seconds":
        settings["max_monitoring_gap"] = 86400

    if key == "max_monitoring_gap":
        settings["interval_seconds"] = 1


@pytest.mark.parametrize(
    "key, minimum, maximum",
    BOUNDS,
)
def test_valid_minimum(settings, key, minimum, maximum):
    prepare_boundary(settings, key, minimum)

    result = validate_network_monitoring(settings)

    assert result[key] == minimum


@pytest.mark.parametrize(
    "key, minimum, maximum",
    BOUNDS,
)
def test_valid_maximum(settings, key, minimum, maximum):
    prepare_boundary(settings, key, maximum)

    result = validate_network_monitoring(settings)

    assert result[key] == maximum


@pytest.mark.parametrize(
    "key, minimum, maximum",
    BOUNDS,
)
def test_below_minimum(settings, key, minimum, maximum):
    prepare_boundary(settings, key, minimum - 1)

    with pytest.raises(ValueError):
        validate_network_monitoring(settings)


@pytest.mark.parametrize(
    "key, minimum, maximum",
    BOUNDS,
)
def test_above_maximum(settings, key, minimum, maximum):
    prepare_boundary(settings, key, maximum + 1)

    with pytest.raises(ValueError):
        validate_network_monitoring(settings)


@pytest.mark.parametrize(
    "key",
    [item[0] for item in BOUNDS],
)
@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        "10",
        10.5,
        [],
        float("nan"),
        float("inf"),
    ],
)
def test_invalid_numeric_type(settings, key, value):
    settings[key] = value

    with pytest.raises(ValueError):
        validate_network_monitoring(settings)


# ---------------------------------------------------------
# Monitoring gap validation
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "interval, gap",
    [
        (10, 10),
        (30, 10),
        (180, 180),
        (300, 180),
    ],
)
def test_invalid_gap_relationship(settings, interval, gap):
    settings["interval_seconds"] = interval
    settings["max_monitoring_gap"] = gap

    with pytest.raises(ValueError):
        validate_network_monitoring(settings)


@pytest.mark.parametrize(
    "interval, gap",
    [
        (1, 2),
        (10, 180),
        (30, 300),
        (86399, 86400),
    ],
)
def test_valid_gap_relationship(settings, interval, gap):
    settings["interval_seconds"] = interval
    settings["max_monitoring_gap"] = gap

    assert validate_network_monitoring(settings) == settings


# ---------------------------------------------------------
# Configuration file loading
# ---------------------------------------------------------


def test_custom_network_settings(tmp_path, config):
    config["network_monitoring"].update(
        {
            "interval_seconds": 15,
            "missing_tolerance": 4,
            "max_monitoring_gap": 300,
            "retention_days": 14,
        }
    )

    path = write_config(tmp_path, config)

    assert load_config(path) == config


def test_utf8_bom_configuration(tmp_path, config):
    path = tmp_path / "config.json"

    path.write_text(
        json.dumps(config),
        encoding="utf-8-sig",
    )

    assert load_config(path) == config


def test_missing_custom_configuration(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.json")


def test_invalid_json_configuration(tmp_path):
    path = tmp_path / "config.json"

    path.write_text(
        "{ invalid json",
        encoding="utf-8",
    )

    with pytest.raises(ValueError):
        load_config(path)


# ---------------------------------------------------------
# Command-line configuration integration
# ---------------------------------------------------------


def run_cli(path, db_path, *arguments):
    argv = [
        "network_monitor",
        "--config",
        str(path),
        "--db",
        str(db_path),
        *arguments,
    ]

    with patch.object(sys, "argv", argv):
        return main()


def test_cli_receives_configuration(tmp_path, config):
    config["network_monitoring"].update(
        {
            "interval_seconds": 15,
            "missing_tolerance": 4,
            "max_monitoring_gap": 300,
        }
    )

    path = write_config(tmp_path, config)
    db_path = tmp_path / "network.db"

    with patch(
        "app.network_monitor.NetworkMonitor"
    ) as monitor:

        monitor.return_value.run.return_value = {
            "failed_cycles": 0,
        }

        result = run_cli(
            path,
            db_path,
            "--cycles",
            "2",
            "--stop-on-error",
        )

        assert result == 0

        from app.shutdown_control import ShutdownSignal
        signal = monitor.call_args.kwargs['shutdown_signal']
        assert isinstance(signal, ShutdownSignal)
        assert not signal.managed
        assert not signal.is_set()

        monitor.assert_called_once_with(
            db_path=str(db_path),
            interval_seconds=15,
            missing_tolerance=4,
            max_monitoring_gap=300,
            retention_settings=config["network_monitoring"],
            shutdown_signal=signal,
        )

        monitor.return_value.run.assert_called_once_with(
            max_cycles=2,
            stop_on_error=True,
        )


def test_cli_disabled_monitoring(tmp_path, config):
    config["network_monitoring"]["enabled"] = False

    path = write_config(tmp_path, config)
    db_path = tmp_path / "network.db"

    with patch(
        "app.network_monitor.NetworkMonitor"
    ) as monitor:

        result = run_cli(
            path,
            db_path,
            "--cycles",
            "1",
        )

        assert result == 0
        monitor.assert_not_called()

    assert not db_path.exists()


def test_cli_overrides_configuration(tmp_path, config):
    path = write_config(tmp_path, config)
    db_path = tmp_path / "network.db"

    with patch(
        "app.network_monitor.NetworkMonitor"
    ) as monitor:

        monitor.return_value.run.return_value = {
            "failed_cycles": 0,
        }

        result = run_cli(
            path,
            db_path,
            "--interval",
            "20",
            "--missing-tolerance",
            "5",
            "--max-monitoring-gap",
            "400",
            "--cycles",
            "1",
        )

        assert result == 0

        from app.shutdown_control import ShutdownSignal
        signal = monitor.call_args.kwargs['shutdown_signal']
        assert isinstance(signal, ShutdownSignal)
        assert not signal.managed
        assert not signal.is_set()

        monitor.assert_called_once_with(
            db_path=str(db_path),
            interval_seconds=20.0,
            missing_tolerance=5,
            max_monitoring_gap=400,
            retention_settings=config["network_monitoring"],
            shutdown_signal=signal,
        )


def test_cli_partial_override(tmp_path, config):
    path = write_config(tmp_path, config)
    db_path = tmp_path / "network.db"

    with patch(
        "app.network_monitor.NetworkMonitor"
    ) as monitor:

        monitor.return_value.run.return_value = {
            "failed_cycles": 0,
        }

        result = run_cli(
            path,
            db_path,
            "--interval",
            "25",
            "--cycles",
            "1",
        )

        assert result == 0

        from app.shutdown_control import ShutdownSignal
        signal = monitor.call_args.kwargs['shutdown_signal']
        assert isinstance(signal, ShutdownSignal)
        assert not signal.managed
        assert not signal.is_set()

        monitor.assert_called_once_with(
            db_path=str(db_path),
            interval_seconds=25.0,
            missing_tolerance=2,
            max_monitoring_gap=180,
            retention_settings=config["network_monitoring"],
            shutdown_signal=signal,
        )


def test_cli_legacy_configuration(tmp_path, config):
    del config["network_monitoring"]

    path = write_config(tmp_path, config)
    db_path = tmp_path / "network.db"

    with patch(
        "app.network_monitor.NetworkMonitor"
    ) as monitor:

        monitor.return_value.run.return_value = {
            "failed_cycles": 0,
        }

        result = run_cli(
            path,
            db_path,
            "--cycles",
            "1",
        )

        assert result == 0

        from app.shutdown_control import ShutdownSignal
        signal = monitor.call_args.kwargs['shutdown_signal']
        assert isinstance(signal, ShutdownSignal)
        assert not signal.managed
        assert not signal.is_set()

        monitor.assert_called_once_with(
            db_path=str(db_path),
            interval_seconds=10,
            missing_tolerance=2,
            max_monitoring_gap=180,
            retention_settings={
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
            shutdown_signal=signal,
        )


def test_cli_invalid_configuration(tmp_path, config):
    config["network_monitoring"]["enabled"] = "yes"

    path = write_config(tmp_path, config)
    db_path = tmp_path / "network.db"

    with patch(
        "app.network_monitor.NetworkMonitor"
    ) as monitor:

        assert run_cli(path, db_path) == 1

        monitor.assert_not_called()


def test_cli_missing_configuration(tmp_path):
    path = tmp_path / "missing.json"
    db_path = tmp_path / "network.db"

    with patch(
        "app.network_monitor.NetworkMonitor"
    ) as monitor:

        assert run_cli(path, db_path) == 1

        monitor.assert_not_called()


def test_cli_invalid_override(tmp_path, config):
    path = write_config(tmp_path, config)
    db_path = tmp_path / "network.db"

    result = run_cli(
        path,
        db_path,
        "--interval",
        "200",
        "--cycles",
        "1",
    )

    assert result == 1
    assert not db_path.exists()


def test_cli_failed_cycle_exit_code(tmp_path, config):
    path = write_config(tmp_path, config)
    db_path = tmp_path / "network.db"

    with patch(
        "app.network_monitor.NetworkMonitor"
    ) as monitor:

        monitor.return_value.run.return_value = {
            "failed_cycles": 1,
        }

        result = run_cli(
            path,
            db_path,
            "--cycles",
            "1",
        )

        assert result == 1
