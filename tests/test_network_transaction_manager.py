"""Integration tests for atomic network cycle persistence."""
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from app.connection_tracker import ConnectionTracker
from database.db_manager import database_connection
from database.network_transaction_manager import save_network_cycle
from database.network_db_manager import (
    initialize_network_database, get_network_database_summary,
    save_network_snapshot,
)
from database.connection_db_manager import (
    initialize_connection_database, get_connection_database_summary,
    restore_connection_tracker,
)

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def at(seconds=0):
    return BASE + timedelta(seconds=seconds)


def record(seconds=0, **changes):
    return dict(timestamp=at(seconds).isoformat(), address_family='IPv4',
                protocol='TCP', local_ip='192.168.1.10', local_port=50000,
                remote_ip='203.0.113.10', remote_port=443,
                local_ip_type='PRIVATE', remote_ip_type='RESERVED',
                status='ESTABLISHED', endpoint_type='CONNECTION', pid=1234,
                process_name='test.exe', process_created_at=None,
                process_resolution_status='PARTIAL') | changes


@pytest.fixture
def path(tmp_path):
    return tmp_path / 'cycles.db'


def cycle(path, tracker, seconds=0, records=None, **kwargs):
    return save_network_cycle(tracker, [record(seconds)] if records is None else records,
                              collected_at=at(seconds), db_path=path, **kwargs)


def state(tracker):
    exported = tracker.export_state()
    rows = exported['lifecycles']
    indexed = {row['lifecycle_id']: row for row in rows}
    assert len(indexed) == len(rows)
    return exported['last_snapshot_at'], indexed


def persisted(path):
    return (get_network_database_summary(db_path=path),
            get_connection_database_summary(db_path=path))


def test_first_cycle(path):
    tracker = ConnectionTracker()
    result = cycle(path, tracker)
    assert result['network_storage']['saved_observations'] == 1
    assert result['lifecycle_storage']['inserted_lifecycles'] == 1
    assert result['tracking']['new_connections'] == 1
    assert state(tracker) == state(restore_connection_tracker(db_path=path))


def test_multiple_records_restore_without_order_dependency(path):
    tracker = ConnectionTracker()
    cycle(path, tracker, records=[record(local_port=p) for p in range(50000, 50010)])
    assert len(state(tracker)[1]) == 10
    assert state(tracker) == state(restore_connection_tracker(db_path=path))


def test_update_after_restart(path):
    tracker = ConnectionTracker()
    cycle(path, tracker)
    tracker = restore_connection_tracker(db_path=path)
    result = cycle(path, tracker, 15)
    assert result['tracking']['updated_connections'] == 1
    assert result['tracking']['new_connections'] == 0
    raw, life = persisted(path)
    assert raw['total_snapshots'] == raw['total_observations'] == 2
    assert life['total_lifecycles'] == 1
    assert life['longest_observed_duration'] == 15


def test_empty_snapshot(path):
    tracker = ConnectionTracker()
    cycle(path, tracker, records=[])
    raw, life = persisted(path)
    assert raw['total_snapshots'] == 1
    assert raw['total_observations'] == life['total_lifecycles'] == 0
    assert state(tracker) == state(restore_connection_tracker(db_path=path))


def test_duplicate_observations(path):
    tracker = ConnectionTracker()
    result = cycle(path, tracker, records=[record(), record()])
    assert result['network_storage']['saved_observations'] == 1
    assert result['tracking']['new_connections'] == 1


@pytest.mark.parametrize('flags', [{'complete': False}, {'invalid_records': 1}, {'complete': False, 'invalid_records': 2}])
def test_incomplete_collection_preserves_absent_endpoint(path, flags):
    tracker = ConnectionTracker()
    cycle(path, tracker)
    result = cycle(path, tracker, 15, records=[], **flags)
    assert result['tracking']['complete'] is False
    assert result['tracking']['missing_connections'] == 0
    assert persisted(path)[1]['active_lifecycles'] == 1
    assert state(tracker) == state(restore_connection_tracker(db_path=path))


def test_missing_closed_and_reopened(path):
    tracker = ConnectionTracker()
    cycle(path, tracker)
    assert cycle(path, tracker, 15, records=[])['tracking']['missing_connections'] == 1
    assert cycle(path, tracker, 30, records=[])['tracking']['closed_connections'] == 1
    assert cycle(path, tracker, 45)['tracking']['new_connections'] == 1
    assert persisted(path)[1]['closed_lifecycles'] == 1
    assert persisted(path)[1]['active_lifecycles'] == 1


def test_stale_writer(path):
    primary = ConnectionTracker()
    cycle(path, primary)
    secondary = restore_connection_tracker(db_path=path)
    cycle(path, primary, 15)
    before = persisted(path), state(secondary)
    with pytest.raises(ValueError, match='stale'):
        cycle(path, secondary, 30)
    assert (persisted(path), state(secondary)) == before
    secondary = restore_connection_tracker(db_path=path)
    assert cycle(path, secondary, 30)['tracking']['updated_connections'] == 1


@pytest.mark.parametrize('seconds', [0, -1])
def test_nonincreasing_timestamp(path, seconds):
    tracker = ConnectionTracker()
    cycle(path, tracker)
    before = persisted(path), state(tracker)
    with pytest.raises(ValueError):
        cycle(path, tracker, seconds)
    assert (persisted(path), state(tracker)) == before


@pytest.mark.parametrize('kwargs', [{'complete': 1}, {'invalid_records': -1}, {'invalid_records': True}, {'invalid_records': 2147483648}])
def test_invalid_flags(path, kwargs):
    tracker = ConnectionTracker()
    with pytest.raises(ValueError):
        cycle(path, tracker, **kwargs)
    assert tracker.last_snapshot_at is None


def test_invalid_tracker(path):
    with pytest.raises(ValueError):
        cycle(path, object())


def test_invalid_record_after_success(path):
    tracker = ConnectionTracker()
    cycle(path, tracker)
    before = persisted(path), state(tracker)
    with pytest.raises(ValueError):
        cycle(path, tracker, 15, records=[record(15, local_port=70000)])
    assert (persisted(path), state(tracker)) == before


@pytest.mark.parametrize('table', ['network_observations', 'network_lifecycles', 'network_lifecycle_state'])
@pytest.mark.parametrize('existing', [False, True])
def test_sql_failure_rolls_back_and_retries(path, table, existing):
    tracker = ConnectionTracker()
    initialize_network_database(path)
    initialize_connection_database(path)
    if existing:
        cycle(path, tracker)
    seconds = 15 if existing else 0
    records = [record(seconds, local_port=50001)]
    before = persisted(path), state(tracker)
    with database_connection(path) as con:
        con.execute(f'''CREATE TRIGGER fail_insert BEFORE INSERT ON {table}
                        BEGIN SELECT RAISE(ABORT, 'injected failure'); END''')
        con.execute(f'''CREATE TRIGGER fail_update BEFORE UPDATE ON {table}
                        BEGIN SELECT RAISE(ABORT, 'injected failure'); END''')
    with pytest.raises(sqlite3.IntegrityError, match='injected failure'):
        cycle(path, tracker, seconds, records=records)
    assert (persisted(path), state(tracker)) == before
    assert state(tracker) == state(restore_connection_tracker(db_path=path))
    with database_connection(path) as con:
        con.execute('DROP TRIGGER fail_insert')
        con.execute('DROP TRIGGER fail_update')
    assert cycle(path, tracker, seconds, records=records)['tracking']['new_connections'] == 1


def test_duplicate_raw_cycle_key(path):
    tracker = ConnectionTracker()
    save_network_snapshot([record()], snapshot_key='cycle:' + at().isoformat(timespec='microseconds'), collected_at=at(), db_path=path)
    before = persisted(path), state(tracker)
    with pytest.raises(ValueError, match='already exists'):
        cycle(path, tracker)
    assert (persisted(path), state(tracker)) == before


def test_database_isolation(path, tmp_path):
    other = tmp_path / 'other.db'
    first, second = ConnectionTracker(), ConnectionTracker()
    cycle(path, first)
    cycle(other, second, records=[])
    assert persisted(path)[0]['total_observations'] == 1
    assert persisted(other)[0]['total_observations'] == 0
