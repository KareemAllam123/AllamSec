"""Persistent lifecycle storage and recovery tests."""
import sqlite3
from datetime import datetime, timedelta, timezone
from copy import deepcopy

import pytest

from app.connection_tracker import ConnectionTracker, ACTIVE, MISSING, CLOSED
from database import connection_db_manager as db
from database.db_manager import database_connection
from database.network_db_manager import normalize_timestamp, initialize_network_database

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def at(seconds=0):
    return BASE + timedelta(seconds=seconds)


def record(seconds=0, **changes):
    return dict(timestamp=at(seconds).isoformat(), address_family='IPv4',
                protocol='TCP', local_ip='192.168.1.10', local_port=50000,
                remote_ip='8.8.8.8', remote_port=443, local_ip_type='PRIVATE',
                remote_ip_type='PUBLIC', status='ESTABLISHED',
                endpoint_type='CONNECTION', pid=1234, process_name='example.exe',
                process_created_at=BASE.isoformat(),
                process_resolution_status='RESOLVED', **{}) | changes


@pytest.fixture
def path(tmp_path):
    return tmp_path / 'test.db'


def lifecycle(**changes):
    return ConnectionTracker().process_snapshot([record(**changes)], at())['new_lifecycles'][0]


def step(tracker, path, seconds, records, complete=True):
    return db.process_and_save_snapshot(tracker, records, at(seconds), complete, path)


def rows(path, **filters):
    return db.get_lifecycles(db_path=path, **filters)


def test_initialization(path):
    db.initialize_connection_database(path)
    db.initialize_connection_database(path)
    with database_connection(path) as con:
        names = {r[0] for r in con.execute('SELECT name FROM sqlite_master')}
        assert {'network_lifecycles', 'network_lifecycle_state', 'idx_lifecycle_open_identity', 'idx_lifecycle_closed_at'} <= names
        assert con.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'


def test_empty_database(path):
    assert rows(path) == []
    assert db.load_open_lifecycles(path) == {'lifecycles': [], 'last_snapshot_at': None}
    summary = db.get_connection_database_summary(path)
    assert summary['last_snapshot_at'] is None
    assert all(v == 0 for k, v in summary.items() if k != 'last_snapshot_at')


@pytest.mark.parametrize('value', [None, 1, True, '', 'a'*31, 'a'*33, 'G'*32, 'A'*32])
def test_invalid_lifecycle_id(value):
    with pytest.raises(ValueError):
        db.validate_lifecycle_id(value)


@pytest.mark.parametrize('value', [None, 1, True, '', 'a'*63, 'a'*65, 'g'*64, 'A'*64])
def test_invalid_identity(value):
    with pytest.raises(ValueError):
        db.validate_connection_identity(value)


@pytest.mark.parametrize('field', db.LIFECYCLE_FIELDS)
def test_required_fields(field):
    item = lifecycle()
    del item[field]
    with pytest.raises(ValueError):
        db.normalize_lifecycle(item)


@pytest.mark.parametrize('changes', [
    {'lifecycle_status':'UNKNOWN'}, {'connection_identity':'a'*64},
    {'initial_status':''}, {'initial_status':None}, {'initial_status':'a'*257},
    {'local_port':65536}, {'local_port':True}, {'local_ip':'invalid'},
    {'protocol':'ICMP'}, {'remote_port':None}, {'pid':-1},
    {'first_seen':at(1)}, {'last_seen':'invalid'}, {'first_seen':'2026-01-01'},
    {'missing_since':at(-1)}, {'closed_at':at(1)},
    {'observation_count':0}, {'observation_count':True}, {'observation_count':2147483648},
    {'consecutive_missing':-1}, {'status_change_count':-1}, {'status_change_count':1},
    {'observed_duration_seconds':-1}, {'observed_duration_seconds':True},
    {'observed_duration_seconds':float('nan')}, {'observed_duration_seconds':float('inf')},
    {'observed_duration_seconds':1}, {'consecutive_missing':1},
    {'lifecycle_status':MISSING}, {'lifecycle_status':CLOSED},
    {'lifecycle_status':MISSING,'missing_since':at(1),'consecutive_missing':1,'closed_at':at(2)},
    {'lifecycle_status':CLOSED,'missing_since':at(2),'closed_at':at(1),'consecutive_missing':2},
])
def test_invalid_lifecycle(changes):
    with pytest.raises(ValueError):
        db.normalize_lifecycle(lifecycle() | changes)


def test_normalization_does_not_mutate():
    item = lifecycle() | {'process_executable':r'C:\Users\PrivateUser\example.exe'}
    before = deepcopy(item)
    normalized = db.normalize_lifecycle(item)
    assert item == before
    assert set(normalized) == set(db.LIFECYCLE_FIELDS)


def test_insert_and_replay(path):
    item = lifecycle()
    first = db.save_lifecycle_batch([item], at(), path)
    assert first['inserted_lifecycles'] == 1
    assert first['total_lifecycles'] == 1
    replay = db.save_lifecycle_batch([item], at(), path)
    assert replay['unchanged_lifecycles'] == 1
    assert len(rows(path)) == 1
    assert db.normalize_lifecycle(rows(path)[0]) == item


def test_empty_batch_advances_state(path):
    db.save_lifecycle_batch([], at(), path)
    db.save_lifecycle_batch((), at(5), path)
    assert db.load_open_lifecycles(path)['last_snapshot_at'] == normalize_timestamp(at(5))


@pytest.mark.parametrize('batch', [None, {}, 'invalid', 1, True])
def test_invalid_batch(path, batch):
    with pytest.raises(ValueError):
        db.save_lifecycle_batch(batch, at(), path)


def test_batch_limit(path, monkeypatch):
    monkeypatch.setattr(db, 'MAX_BATCH_LIFECYCLES', 1)
    with pytest.raises(ValueError):
        db.save_lifecycle_batch([lifecycle(), lifecycle()], at(), path)


def test_duplicate_batch_id(path):
    item = lifecycle()
    with pytest.raises(ValueError):
        db.save_lifecycle_batch([item, item], at(), path)
    assert rows(path) == []


def test_future_event(path):
    with pytest.raises(ValueError):
        db.save_lifecycle_batch([lifecycle()], at(-1), path)


def test_old_snapshot(path):
    db.save_lifecycle_batch([], at(5), path)
    with pytest.raises(ValueError):
        db.save_lifecycle_batch([], at(), path)


def test_changed_replay_rolls_back(path):
    item = lifecycle()
    db.save_lifecycle_batch([item], at(), path)
    with pytest.raises(ValueError):
        db.save_lifecycle_batch([item | {'process_name':'changed.exe'}], at(), path)
    assert rows(path)[0]['process_name'] == 'example.exe'


def test_new_record_in_replay_rejected(path):
    db.save_lifecycle_batch([], at(), path)
    with pytest.raises(ValueError):
        db.save_lifecycle_batch([lifecycle()], at(), path)
    assert rows(path) == []


def test_unique_open_identity(path):
    with pytest.raises(sqlite3.IntegrityError):
        db.save_lifecycle_batch([lifecycle(), lifecycle()], at(), path)
    assert rows(path) == []
    assert db.load_open_lifecycles(path)['last_snapshot_at'] is None


def test_lifecycle_sequence(path):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record()])
    original = rows(path)[0]['lifecycle_id']
    step(tracker,path,5,[record(5,status='CLOSE_WAIT')])
    item = rows(path)[0]
    assert item['observation_count'] == 2
    assert item['status_change_count'] == 1
    assert item['observed_duration_seconds'] == 5
    step(tracker,path,10,[])
    assert rows(path)[0]['lifecycle_status'] == MISSING
    step(tracker,path,15,[])
    assert rows(path)[0]['lifecycle_status'] == CLOSED
    step(tracker,path,20,[record(20)])
    assert len(rows(path)) == 2
    assert rows(path)[0]['lifecycle_id'] != original
    assert len(db.load_open_lifecycles(path)['lifecycles']) == 1


def test_recovery_not_saved_twice(path):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record()])
    step(tracker,path,5,[])
    result = step(tracker,path,10,[record(10)])
    assert result['tracking']['recovered_connections'] == 1
    assert result['storage']['updated_lifecycles'] == 1
    assert rows(path)[0]['consecutive_missing'] == 0


def test_incomplete_snapshot(path):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record()])
    step(tracker,path,5,[],False)
    assert rows(path)[0]['lifecycle_status'] == ACTIVE
    assert db.load_open_lifecycles(path)['last_snapshot_at'] == normalize_timestamp(at(5))


def test_restart_restoration(path):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record()])
    step(tracker,path,5,[])
    restored = db.restore_connection_tracker(path)
    assert restored.export_state() == tracker.export_state()
    step(restored,path,10,[record(10)])
    assert len(rows(path)) == 1
    assert rows(path)[0]['observation_count'] == 2


def test_downtime_replacement(path):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record()])
    step(tracker,path,5,[record(5)])
    restored = db.restore_connection_tracker(path)
    result = step(restored,path,28800,[record(28800)])
    assert result['tracking']['monitoring_gap_detected'] is True
    assert result['storage']['inserted_lifecycles'] == 1
    assert result['storage']['updated_lifecycles'] == 1
    assert rows(path,lifecycle_status=CLOSED)[0]['observed_duration_seconds'] == 5
    assert rows(path,lifecycle_status=ACTIVE)[0]['observed_duration_seconds'] == 0


def test_closed_record_immutable(path):
    tracker = ConnectionTracker(missing_tolerance=1)
    step(tracker,path,0,[record()])
    step(tracker,path,5,[])
    item = db.normalize_lifecycle(rows(path)[0])
    with pytest.raises(ValueError):
        db.save_lifecycle_batch([item | {'process_name':'changed.exe'}], at(10), path)
    assert db.normalize_lifecycle(rows(path)[0]) == item


@pytest.mark.parametrize('changes', [{'initial_status':'SYN_SENT'}, {'first_seen':at(-1),'observed_duration_seconds':1}, {'observation_count':1}])
def test_immutable_or_decreasing_fields(path, changes):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record()])
    step(tracker,path,5,[record(5)])
    item = db.normalize_lifecycle(rows(path)[0])
    if 'first_seen' in changes:
        changes = changes | {'observed_duration_seconds':6}
    with pytest.raises(ValueError):
        db.save_lifecycle_batch([item | changes], at(10), path)
    assert db.normalize_lifecycle(rows(path)[0]) == item


def test_transaction_and_tracker_rollback(path):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record()])
    previous = tracker.export_state()
    before = rows(path)
    with database_connection(path) as con:
        con.execute("""CREATE TRIGGER reject_new BEFORE INSERT ON network_lifecycles
        WHEN NEW.local_port = 50001 BEGIN SELECT RAISE(ABORT, 'test failure'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        step(tracker,path,5,[record(5),record(5,local_port=50001)])
    assert tracker.export_state() == previous
    assert rows(path) == before
    assert db.load_open_lifecycles(path)['last_snapshot_at'] == previous['last_snapshot_at']
    with database_connection(path) as con:
        con.execute('DROP TRIGGER reject_new')
    step(tracker,path,5,[record(5),record(5,local_port=50001)])
    assert len(rows(path)) == 2


def test_invalid_snapshot_preserves_state(path):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record()])
    previous = tracker.export_state()
    with pytest.raises(ValueError):
        step(tracker,path,5,[record(5,local_ip='invalid')])
    assert tracker.export_state() == previous
    assert len(rows(path)) == 1


@pytest.mark.parametrize('field', ['new_lifecycles','updated_lifecycles','missing_lifecycles','closed_lifecycles'])
def test_invalid_tracking_result(path, field):
    result = ConnectionTracker().process_snapshot([record()],at())
    result[field] = None
    with pytest.raises(ValueError):
        db.save_tracking_result(result,path)


@pytest.mark.parametrize('filters', [{'limit':0},{'limit':1001},{'limit':True},{'offset':-1},{'offset':True},{'protocol':'ICMP'},{'lifecycle_status':'invalid'},{'process_name':''},{'process_name':123},{'process_name':'x'*1025}])
def test_invalid_filters(path, filters):
    with pytest.raises(ValueError):
        rows(path,**filters)


def test_filters_and_pagination(path):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record(),record(local_port=50001,process_name='other.exe'),record(local_port=50002,protocol='UDP',status='NONE',remote_ip=None,remote_port=None)])
    step(tracker,path,5,[record(5)])
    assert len(rows(path,protocol='TCP')) == 2
    assert len(rows(path,protocol='UDP',lifecycle_status=MISSING)) == 1
    assert len(rows(path,process_name='other.exe')) == 1
    assert rows(path,process_name="' OR 1=1 --") == []
    all_rows = rows(path)
    assert rows(path,limit=1,offset=1) == all_rows[1:2]
    assert rows(path,offset=100) == []
    summary = db.get_connection_database_summary(path)
    assert summary['total_lifecycles'] == 3
    assert summary['active_lifecycles'] == 1
    assert summary['missing_lifecycles'] == 2
    assert summary['unique_remote_ips'] == 1
    assert summary['unique_applications'] == 2
    assert summary['longest_observed_duration'] == 5


def test_retention_boundary_and_open_preservation(path):
    tracker = ConnectionTracker(missing_tolerance=1)
    step(tracker,path,0,[record()])
    step(tracker,path,5,[])
    step(tracker,path,10,[record(10)])
    boundary = at(5)+timedelta(days=30)
    assert db.cleanup_connection_history(db_path=path,now=boundary)['deleted_lifecycles'] == 0
    result = db.cleanup_connection_history(db_path=path,now=boundary+timedelta(microseconds=1))
    assert result['deleted_expired'] == 1
    assert result['remaining_lifecycles'] == 1
    assert rows(path)[0]['lifecycle_status'] == ACTIVE


def test_retention_cap(path):
    tracker = ConnectionTracker(missing_tolerance=1)
    for i in range(3):
        step(tracker,path,i*10,[record(i*10)])
        step(tracker,path,i*10+5,[])
    result = db.cleanup_connection_history(max_closed_lifecycles=1,db_path=path,now=at(30))
    assert result['deleted_excess'] == 2
    assert rows(path)[0]['closed_at'] == normalize_timestamp(at(25))
    assert db.cleanup_connection_history(max_closed_lifecycles=1,db_path=path,now=at(30))['deleted_lifecycles'] == 0


@pytest.mark.parametrize('kwargs',[{'retention_days':0},{'retention_days':3651},{'retention_days':True},{'max_closed_lifecycles':0},{'max_closed_lifecycles':10000001},{'max_closed_lifecycles':True},{'now':'invalid'}])
def test_invalid_retention(path,kwargs):
    with pytest.raises(ValueError):
        db.cleanup_connection_history(db_path=path,**kwargs)


def test_missing_preserved_by_retention(path):
    tracker = ConnectionTracker()
    step(tracker,path,0,[record()])
    step(tracker,path,5,[])
    db.cleanup_connection_history(db_path=path,now=BASE+timedelta(days=100))
    assert rows(path)[0]['lifecycle_status'] == MISSING


def test_privacy_and_other_tables(path):
    initialize_network_database(path)
    with database_connection(path) as con:
        con.execute('CREATE TABLE unrelated_test (value TEXT)')
        con.execute("INSERT INTO unrelated_test VALUES ('preserve')")
    step(ConnectionTracker(),path,0,[record(process_executable=r'C:\Users\PrivateUser\example.exe')])
    db.cleanup_connection_history(db_path=path,now=at(10))
    with database_connection(path) as con:
        assert con.execute('SELECT value FROM unrelated_test').fetchone()[0] == 'preserve'
        assert con.execute('SELECT COUNT(*) FROM network_snapshots').fetchone()[0] == 0
        assert con.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    assert b'PrivateUser' not in path.read_bytes()


def test_database_isolation(path,tmp_path):
    step(ConnectionTracker(),path,0,[record()])
    assert rows(tmp_path/'other.db') == []
    assert len(rows(path)) == 1
