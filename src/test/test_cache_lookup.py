"""
Cache lookups must be pure reads: no `last_read` / `read_count` bookkeeping, no commit and no ORM
entity loaded into the (shared request) session's identity map. Writing stats on every hit caused
row-level lock contention on hot keys under concurrent load. The read stat columns are dropped from
the schema entirely, the cache is pruned by age instead.
"""

import datetime
import unittest.mock

import alembic.autogenerate
import alembic.config
import alembic.migration
import pytest
import sqlalchemy
import sqlalchemy.ext.asyncio as sqlasync
import sqlalchemy.orm

import cache_manager
import deliverydb.cache as dc
import deliverydb.cache_async as dca
import deliverydb.model as dm
import migrations
import odg.extensions_cfg


READ_STAT_COLUMNS = {'last_read', 'read_count'}
# revision before the read stat columns were dropped
PRE_DROP_READ_STATS_REVISION = '8ded46598eca'


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _row(
    value: bytes = b'hello',
    delete_after: datetime.datetime | None = None,
) -> unittest.mock.MagicMock:
    row = unittest.mock.MagicMock(spec=['value', 'delete_after'])
    row.value = value
    row.delete_after = delete_after
    return row


def _sync_session(row: unittest.mock.MagicMock | None) -> unittest.mock.MagicMock:
    session = unittest.mock.MagicMock(spec=sqlalchemy.orm.Session)
    session.execute.return_value.one_or_none.return_value = row
    return session


def _async_session(row: unittest.mock.MagicMock | None) -> unittest.mock.AsyncMock:
    session = unittest.mock.AsyncMock(spec=sqlasync.AsyncSession)
    result = unittest.mock.MagicMock(spec=sqlalchemy.Result)
    result.one_or_none.return_value = row
    session.execute.return_value = result
    return session


def _assert_pure_select(session: unittest.mock.Mock):
    session.get.assert_not_called()
    session.commit.assert_not_called()
    session.add.assert_not_called()

    statement = session.execute.call_args.args[0]
    assert isinstance(statement, sqlalchemy.Select)
    # only the needed columns are selected, not the full ORM entity
    assert {column.name for column in statement.selected_columns} == {'value', 'delete_after'}


def _cache_id(name: str) -> str:
    return name.ljust(32, '0')


def _cache_entry(
    name: str,
    value: bytes = b'hello',
    delete_after: datetime.datetime | None = None,
    last_update: datetime.datetime | None = None,
) -> dm.DBCache:
    return dm.DBCache(
        id=_cache_id(name),
        descriptor={},
        delete_after=delete_after,
        costs=0,
        size=len(value),
        value=value,
        # only set explicitly if given, otherwise rely on the server default
        **({'last_update': last_update} if last_update else {}),
    )


# --- unit tests (mocked session) ---


def test_find_cached_value_hit_is_pure_read():
    session = _sync_session(_row(value=b'hello'))

    assert dc.find_cached_value(db_session=session, id='foo') == b'hello'
    _assert_pure_select(session)


def test_find_cached_value_miss():
    session = _sync_session(None)

    assert dc.find_cached_value(db_session=session, id='foo') is None
    session.commit.assert_not_called()


def test_find_cached_value_stale():
    session = _sync_session(_row(delete_after=_now() - datetime.timedelta(minutes=1)))

    assert dc.find_cached_value(db_session=session, id='foo') is None
    session.commit.assert_not_called()


def test_find_cached_value_not_yet_stale():
    fresh = _now() + datetime.timedelta(minutes=1)
    session = _sync_session(_row(value=b'hello', delete_after=fresh))

    assert dc.find_cached_value(db_session=session, id='foo') == b'hello'


@pytest.mark.asyncio
async def test_find_cached_value_async_hit_is_pure_read():
    session = _async_session(_row(value=b'hello'))

    assert await dca.find_cached_value(db_session=session, id='foo') == b'hello'
    _assert_pure_select(session)


@pytest.mark.asyncio
async def test_find_cached_value_async_miss():
    session = _async_session(None)

    assert await dca.find_cached_value(db_session=session, id='foo') is None
    session.commit.assert_not_called()


@pytest.mark.asyncio
async def test_find_cached_value_async_stale():
    session = _async_session(_row(delete_after=_now() - datetime.timedelta(minutes=1)))

    assert await dca.find_cached_value(db_session=session, id='foo') is None
    session.commit.assert_not_called()


@pytest.mark.asyncio
async def test_find_cached_value_async_not_yet_stale():
    fresh = _now() + datetime.timedelta(minutes=1)
    session = _async_session(_row(value=b'hello', delete_after=fresh))

    assert await dca.find_cached_value(db_session=session, id='foo') == b'hello'


# --- against the migrated database ---


def test_find_cached_value_against_db(db_session: sqlalchemy.orm.Session):
    hit = _cache_entry('hit', value=b'hello')
    stale = _cache_entry('stale', delete_after=_now() - datetime.timedelta(minutes=1))
    db_session.add_all([hit, stale])
    db_session.commit()
    db_session.expunge_all()

    assert dc.find_cached_value(db_session=db_session, id=_cache_id('hit')) == b'hello'
    assert dc.find_cached_value(db_session=db_session, id=_cache_id('stale')) is None
    assert dc.find_cached_value(db_session=db_session, id=_cache_id('miss')) is None

    # no ORM entity was loaded into the identity map and nothing is pending to be flushed
    assert len(db_session.identity_map) == 0
    assert not db_session.dirty


@pytest.mark.asyncio
async def test_find_cached_value_async_against_db(db_session_async: sqlasync.AsyncSession):
    hit = _cache_entry('hit', value=b'hello')
    stale = _cache_entry('stale', delete_after=_now() - datetime.timedelta(minutes=1))
    db_session_async.add_all([hit, stale])
    await db_session_async.commit()
    db_session_async.expunge_all()

    for name, expected_value in (('hit', b'hello'), ('stale', None), ('miss', None)):
        value = await dca.find_cached_value(db_session=db_session_async, id=_cache_id(name))
        assert value == expected_value, name

    assert len(db_session_async.identity_map) == 0
    assert not db_session_async.dirty


def _cache_columns(bind: sqlalchemy.Engine | sqlalchemy.Connection) -> dict[str, dict]:
    return {column['name']: column for column in sqlalchemy.inspect(bind).get_columns('cache')}


def _alembic(db_dsn: str, *args: str):
    alembic.config.main(argv=['-c', migrations.ini_path, '-x', f'db_url={db_dsn}', *args])


def test_model_has_no_read_stat_columns():
    assert not READ_STAT_COLUMNS & set(dm.DBCache.__table__.columns.keys())


def test_schema_has_no_read_stat_columns(db_session: sqlalchemy.orm.Session):
    assert not READ_STAT_COLUMNS & set(_cache_columns(db_session.get_bind()))


def test_migrated_cache_table_matches_model(db_session: sqlalchemy.orm.Session):
    """the migrations and `DBCache` must not drift apart (autogenerate would be empty)"""
    with db_session.get_bind().connect() as connection:
        context = alembic.migration.MigrationContext.configure(
            connection=connection,
            opts={'include_object': migrations.include_object},
        )
        diffs = alembic.autogenerate.compare_metadata(context, dm.Base.metadata)

    def _table_name(diff) -> str | None:
        # diffs are tuples `(op, ...)` or lists of tuples (column modifications)
        diff = diff[0] if isinstance(diff, list) else diff
        for item in diff[1:]:
            if isinstance(item, str):
                return item if item == 'cache' else None
            if (table := getattr(item, 'table', None)) is not None:
                return table.name
            if (name := getattr(item, 'name', None)) and isinstance(item, sqlalchemy.Table):
                return name
        return None

    assert [diff for diff in diffs if _table_name(diff) == 'cache'] == []


def test_drop_read_stats_migration_downgrade_restores_columns(_db_dsn: str):
    _alembic(_db_dsn, 'upgrade', 'head')

    engine = sqlalchemy.create_engine(_db_dsn, poolclass=sqlalchemy.pool.NullPool)
    try:
        assert not READ_STAT_COLUMNS & set(_cache_columns(engine))

        _alembic(_db_dsn, 'downgrade', PRE_DROP_READ_STATS_REVISION)
        columns = _cache_columns(engine)
        assert READ_STAT_COLUMNS <= set(columns)
        assert all(columns[name]['nullable'] for name in READ_STAT_COLUMNS)
        assert isinstance(columns['last_read']['type'], sqlalchemy.DateTime)
        assert columns['last_read']['type'].timezone
        assert isinstance(columns['read_count']['type'], sqlalchemy.Integer)

        # re-upgrading drops them again
        _alembic(_db_dsn, 'upgrade', 'head')
        assert not READ_STAT_COLUMNS & set(_cache_columns(engine))
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_prune_cache_prunes_least_recently_updated_first(
    db_session_async: sqlasync.AsyncSession,
):
    now = _now()
    ages = {
        'oldest': datetime.timedelta(days=3),
        'older': datetime.timedelta(days=2),
        'recent': datetime.timedelta(minutes=1),
    }
    db_session_async.add_all(
        [_cache_entry(name, value=b'hello', last_update=now - age) for name, age in ages.items()],
    )
    await db_session_async.commit()
    db_session_async.expunge_all()
    entry_size = len(b'hello')

    cfg = odg.extensions_cfg.CacheManagerConfig(
        delivery_service_url='foo',
        min_pruning_bytes=entry_size,
    )
    await cache_manager.prune_cache(
        cache_size_bytes=3 * entry_size,
        cfg=cfg,
        db_session=db_session_async,
    )

    remaining = (await db_session_async.execute(sqlalchemy.select(dm.DBCache.id))).scalars().all()
    # default weights prune by age: the two least recently updated entries are deleted
    assert remaining == [_cache_id('recent')]
