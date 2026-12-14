import collections.abc
import dataclasses

import meteorjson as orjson
import sqlalchemy
import sqlalchemy.dialects.postgresql as sap
import sqlalchemy.ext.asyncio as sqlasync
import sqlalchemy.orm.session
import structlog
from psycopg.types.json import set_json_dumps, set_json_loads

logger = structlog.get_logger(__name__)

set_json_loads(orjson.loads)
set_json_dumps(orjson.dumps)


def do_raise(self):
    raise RuntimeError('JSONB is not allowed, use JSON instead')


# prevent usage of postgresql exclusive `JSONB`
sap.JSONB.__init__ = do_raise

# pool configuration for low-priority sessions (small pool, long timeout)
DB_POOL_LOW_PRIO_SIZE = 2
DB_POOL_LOW_PRIO_MAX_OVERFLOW = 1
DB_POOL_LOW_PRIO_TIMEOUT = 300

# replace pooled connections after this time so connections authenticated with rotated-out
# credentials don't outlive the credentials' grace period
_DB_POOL_RECYCLE_SECONDS = 60 * 60

type _PoolCfg = tuple[int, int, int]  # (pool_size, max_overflow, pool_timeout)


@dataclasses.dataclass(frozen=True)
class _CachedEngine[EngineT, SessionmakerT]:
    engine: EngineT
    sessionmaker: SessionmakerT


_engines_async: dict[
    _PoolCfg,
    _CachedEngine[
        sqlasync.AsyncEngine,
        sqlasync.async_sessionmaker[sqlasync.session.AsyncSession],
    ],
] = {}

_engines: dict[
    _PoolCfg,
    _CachedEngine[
        sqlalchemy.engine.Engine,
        sqlalchemy.orm.sessionmaker[sqlalchemy.orm.session.Session],
    ],
] = {}


def _create_engine[EngineT](
    engine_factory: collections.abc.Callable[..., EngineT],
    url: sqlalchemy.engine.URL,
    pool_size: int,
    max_overflow: int,
    pool_timeout: int,
) -> EngineT:
    """
    Shared settings for sync and async engines.

    `engine_factory` is `sqlalchemy.create_engine` or `sqlasync.create_async_engine`. Callers look
    it up at call time, so the global patch of `odg.telemetry.configure_telemetry()` applies
    (hence no SQLAlchemyInstrumentor here; calling instrument() twice would no-op with a warning).
    """
    return engine_factory(
        url,
        echo=False,
        future=True,
        # generic sa.JSON columns are (de)serialised by sqlalchemy itself (stdlib json by
        # default); psycopg's set_json_loads/dumps above never fires for them
        json_serializer=lambda data: orjson.dumps(data).decode(),
        json_deserializer=orjson.loads,
        pool_pre_ping=True,
        pool_recycle=_DB_POOL_RECYCLE_SECONDS,
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_timeout=pool_timeout,
        connect_args={
            # Kill sessions left idle-in-transaction after 30 min to prevent lock storms.
            'options': '-c idle_in_transaction_session_timeout=1800000',
        },
    )


async def _sqlalchemy_sessionmaker_async(
    db_url: str,
    pool_size: int = 5,
    max_overflow: int = 10,
    pool_timeout: int = 30,
) -> sqlasync.async_sessionmaker[sqlasync.session.AsyncSession]:
    # don't use regular caching here to prevent issues with coroutines as return type
    url = sqlalchemy.engine.make_url(db_url)  # masks password in repr
    pool_cfg: _PoolCfg = (pool_size, max_overflow, pool_timeout)
    cached = _engines_async.get(pool_cfg)

    if cached and cached.engine.url == url:
        return cached.sessionmaker

    # first call, or url changed (credentials rotated): build new engine, then dispose the old one
    engine = _create_engine(sqlasync.create_async_engine, url, *pool_cfg)
    sessionmaker = sqlasync.async_sessionmaker(bind=engine)
    _engines_async[pool_cfg] = _CachedEngine(engine=engine, sessionmaker=sessionmaker)

    if cached:
        # dispose only _after_ the new engine is registered so that concurrent callers never
        # pick up the outdated one while awaiting here
        logger.info('db credentials changed, recreated engine', pool_cfg=pool_cfg)
        await cached.engine.dispose()

    return sessionmaker


async def sqlalchemy_session_async(
    db_url: str,
    pool_size: int = 5,
    max_overflow: int = 10,
    pool_timeout: int = 30,
) -> sqlasync.session.AsyncSession:
    """
    Caller must close database-session.

    Using session object managed by `middleware.db_session_middleware` middleware is the preferred
    way to obtain a database-session.
    """
    sessionmaker = await _sqlalchemy_sessionmaker_async(
        db_url=db_url,
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_timeout=pool_timeout,
    )

    return sessionmaker()


def _sqlalchemy_sessionmaker(
    db_url: str,
    pool_size: int = 5,
    max_overflow: int = 10,
    pool_timeout: int = 30,
) -> sqlalchemy.orm.sessionmaker[sqlalchemy.orm.session.Session]:
    url = sqlalchemy.engine.make_url(db_url)  # masks password in repr
    pool_cfg: _PoolCfg = (pool_size, max_overflow, pool_timeout)
    cached = _engines.get(pool_cfg)

    if cached and cached.engine.url == url:
        return cached.sessionmaker

    # first call, or url changed (credentials rotated): build new engine, then dispose the old one
    engine = _create_engine(sqlalchemy.create_engine, url, *pool_cfg)
    sessionmaker = sqlalchemy.orm.sessionmaker(bind=engine)
    _engines[pool_cfg] = _CachedEngine(engine=engine, sessionmaker=sessionmaker)

    if cached:
        # dispose only _after_ the new engine is registered (see async variant)
        logger.info('db credentials changed, recreated engine', pool_cfg=pool_cfg)
        cached.engine.dispose()

    return sessionmaker


def sqlalchemy_session(
    db_url: str,
    pool_size: int = 5,
    max_overflow: int = 10,
    pool_timeout: int = 30,
) -> sqlalchemy.orm.session.Session:
    """
    Caller must close database-session.
    """
    sessionmaker = _sqlalchemy_sessionmaker(
        db_url=db_url,
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_timeout=pool_timeout,
    )

    return sessionmaker()
