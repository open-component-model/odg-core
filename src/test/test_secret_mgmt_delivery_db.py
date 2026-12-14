import dacite
import pytest
import sqlalchemy.engine

from secret_mgmt.delivery_db import DeliveryDB, SSLMode


def _query(url: str) -> dict[str, str]:
    return dict(sqlalchemy.engine.make_url(url).query)


def test_sslmode_defaults_to_require_in_cluster():
    db = DeliveryDB(password='pw')
    url = db.connection_url(namespace='odg')

    assert _query(url) == {'sslmode': 'require'}
    assert 'delivery-db.odg.svc.cluster.local' in url


def test_sslmode_defaults_to_require_external():
    db = DeliveryDB(password='pw', hostname='10.0.0.1', database='odg')
    url = db.connection_url(namespace='odg')

    assert _query(url) == {'sslmode': 'require'}
    assert url == 'postgresql+psycopg://postgres:pw@10.0.0.1:5432/odg?sslmode=require'


def test_sslmode_can_be_disabled():
    db = DeliveryDB(password='pw', sslmode=SSLMode.DISABLE)

    assert _query(db.connection_url(namespace='odg')) == {'sslmode': 'disable'}


def test_sslmode_applies_to_other_schemas():
    # used by `delivery_db_backup` to hand the url to `pg_dump`
    db = DeliveryDB(password='pw')
    url = db.connection_url(namespace='odg', schema='postgres')

    assert url.startswith('postgres://')
    assert _query(url) == {'sslmode': 'require'}


def test_sslmode_parsed_from_secret_values():
    config = dacite.Config(cast=[SSLMode])

    default = dacite.from_dict(DeliveryDB, {'password': 'pw'}, config=config)
    assert default.sslmode is SSLMode.REQUIRE

    disabled = dacite.from_dict(DeliveryDB, {'password': 'pw', 'sslmode': 'disable'}, config=config)
    assert disabled.sslmode is SSLMode.DISABLE


def test_sslmode_invalid_value_rejected():
    with pytest.raises(ValueError):
        SSLMode('requre')
