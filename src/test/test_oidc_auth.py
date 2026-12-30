import datetime
import hashlib
import unittest.mock

import aiohttp.web
import cryptography.hazmat.backends
import cryptography.hazmat.primitives.asymmetric.rsa
import cryptography.hazmat.primitives.serialization
import jwt
import pytest

import deliverydb.model as dm
import middleware.auth
import secret_mgmt.oauth_cfg
import util

ISSUER = 'https://example.com/issuer'
JWKS_URI = 'https://example.com/issuer/jwks'
AUDIENCE = 'delivery-service'
SUB = 'system:serviceaccount:default:ocm-mcp'
ALGORITHM = 'RS256'


@pytest.fixture(autouse=True)
def clear_jwks_clients():
    yield
    middleware.auth._jwks_clients.clear()


@pytest.fixture()
def rsa_key_pair():
    private_key = cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=cryptography.hazmat.backends.default_backend(),
    )
    return private_key, private_key.public_key()


@pytest.fixture()
def oidc_cfg():
    return secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
        role_bindings=[
            secret_mgmt.oauth_cfg.RoleBinding(
                subjects=[
                    secret_mgmt.oauth_cfg.Subject(
                        type=secret_mgmt.oauth_cfg.SubjectType.SUB,
                        name=SUB,
                    ),
                ],
                roles=['reader'],
            ),
        ],
    )


@pytest.fixture()
def jwks_client_mock(rsa_key_pair):
    _, public_key = rsa_key_pair
    signing_key_mock = unittest.mock.MagicMock()
    signing_key_mock.key = public_key
    client_mock = unittest.mock.MagicMock()
    client_mock.get_signing_key_from_jwt.return_value = signing_key_mock
    return client_mock


def make_token(
    private_key,
    issuer: str = ISSUER,
    audience: str | list[str] = AUDIENCE,
    sub: str = SUB,
    expired: bool = False,
    clock_offset: datetime.timedelta = datetime.timedelta(0),
):
    now = datetime.datetime.now(tz=datetime.timezone.utc) + clock_offset
    exp = now - datetime.timedelta(minutes=1) if expired else now + datetime.timedelta(hours=1)
    payload = {
        'iss': issuer,
        'sub': sub,
        'aud': audience,
        'iat': int(now.timestamp()),
        'exp': int(exp.timestamp()),
    }
    private_pem = private_key.private_bytes(
        cryptography.hazmat.primitives.serialization.Encoding.PEM,
        cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8,
        cryptography.hazmat.primitives.serialization.NoEncryption(),
    )
    return jwt.encode(payload, private_pem, algorithm=ALGORITHM)


@pytest.mark.asyncio
async def test_get_jwks_client_rejects_mismatched_issuer(oidc_cfg):
    discovery_response = unittest.mock.AsyncMock()
    discovery_response.raise_for_status = unittest.mock.MagicMock()
    discovery_response.json = unittest.mock.AsyncMock(
        return_value={'jwks_uri': JWKS_URI, 'issuer': 'https://other-issuer.com'},
    )
    discovery_response.__aenter__ = unittest.mock.AsyncMock(return_value=discovery_response)
    discovery_response.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    session_mock = unittest.mock.MagicMock()
    session_mock.get.return_value = discovery_response
    session_mock.__aenter__ = unittest.mock.AsyncMock(return_value=session_mock)
    session_mock.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    with unittest.mock.patch('aiohttp.ClientSession', return_value=session_mock):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth._get_jwks_client(oidc_cfg=oidc_cfg)


@pytest.mark.asyncio
async def test_get_jwks_client_rejects_missing_issuer(oidc_cfg):
    discovery_response = unittest.mock.AsyncMock()
    discovery_response.raise_for_status = unittest.mock.MagicMock()
    discovery_response.json = unittest.mock.AsyncMock(
        return_value={'jwks_uri': JWKS_URI},
    )
    discovery_response.__aenter__ = unittest.mock.AsyncMock(return_value=discovery_response)
    discovery_response.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    session_mock = unittest.mock.MagicMock()
    session_mock.get.return_value = discovery_response
    session_mock.__aenter__ = unittest.mock.AsyncMock(return_value=session_mock)
    session_mock.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    with unittest.mock.patch('aiohttp.ClientSession', return_value=session_mock):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth._get_jwks_client(oidc_cfg=oidc_cfg)


@pytest.mark.asyncio
async def test_get_jwks_client_rejects_redirect(oidc_cfg):
    redirect_response = unittest.mock.AsyncMock()
    redirect_response.raise_for_status = unittest.mock.MagicMock(
        side_effect=aiohttp.ClientResponseError(
            request_info=unittest.mock.MagicMock(),
            history=(),
            status=301,
        ),
    )
    redirect_response.__aenter__ = unittest.mock.AsyncMock(return_value=redirect_response)
    redirect_response.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    session_mock = unittest.mock.MagicMock()
    session_mock.get.return_value = redirect_response
    session_mock.__aenter__ = unittest.mock.AsyncMock(return_value=session_mock)
    session_mock.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    with unittest.mock.patch('aiohttp.ClientSession', return_value=session_mock):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth._get_jwks_client(oidc_cfg=oidc_cfg)


def test_oidc_oauth_cfg_rejects_http_issuer():
    with pytest.raises(ValueError, match='must use HTTPS'):
        secret_mgmt.oauth_cfg.OAuthCfg(
            name='test',
            type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
            api_url='http://example.com/issuer',
            audiences=[AUDIENCE],
        )


@pytest.mark.asyncio
async def test_get_jwks_client_rejects_http_jwks_uri(oidc_cfg):
    discovery_response = unittest.mock.AsyncMock()
    discovery_response.raise_for_status = unittest.mock.MagicMock()
    discovery_response.json = unittest.mock.AsyncMock(
        return_value={'jwks_uri': 'http://example.com/jwks', 'issuer': ISSUER},
    )
    discovery_response.__aenter__ = unittest.mock.AsyncMock(return_value=discovery_response)
    discovery_response.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    session_mock = unittest.mock.MagicMock()
    session_mock.get.return_value = discovery_response
    session_mock.__aenter__ = unittest.mock.AsyncMock(return_value=session_mock)
    session_mock.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    with unittest.mock.patch('aiohttp.ClientSession', return_value=session_mock):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth._get_jwks_client(oidc_cfg=oidc_cfg)


@pytest.mark.asyncio
async def test_get_jwks_client_fetches_discovery_and_jwks_uri(oidc_cfg):
    discovery_response = unittest.mock.AsyncMock()
    discovery_response.raise_for_status = unittest.mock.MagicMock()
    discovery_response.json = unittest.mock.AsyncMock(
        return_value={'jwks_uri': JWKS_URI, 'issuer': ISSUER},
    )
    discovery_response.__aenter__ = unittest.mock.AsyncMock(return_value=discovery_response)
    discovery_response.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    session_mock = unittest.mock.MagicMock()
    session_mock.get.return_value = discovery_response
    session_mock.__aenter__ = unittest.mock.AsyncMock(return_value=session_mock)
    session_mock.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    with unittest.mock.patch('aiohttp.ClientSession', return_value=session_mock) as session_cls:
        with unittest.mock.patch('jwt.PyJWKClient') as jwks_client_cls:
            await middleware.auth._get_jwks_client(oidc_cfg=oidc_cfg)

    session_cls.assert_called_once_with(headers={})
    session_mock.get.assert_called_once_with(
        oidc_cfg.well_known_url,
        timeout=unittest.mock.ANY,
        allow_redirects=False,
        ssl=None,
    )
    jwks_client_cls.assert_called_once_with(
        JWKS_URI,
        cache_keys=True,
        ssl_context=None,
        headers=None,
    )


@pytest.mark.asyncio
async def test_get_jwks_client_missing_jwks_uri(oidc_cfg):
    discovery_response = unittest.mock.AsyncMock()
    discovery_response.raise_for_status = unittest.mock.MagicMock()
    discovery_response.json = unittest.mock.AsyncMock(return_value={'issuer': ISSUER})
    discovery_response.__aenter__ = unittest.mock.AsyncMock(return_value=discovery_response)
    discovery_response.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    session_mock = unittest.mock.MagicMock()
    session_mock.get.return_value = discovery_response
    session_mock.__aenter__ = unittest.mock.AsyncMock(return_value=session_mock)
    session_mock.__aexit__ = unittest.mock.AsyncMock(return_value=False)

    with unittest.mock.patch('aiohttp.ClientSession', return_value=session_mock):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth._get_jwks_client(oidc_cfg=oidc_cfg)


@pytest.mark.asyncio
async def test_get_jwks_client_reuses_cached_client(oidc_cfg, jwks_client_mock):
    middleware.auth._jwks_clients[oidc_cfg.issuer] = jwks_client_mock

    with unittest.mock.patch('aiohttp.ClientSession') as session_cls:
        result = await middleware.auth._get_jwks_client(oidc_cfg=oidc_cfg)

    session_cls.assert_not_called()
    assert result is jwks_client_mock


@pytest.mark.asyncio
async def test_verify_oidc_token_valid(rsa_key_pair, oidc_cfg, jwks_client_mock):
    private_key, _ = rsa_key_pair
    token = make_token(private_key)

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        result = await middleware.auth.verify_oidc_token(
            token=token,
            oidc_cfg=oidc_cfg,
        )

    assert isinstance(result, dm.OAuthUserIdentifier)
    assert result.username == SUB
    assert result.issuer == ISSUER


@pytest.mark.asyncio
async def test_verify_oidc_token_iat_within_leeway(rsa_key_pair, oidc_cfg, jwks_client_mock):
    private_key, _ = rsa_key_pair
    token = make_token(private_key, clock_offset=datetime.timedelta(seconds=5))

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        result = await middleware.auth.verify_oidc_token(
            token=token,
            oidc_cfg=oidc_cfg,
        )

    assert isinstance(result, dm.OAuthUserIdentifier)
    assert result.username == SUB
    assert result.issuer == ISSUER


@pytest.mark.asyncio
async def test_verify_oidc_token_iat_beyond_leeway(rsa_key_pair, oidc_cfg, jwks_client_mock):
    private_key, _ = rsa_key_pair
    token = make_token(private_key, clock_offset=datetime.timedelta(minutes=5))

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(
                token=token,
                oidc_cfg=oidc_cfg,
            )


@pytest.mark.asyncio
async def test_verify_oidc_token_exp_within_leeway(rsa_key_pair, oidc_cfg, jwks_client_mock):
    private_key, _ = rsa_key_pair
    token = make_token(private_key, clock_offset=-datetime.timedelta(hours=1, seconds=5))

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        result = await middleware.auth.verify_oidc_token(
            token=token,
            oidc_cfg=oidc_cfg,
        )

    assert isinstance(result, dm.OAuthUserIdentifier)
    assert result.username == SUB
    assert result.issuer == ISSUER


@pytest.mark.asyncio
async def test_verify_oidc_token_exp_beyond_leeway(rsa_key_pair, oidc_cfg, jwks_client_mock):
    private_key, _ = rsa_key_pair
    token = make_token(private_key, clock_offset=-datetime.timedelta(hours=1, minutes=5))

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(
                token=token,
                oidc_cfg=oidc_cfg,
            )


@pytest.mark.asyncio
async def test_verify_oidc_token_wrong_audience(rsa_key_pair, oidc_cfg, jwks_client_mock):
    private_key, _ = rsa_key_pair
    token = make_token(private_key, audience='wrong-audience')

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(
                token=token,
                oidc_cfg=oidc_cfg,
            )


@pytest.mark.asyncio
async def test_verify_oidc_token_wrong_issuer(rsa_key_pair, oidc_cfg, jwks_client_mock):
    private_key, _ = rsa_key_pair
    token = make_token(private_key, issuer='https://other-issuer.com')

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(
                token=token,
                oidc_cfg=oidc_cfg,
            )


@pytest.mark.asyncio
async def test_verify_oidc_token_jwks_failure(rsa_key_pair, oidc_cfg):
    private_key, _ = rsa_key_pair
    token = make_token(private_key)

    jwks_client_mock = unittest.mock.MagicMock()
    jwks_client_mock.get_signing_key_from_jwt.side_effect = Exception('JWKS fetch failed')

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(
                token=token,
                oidc_cfg=oidc_cfg,
            )


def test_find_oauth_role_bindings_match(oidc_cfg):
    identifier = dm.OAuthUserIdentifier(username=SUB, issuer=ISSUER)
    role_bindings = list(middleware.auth.find_oauth_role_bindings(oidc_cfg, identifier))

    assert len(role_bindings) == 1
    assert role_bindings[0].name == 'reader'


def test_find_oauth_role_bindings_no_match(oidc_cfg):
    identifier = dm.OAuthUserIdentifier(
        username='system:serviceaccount:other:other-sa',
        issuer=ISSUER,
    )
    role_bindings = list(middleware.auth.find_oauth_role_bindings(oidc_cfg, identifier))

    assert role_bindings == []


def test_find_oauth_role_bindings_regex_match():
    cfg = secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
        role_bindings=[
            secret_mgmt.oauth_cfg.RoleBinding(
                subjects=[
                    secret_mgmt.oauth_cfg.Subject(
                        type=secret_mgmt.oauth_cfg.SubjectType.SUB,
                        name='system:serviceaccount:default:.*',
                    ),
                ],
                roles=['reader'],
            ),
        ],
    )
    identifier = dm.OAuthUserIdentifier(username=SUB, issuer=ISSUER)
    role_bindings = list(middleware.auth.find_oauth_role_bindings(cfg, identifier))

    assert len(role_bindings) == 1


@pytest.mark.asyncio
async def test_verify_oidc_token_missing_exp(rsa_key_pair, oidc_cfg, jwks_client_mock):
    private_key, _ = rsa_key_pair
    # token without exp claim
    private_pem = private_key.private_bytes(
        cryptography.hazmat.primitives.serialization.Encoding.PEM,
        cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8,
        cryptography.hazmat.primitives.serialization.NoEncryption(),
    )
    token = jwt.encode(
        {
            'iss': ISSUER,
            'sub': SUB,
            'aud': AUDIENCE,
            'iat': int(datetime.datetime.now(tz=datetime.timezone.utc).timestamp()),
        },
        private_pem,
        algorithm=ALGORITHM,
    )

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(
                token=token,
                oidc_cfg=oidc_cfg,
            )


@pytest.mark.asyncio
async def test_verify_oidc_token_wrong_algorithm(oidc_cfg, jwks_client_mock):
    # HS256 token — not RS256, should be rejected
    token = jwt.encode(
        {
            'iss': ISSUER,
            'sub': SUB,
            'aud': AUDIENCE,
            'iat': int(datetime.datetime.now(tz=datetime.timezone.utc).timestamp()),
            'exp': int(
                (
                    datetime.datetime.now(tz=datetime.timezone.utc) + datetime.timedelta(hours=1)
                ).timestamp(),
            ),
        },
        'secret-key-padded-to-32-bytes-min',
        algorithm='HS256',
    )

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(
                token=token,
                oidc_cfg=oidc_cfg,
            )


def test_oidc_issuer_lookup_found(oidc_cfg):
    token = jwt.encode(
        {'iss': ISSUER, 'sub': SUB, 'aud': AUDIENCE},
        'secret-key-padded-to-32-bytes-min',
        algorithm='HS256',
    )
    result = middleware.auth.find_oidc_cfg(token=token, oidc_cfgs=[oidc_cfg])
    assert result is oidc_cfg


def test_oidc_issuer_lookup_not_found(oidc_cfg):
    token = jwt.encode(
        {'iss': 'https://unknown-issuer.com', 'sub': SUB, 'aud': AUDIENCE},
        'secret-key-padded-to-32-bytes-min',
        algorithm='HS256',
    )
    with pytest.raises(aiohttp.web.HTTPUnauthorized):
        middleware.auth.find_oidc_cfg(token=token, oidc_cfgs=[oidc_cfg])


def test_oidc_issuer_lookup_malformed_token(oidc_cfg):
    with pytest.raises(aiohttp.web.HTTPUnauthorized):
        middleware.auth.find_oidc_cfg(token='not.a.jwt', oidc_cfgs=[oidc_cfg])


def test_deserialised_identifier_oidc():
    user_identifiers = dm.UserIdentifiers()
    user_identifiers.type = secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC
    user_identifiers.identifier = {'sub': SUB, 'issuer': ISSUER}

    result = user_identifiers.deserialised_identifier

    assert isinstance(result, dm.OAuthUserIdentifier)
    assert result.username == SUB
    assert result.issuer == ISSUER


def test_find_oauth_role_bindings_group_match():
    cfg = secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
        role_bindings=[
            secret_mgmt.oauth_cfg.RoleBinding(
                subjects=[
                    secret_mgmt.oauth_cfg.Subject(
                        type=secret_mgmt.oauth_cfg.SubjectType.GROUP,
                        name='my-team',
                    ),
                ],
                roles=['writer'],
            ),
        ],
    )
    identifier = dm.OAuthUserIdentifier(
        username=SUB,
        issuer=ISSUER,
        groups=['my-team', 'other-team'],
    )
    role_bindings = list(middleware.auth.find_oauth_role_bindings(cfg, identifier))

    assert len(role_bindings) == 1
    assert role_bindings[0].name == 'writer'
    assert role_bindings[0].origin.group == 'my-team'


def test_find_oauth_role_bindings_group_no_match():
    cfg = secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
        role_bindings=[
            secret_mgmt.oauth_cfg.RoleBinding(
                subjects=[
                    secret_mgmt.oauth_cfg.Subject(
                        type=secret_mgmt.oauth_cfg.SubjectType.GROUP,
                        name='my-team',
                    ),
                ],
                roles=['writer'],
            ),
        ],
    )
    identifier = dm.OAuthUserIdentifier(username=SUB, issuer=ISSUER, groups=['other-team'])
    role_bindings = list(middleware.auth.find_oauth_role_bindings(cfg, identifier))

    assert role_bindings == []


@pytest.mark.asyncio
async def test_verify_oidc_token_includes_groups(rsa_key_pair, jwks_client_mock):
    private_key, _ = rsa_key_pair
    cfg = secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
        groups_claim='groups',
    )

    now = datetime.datetime.now(tz=datetime.timezone.utc)
    private_pem = private_key.private_bytes(
        cryptography.hazmat.primitives.serialization.Encoding.PEM,
        cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8,
        cryptography.hazmat.primitives.serialization.NoEncryption(),
    )
    token = jwt.encode(
        {
            'iss': ISSUER,
            'sub': SUB,
            'aud': AUDIENCE,
            'iat': int(now.timestamp()),
            'exp': int((now + datetime.timedelta(hours=1)).timestamp()),
            'groups': ['my-team', 'other-team'],
        },
        private_pem,
        algorithm=ALGORITHM,
    )

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        result = await middleware.auth.verify_oidc_token(token=token, oidc_cfg=cfg)

    assert result.groups == ['my-team', 'other-team']


@pytest.mark.asyncio
async def test_verify_oidc_token_groups_default_empty(rsa_key_pair, oidc_cfg, jwks_client_mock):
    private_key, _ = rsa_key_pair
    token = make_token(private_key)  # no groups claim

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        result = await middleware.auth.verify_oidc_token(token=token, oidc_cfg=oidc_cfg)

    assert result.groups == []


@pytest.mark.asyncio
async def test_verify_oidc_token_custom_username_claim(rsa_key_pair, jwks_client_mock):
    private_key, _ = rsa_key_pair
    cfg = secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
        username_claim='email',
    )

    now = datetime.datetime.now(tz=datetime.timezone.utc)
    private_pem = private_key.private_bytes(
        cryptography.hazmat.primitives.serialization.Encoding.PEM,
        cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8,
        cryptography.hazmat.primitives.serialization.NoEncryption(),
    )
    token = jwt.encode(
        {
            'iss': ISSUER,
            'sub': SUB,
            'aud': AUDIENCE,
            'iat': int(now.timestamp()),
            'exp': int((now + datetime.timedelta(hours=1)).timestamp()),
            'email': 'user@example.com',
        },
        private_pem,
        algorithm=ALGORITHM,
    )

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        result = await middleware.auth.verify_oidc_token(token=token, oidc_cfg=cfg)

    assert result.username == 'user@example.com'


@pytest.mark.asyncio
async def test_verify_oidc_token_missing_username_claim(rsa_key_pair, jwks_client_mock):
    private_key, _ = rsa_key_pair
    cfg = secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
        username_claim='email',
    )

    now = datetime.datetime.now(tz=datetime.timezone.utc)
    private_pem = private_key.private_bytes(
        cryptography.hazmat.primitives.serialization.Encoding.PEM,
        cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8,
        cryptography.hazmat.primitives.serialization.NoEncryption(),
    )
    token = jwt.encode(
        {
            'iss': ISSUER,
            'sub': SUB,
            'aud': AUDIENCE,
            'iat': int(now.timestamp()),
            'exp': int((now + datetime.timedelta(hours=1)).timestamp()),
            # no 'email' claim
        },
        private_pem,
        algorithm=ALGORITHM,
    )

    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(token=token, oidc_cfg=cfg)


@pytest.mark.asyncio
async def test_verify_oidc_token_rejects_non_string_groups(rsa_key_pair, jwks_client_mock):
    private_key, _ = rsa_key_pair
    cfg = secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
    )

    now = datetime.datetime.now(tz=datetime.timezone.utc)
    private_pem = private_key.private_bytes(
        cryptography.hazmat.primitives.serialization.Encoding.PEM,
        cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8,
        cryptography.hazmat.primitives.serialization.NoEncryption(),
    )

    for bad_groups in (['valid', 42], 'devs'):
        token = jwt.encode(
            {
                'iss': ISSUER,
                'sub': SUB,
                'aud': AUDIENCE,
                'iat': int(now.timestamp()),
                'exp': int((now + datetime.timedelta(hours=1)).timestamp()),
                'groups': bad_groups,
            },
            private_pem,
            algorithm=ALGORITHM,
        )
        with unittest.mock.patch(
            'middleware.auth._get_jwks_client',
            return_value=jwks_client_mock,
        ):
            with pytest.raises(aiohttp.web.HTTPUnauthorized):
                await middleware.auth.verify_oidc_token(token=token, oidc_cfg=cfg)


@pytest.mark.asyncio
async def test_verify_oidc_token_rejects_non_string_username(rsa_key_pair, jwks_client_mock):
    private_key, _ = rsa_key_pair
    cfg = secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
        username_claim='id',
    )

    now = datetime.datetime.now(tz=datetime.timezone.utc)
    private_pem = private_key.private_bytes(
        cryptography.hazmat.primitives.serialization.Encoding.PEM,
        cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8,
        cryptography.hazmat.primitives.serialization.NoEncryption(),
    )
    token = jwt.encode(
        {
            'iss': ISSUER,
            'sub': SUB,
            'aud': AUDIENCE,
            'iat': int(now.timestamp()),
            'exp': int((now + datetime.timedelta(hours=1)).timestamp()),
            'id': 42,
        },
        private_pem,
        algorithm=ALGORITHM,
    )
    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(token=token, oidc_cfg=cfg)


@pytest.mark.asyncio
async def test_verify_oidc_token_requires_sub_claim(rsa_key_pair, jwks_client_mock):
    private_key, _ = rsa_key_pair
    cfg = secret_mgmt.oauth_cfg.OAuthCfg(
        name='test',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url=ISSUER,
        audiences=[AUDIENCE],
        username_claim='email',
    )

    now = datetime.datetime.now(tz=datetime.timezone.utc)
    private_pem = private_key.private_bytes(
        cryptography.hazmat.primitives.serialization.Encoding.PEM,
        cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8,
        cryptography.hazmat.primitives.serialization.NoEncryption(),
    )
    # token has custom username_claim but no 'sub'
    token = jwt.encode(
        {
            'iss': ISSUER,
            'aud': AUDIENCE,
            'iat': int(now.timestamp()),
            'exp': int((now + datetime.timedelta(hours=1)).timestamp()),
            'email': 'user@example.com',
        },
        private_pem,
        algorithm=ALGORITHM,
    )
    with unittest.mock.patch(
        'middleware.auth._get_jwks_client',
        return_value=jwks_client_mock,
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await middleware.auth.verify_oidc_token(token=token, oidc_cfg=cfg)


def test_legacy_oidc_digest_migrated_on_relogin():
    identifier = dm.OAuthUserIdentifier(
        username=SUB,
        issuer=ISSUER,
        groups=[],
    )

    legacy_normalised = f'sub:{SUB}_issuer:{ISSUER}'
    legacy_digest = hashlib.sha1(
        legacy_normalised.encode('utf-8'),
        usedforsecurity=False,
    ).hexdigest()

    # Simulate a legacy row
    legacy_row = dm.UserIdentifiers()
    legacy_row.type = secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC
    legacy_row.identifier = {'sub': SUB, 'issuer': ISSUER}
    legacy_row.identifier_normalised_digest = legacy_digest

    assert legacy_row.identifier_normalised_digest == legacy_digest
    assert legacy_row.identifier_normalised_digest != identifier.normalised_digest

    # Apply migration (mirrors auth.py login path)
    legacy_row.identifier = util.dict_serialisation(identifier)
    legacy_row.identifier_normalised_digest = identifier.normalised_digest

    assert legacy_row.identifier_normalised_digest == identifier.normalised_digest
    assert legacy_row.identifier == {'username': SUB, 'issuer': ISSUER, 'groups': []}
