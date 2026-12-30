import asyncio
import collections.abc
import dataclasses
import datetime
import enum
import functools
import hashlib
import http
import pathlib
import re
import ssl
import urllib.parse
import uuid

import cachetools
import aiohttp
import aiohttp.typedefs
import aiohttp.web
import Crypto.PublicKey.RSA
import cryptography.hazmat.primitives.asymmetric.rsa
import dacite
import jsonschema
import jsonschema.exceptions
import jwt
import meteorjson as orjson
import sqlalchemy.ext.asyncio as sqlasync
import sqlalchemy.orm
import structlog
import yaml

import consts
import ctx_util
import deliverydb.model as dm
import lookups
import odg.audit
import odg_client.jwt
import paths
import secret_mgmt.oauth_cfg
import secret_mgmt.rbac
import secret_mgmt.signing_cfg
import util

logger = structlog.get_logger(__name__)

SESSION_TOKEN_MAX_AGE = datetime.timedelta(minutes=5)
OIDC_TOKEN_LEEWAY = datetime.timedelta(seconds=30)

_jwks_clients: cachetools.TTLCache[str, jwt.PyJWKClient] = cachetools.TTLCache(maxsize=16, ttl=300)
REFRESH_TOKEN_MAX_AGE = datetime.timedelta(days=183)

# POST /auth requires no authentication -> bound its body size (16 KiB is generous for login
# payloads, incl. OIDC JWTs) so unauthenticated clients cannot force unbounded buffering
POST_AUTH_BODY_MAX_SIZE = 16 * 1024


class GithubRoutes:
    def __init__(self, api_url: str):
        self.api_url = api_url

    def _url(self, *parts):
        return util.urljoin(
            self.api_url,
            *parts,
        )

    def current_user(self):
        return self._url('user')

    def current_user_teams(self):
        return self._url('user', 'teams')

    def current_user_orgs(self):
        return self._url('user', 'orgs')

    def current_app(self):
        return self._url('app')


class GithubApi:
    def __init__(
        self,
        api_url: str,
        access_token: str | None = None,
        bearer_token: str | None = None,
    ):
        self._routes = GithubRoutes(api_url=api_url)
        self._access_token = access_token
        self._bearer_token = bearer_token
        self.session = aiohttp.ClientSession()

    async def _get(self, *args, **kwargs):
        if 'headers' not in kwargs:
            kwargs['headers'] = {}
        headers = kwargs['headers']
        if self._bearer_token:
            headers['Authorization'] = f'Bearer {self._bearer_token}'
        elif self._access_token:
            headers['Authorization'] = f'token {self._access_token}'

        async with self.session.get(*args, **kwargs) as res:
            res.raise_for_status()

            return await res.json()

    async def current_user(self):
        return await self._get(self._routes.current_user())

    async def current_user_teams(self):
        return await self._get(self._routes.current_user_teams())

    async def current_user_orgs(self):
        return await self._get(self._routes.current_user_orgs())

    async def current_app(self):
        return await self._get(self._routes.current_app())

    async def close_connection(self):
        await self.session.close()


class AuthType(enum.Enum):
    NONE = None
    BEARER = 'Bearer'


def noauth(cls):
    """
    class decorator used to disable authentication for the receiving aiohttp request handler
    """
    cls.auth = AuthType.NONE
    return cls


_token_payload_schema: dict = yaml.safe_load(open(paths.token_jsonschema_path, 'rb'))
_token_payload_validator: jsonschema.protocols.Validator = jsonschema.Draft202012Validator(
    _token_payload_schema,
)


@functools.lru_cache(maxsize=32)
def _prepared_signing_key(
    private_key: str,
    algorithm: str,
) -> cryptography.hazmat.primitives.asymmetric.rsa.RSAPrivateKey | bytes:
    alg_obj = jwt.get_algorithm_by_name(algorithm)
    return alg_obj.prepare_key(private_key)


async def _fetch_oauth_endpoints(
    well_known_url: str,
) -> tuple[str, str, str, str, bool]:
    """
    Returns (authorization_url, token_url, userinfo_url, issuer, pkce_s256_supported)
    """
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(
                well_known_url,
                timeout=aiohttp.ClientTimeout(total=10),
                allow_redirects=False,
            ) as res:
                res.raise_for_status()

                discovery = await res.json()
    except Exception:
        raise aiohttp.web.HTTPUnauthorized(
            text=f'failed to fetch OIDC discovery document from {well_known_url}',
        )

    authorization_url = discovery.get('authorization_endpoint')
    token_url = discovery.get('token_endpoint')
    userinfo_url = discovery.get('userinfo_endpoint')
    issuer = discovery.get('issuer')

    if not authorization_url or not token_url or not userinfo_url or not issuer:
        raise aiohttp.web.HTTPNotFound(
            text=f'well-known config under {well_known_url} is missing endpoints',
        )

    expected_origin = urllib.parse.urlparse(well_known_url)
    for name, url in (
        ('authorization_endpoint', authorization_url),
        ('token_endpoint', token_url),
        ('userinfo_endpoint', userinfo_url),
        ('issuer', issuer),
    ):
        parsed = urllib.parse.urlparse(url)
        if (parsed.scheme, parsed.netloc) != (expected_origin.scheme, expected_origin.netloc):
            raise aiohttp.web.HTTPBadGateway(
                text=f'discovery {name} {url!r} does not match origin of {well_known_url}',
            )

    pkce_s256_supported = 'S256' in (discovery.get('code_challenge_methods_supported') or [])

    return authorization_url, token_url, userinfo_url, issuer, pkce_s256_supported


@noauth
class OAuthCfgs(aiohttp.web.View):
    async def get(self):
        """
        ---
        tags:
        - Authentication
        responses:
          "200":
            description: Successful operation.
            content:
              application/json:
                schema:
                  $ref: '#/components/schemas/AuthConfig'
        """

        async def oauth_cfg_to_dict(
            oauth_cfg: secret_mgmt.oauth_cfg.OAuthCfg,
        ) -> dict | None:
            hostname = urllib.parse.urlparse(oauth_cfg.api_url).hostname.lower()

            # note: no `redirect_uri`/`oauth_url_with_redirect` here on purpose: the OAuth
            # callback is owned by the UI (its landing page POSTs the code to /auth); GET
            # /auth (the former callback target) returns 410 Gone
            if not (oauth_url := oauth_cfg.authorization_url):
                try:
                    oauth_url, _, _, _, pkce_s256_supported = await _fetch_oauth_endpoints(
                        well_known_url=oauth_cfg.well_known_url,
                    )
                except Exception:
                    logger.warning(
                        'skipping oauth provider: discovery failed',
                        well_known_url=oauth_cfg.well_known_url,
                    )
                    return None
            else:
                pkce_s256_supported = False

            return {
                'name': oauth_cfg.name,
                'hostname': hostname,
                'api_url': oauth_cfg.api_url,
                'oauth_url': oauth_url,
                'client_id': oauth_cfg.client_id,
                'scope': oauth_cfg.scope,
                'pkce_supported': pkce_s256_supported,
            }

        secret_factory = ctx_util.secret_factory()

        try:
            oauth_cfgs = secret_factory.oauth_cfg()
        except secret_mgmt.SecretTypeNotFound:
            oauth_cfgs = []

        return aiohttp.web.json_response(
            data=[
                cfg_dict
                for oauth_cfg in oauth_cfgs
                # oidc cfgs have no interactive (dashboard) login flow
                if oauth_cfg.type is not secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC
                and (cfg_dict := await oauth_cfg_to_dict(oauth_cfg)) is not None
            ],
        )


def find_oauth_cfg(
    oauth_cfgs: collections.abc.Iterable[secret_mgmt.oauth_cfg.OAuthCfg],
    api_url: str | None = None,
    client_id: str | None = None,
) -> secret_mgmt.oauth_cfg.OAuthCfg:
    if not (bool(api_url) ^ bool(client_id)):
        raise ValueError('exactly one of `api_url` and `client_id` must be provided')

    if api_url:
        for oauth_cfg in oauth_cfgs:
            if oauth_cfg.api_url == api_url:
                return oauth_cfg

        raise aiohttp.web.HTTPUnauthorized(
            headers={
                'WWW-Authenticate': 'invalid api_url or client_id',
            },
        )

    for oauth_cfg in oauth_cfgs:
        if oauth_cfg.client_id == client_id:
            return oauth_cfg

    raise aiohttp.web.HTTPUnauthorized(
        headers={
            'WWW-Authenticate': 'invalid api_url or client_id',
        },
    )


def find_signing_cfg(
    signing_cfgs: collections.abc.Iterable[secret_mgmt.signing_cfg.SigningCfg],
) -> secret_mgmt.signing_cfg.SigningCfg:
    if not signing_cfgs:
        raise aiohttp.web.HTTPInternalServerError(text='could not retrieve signing cfgs')

    return max(signing_cfgs, key=lambda cfg: cfg.priority)


async def find_github_identifier(
    oauth_cfg: secret_mgmt.oauth_cfg.OAuthCfg,
    github_access_token: str | None = None,
    github_code: str | None = None,
    redirect_uri: str | None = None,
) -> dm.GitHubAppIdentifier | dm.GitHubUserIdentifier:
    if github_code:
        # pass the OAuth parameters in the POST body (RFC 6749), so the client secret does not
        # end up in (access) logs of proxies/gateways along the way
        async with aiohttp.ClientSession() as session:
            async with session.post(
                url=oauth_cfg.token_url,
                data={
                    'client_id': oauth_cfg.client_id,
                    'client_secret': oauth_cfg.client_secret,
                    'code': github_code,
                    **({'redirect_uri': redirect_uri} if redirect_uri else {}),
                },
            ) as res:
                res.raise_for_status()

                if 'json' in res.content_type:
                    parsed_raw = await res.json()

                    def get_field(key: str) -> str | None:
                        return parsed_raw.get(key)
                else:
                    parsed_raw = urllib.parse.parse_qs(await res.text())

                    def get_field(key: str) -> str | None:
                        return (parsed_raw.get(key) or [None])[0]

                if error := get_field('error'):
                    raise aiohttp.web.HTTPUnauthorized(
                        text=get_field('error_description') or error,
                    )

                if not (github_access_token := get_field('access_token')):
                    raise aiohttp.web.HTTPUnauthorized(
                        text='token response is missing access_token',
                    )

    elif not github_access_token:
        raise ValueError('either a `github_code` or an `github_access_token` must be provided')

    if github_access_token.startswith('ey'):
        # GitHub App is trying to login using a JWT
        gh_api = GithubApi(
            api_url=oauth_cfg.api_url,
            bearer_token=github_access_token,
        )

        try:
            app = await gh_api.current_app()
        except Exception as e:
            logger.warning(f'failed to retrieve app info for {oauth_cfg.api_url=}: {e}')
            raise aiohttp.web.HTTPUnauthorized
        finally:
            await gh_api.close_connection()

        return dm.GitHubAppIdentifier(
            app_name=app['slug'],
            hostname=urllib.parse.urlparse(oauth_cfg.api_url).hostname.lower(),
        )

    gh_api = GithubApi(
        api_url=oauth_cfg.api_url,
        access_token=github_access_token,
    )

    try:
        user = await gh_api.current_user()
    except Exception as e:
        logger.warning(f'failed to retrieve user info for {oauth_cfg.api_url=}: {e}')
        raise aiohttp.web.HTTPUnauthorized
    finally:
        await gh_api.close_connection()

    return dm.GitHubUserIdentifier(
        username=user['login'],
        email_address=user.get('email'),
        hostname=urllib.parse.urlparse(oauth_cfg.api_url).hostname.lower(),
    )


async def find_oauth_identifier(
    oauth_cfg: secret_mgmt.oauth_cfg.OAuthCfg,
    access_token: str | None = None,
    code: str | None = None,
    redirect_uri: str | None = None,
    code_verifier: str | None = None,
) -> dm.OAuthUserIdentifier:
    _, token_url, userinfo_url, issuer, _ = await _fetch_oauth_endpoints(
        well_known_url=oauth_cfg.well_known_url,
    )

    if code:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                url=token_url,
                data={
                    'grant_type': 'authorization_code',
                    'client_id': oauth_cfg.client_id,
                    'client_secret': oauth_cfg.client_secret,
                    'code': code,
                    **({'redirect_uri': redirect_uri} if redirect_uri else {}),
                    **({'code_verifier': code_verifier} if code_verifier else {}),
                },
            ) as res:
                if not res.ok:
                    body = await res.text()
                    logger.warning('token exchange failed', status=res.status, body=body)
                    res.raise_for_status()

                if 'json' in res.content_type:
                    parsed_raw = await res.json()

                    def get_field(key: str) -> str | None:
                        return parsed_raw.get(key)
                else:
                    parsed_raw = urllib.parse.parse_qs(await res.text())

                    def get_field(key: str) -> str | None:
                        return (parsed_raw.get(key) or [None])[0]

                if error := get_field('error'):
                    raise aiohttp.web.HTTPUnauthorized(
                        text=get_field('error_description') or error,
                    )

                if not (access_token := get_field('access_token')):
                    raise aiohttp.web.HTTPUnauthorized(
                        text='token response is missing access_token',
                    )

    elif not access_token:
        raise ValueError('either a `code` or an `access_token` must be provided')

    async with aiohttp.ClientSession() as session:
        async with session.get(
            url=userinfo_url,
            headers={
                'Authorization': f'Bearer {access_token}',
            },
        ) as res:
            if not res.ok:
                body = await res.text()
                logger.warning('userinfo exchange failed', status=res.status, body=body)
                res.raise_for_status()

            userinfo = await res.json()

            if 'error' in userinfo:
                raise aiohttp.web.HTTPUnauthorized(
                    text=userinfo.get('error_description') or userinfo['error'],
                )

    if (username := userinfo.get(oauth_cfg.username_claim)) is None:
        raise aiohttp.web.HTTPUnauthorized(
            text=f'userinfo response is missing claim {oauth_cfg.username_claim}',
        )
    elif not isinstance(username, str):
        logger.warning(
            'username in userinfo response is not a string',
            username_claim=oauth_cfg.username_claim,
            issuer=issuer,
        )
        raise aiohttp.web.HTTPUnauthorized

    groups_raw = userinfo.get(oauth_cfg.groups_claim) or []
    if not isinstance(groups_raw, list) or not all(isinstance(group, str) for group in groups_raw):
        logger.warning(
            'OIDC groups claim is not a list of strings',
            groups_claim=oauth_cfg.groups_claim,
            issuer=issuer,
        )
        raise aiohttp.web.HTTPUnauthorized
    else:
        groups = groups_raw

    return dm.OAuthUserIdentifier(
        username=username,
        issuer=issuer,
        groups=groups,
    )


def find_role_bindings(
    oauth_cfg: secret_mgmt.oauth_cfg.OAuthCfg,
    user_identifier: dm.GitHubAppIdentifier | dm.GitHubUserIdentifier | dm.OAuthUserIdentifier,
) -> collections.abc.Iterable[dm.RoleBinding]:
    if oauth_cfg.type is secret_mgmt.oauth_cfg.OAuthCfgTypes.GITHUB:
        github_api_lookup = lookups.github_api_lookup()
        github_host = urllib.parse.urlparse(oauth_cfg.api_url).hostname.lower()

        def find_github_subject(
            subjects: list[secret_mgmt.oauth_cfg.Subject],
        ) -> secret_mgmt.oauth_cfg.Subject | None:
            for subject in subjects:
                if isinstance(user_identifier, dm.GitHubUserIdentifier):
                    if subject.type is secret_mgmt.oauth_cfg.SubjectType.GITHUB_USER:
                        if subject.matches(user_identifier.username):
                            return subject

                    elif subject.type is secret_mgmt.oauth_cfg.SubjectType.GITHUB_ORG:
                        github_org = util.urljoin(github_host, subject.name)
                        github_api = github_api_lookup(github_org)

                        organisation = github_api.organization(subject.name)
                        for member in organisation.members():
                            if member.login == user_identifier.username:
                                return subject

                    elif subject.type is secret_mgmt.oauth_cfg.SubjectType.GITHUB_TEAM:
                        org_name, team_name = subject.name.split('/')
                        github_org = util.urljoin(github_host, org_name)
                        github_api = github_api_lookup(github_org)

                        organisation = github_api.organization(org_name)
                        team = organisation.team_by_name(team_name)
                        for member in team.members():
                            if member.login == user_identifier.username:
                                return subject

                elif isinstance(user_identifier, dm.GitHubAppIdentifier):
                    if subject.type is secret_mgmt.oauth_cfg.SubjectType.GITHUB_APP:
                        if subject.matches(user_identifier.app_name):
                            return subject

        for role_binding in oauth_cfg.role_bindings:
            if not (subject := find_github_subject(subjects=role_binding.subjects)):
                continue

            github_username = None
            github_organisation = None
            github_team = None
            github_app = None
            if subject.type is secret_mgmt.oauth_cfg.SubjectType.GITHUB_USER:
                github_username = subject.name
            elif subject.type is secret_mgmt.oauth_cfg.SubjectType.GITHUB_ORG:
                github_organisation = subject.name
            elif subject.type is secret_mgmt.oauth_cfg.SubjectType.GITHUB_TEAM:
                github_team = subject.name
            elif subject.type is secret_mgmt.oauth_cfg.SubjectType.GITHUB_APP:
                github_app = subject.name

            yield from (
                dm.RoleBinding(
                    name=role,
                    origin=dm.GitHubRoleBindingOrigin(
                        hostname=github_host,
                        organisation=github_organisation,
                        team=github_team,
                        username=github_username,
                        app=github_app,
                    ),
                )
                for role in role_binding.roles
            )

    else:
        yield from find_oauth_role_bindings(
            oauth_cfg=oauth_cfg,
            user_identifier=user_identifier,
        )


def find_oidc_cfg(
    token: str,
    oidc_cfgs: collections.abc.Iterable[secret_mgmt.oauth_cfg.OAuthCfg],
) -> secret_mgmt.oauth_cfg.OAuthCfg:
    try:
        unverified_issuer = jwt.decode(
            token,
            options={'verify_signature': False},
        ).get('iss')
    except jwt.InvalidTokenError as e:
        logger.warning(f'Failed to decode OIDC token: {e}')
        raise aiohttp.web.HTTPUnauthorized

    oidc_cfg = next(
        (cfg for cfg in oidc_cfgs if cfg.issuer == unverified_issuer),
        None,
    )

    if oidc_cfg is None:
        logger.warning(
            f'OIDC token issuer {unverified_issuer!r} not found in configured providers',
        )
        raise aiohttp.web.HTTPUnauthorized(
            text=f'OIDC issuer {unverified_issuer!r} is not configured',
        )

    return oidc_cfg


async def _get_jwks_client(
    oidc_cfg: secret_mgmt.oauth_cfg.OAuthCfg,
) -> jwt.PyJWKClient:
    jwks_client = _jwks_clients.get(oidc_cfg.issuer)
    if jwks_client is not None:
        return jwks_client

    ssl_context = (
        ssl.create_default_context(cafile=oidc_cfg.ca_bundle) if oidc_cfg.ca_bundle else None
    )
    headers = {}
    if oidc_cfg.bearer_token_path:
        token = pathlib.Path(oidc_cfg.bearer_token_path).read_text().strip()
        headers['Authorization'] = f'Bearer {token}'

    try:
        async with aiohttp.ClientSession(headers=headers) as session:
            async with session.get(
                oidc_cfg.well_known_url,
                timeout=aiohttp.ClientTimeout(total=10),
                allow_redirects=False,
                ssl=ssl_context,
            ) as resp:
                resp.raise_for_status()
                discovery = await resp.json()
    except Exception as e:
        raise aiohttp.web.HTTPUnauthorized from e

    jwks_uri = discovery.get('jwks_uri')
    if not jwks_uri:
        raise aiohttp.web.HTTPUnauthorized

    discovered_issuer = discovery.get('issuer')
    if discovered_issuer != oidc_cfg.issuer:
        logger.warning(
            f'OIDC discovery issuer {discovered_issuer!r} does not match {oidc_cfg.issuer!r}',
        )
        raise aiohttp.web.HTTPUnauthorized

    if not jwks_uri.startswith('https://'):
        logger.warning(f'OIDC jwks_uri {jwks_uri!r} does not use HTTPS')
        raise aiohttp.web.HTTPUnauthorized

    jwks_client = jwt.PyJWKClient(
        jwks_uri,
        cache_keys=True,
        ssl_context=ssl_context,
        headers=headers if headers else None,
    )
    _jwks_clients[oidc_cfg.issuer] = jwks_client
    return jwks_client


async def verify_oidc_token(
    token: str,
    oidc_cfg: secret_mgmt.oauth_cfg.OAuthCfg,
) -> dm.OAuthUserIdentifier:
    try:
        jwks_client = await _get_jwks_client(oidc_cfg=oidc_cfg)
        signing_key = await asyncio.get_running_loop().run_in_executor(
            None,
            jwks_client.get_signing_key_from_jwt,
            token,
        )
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=['RS256'],
            issuer=oidc_cfg.issuer,
            audience=oidc_cfg.audiences,
            leeway=OIDC_TOKEN_LEEWAY,
            options={'require': ['exp', 'iat', 'iss', 'sub', 'aud', oidc_cfg.username_claim]},
        )
    except aiohttp.web.HTTPUnauthorized:
        raise
    except Exception as e:
        logger.warning(f'OIDC token verification failed for {oidc_cfg.issuer=}: {e}')
        raise aiohttp.web.HTTPUnauthorized

    username = claims[oidc_cfg.username_claim]
    if not isinstance(username, str):
        logger.warning(
            'OIDC username claim is not a string',
            username_claim=oidc_cfg.username_claim,
            issuer=oidc_cfg.issuer,
        )
        raise aiohttp.web.HTTPUnauthorized

    groups_raw = claims.get(oidc_cfg.groups_claim) or []
    if not isinstance(groups_raw, list) or not all(isinstance(group, str) for group in groups_raw):
        logger.warning(
            'OIDC groups claim is not a list of strings',
            groups_claim=oidc_cfg.groups_claim,
            issuer=oidc_cfg.issuer,
        )
        raise aiohttp.web.HTTPUnauthorized
    else:
        groups = groups_raw

    return dm.OAuthUserIdentifier(
        username=username,
        issuer=oidc_cfg.issuer,
        groups=groups,
    )


def find_oauth_role_bindings(
    oauth_cfg: secret_mgmt.oauth_cfg.OAuthCfg,
    user_identifier: dm.OAuthUserIdentifier,
) -> collections.abc.Iterable[dm.RoleBinding]:
    def find_subject(
        subjects: list[secret_mgmt.oauth_cfg.Subject],
    ) -> secret_mgmt.oauth_cfg.Subject | None:
        for subject in subjects:
            if subject.type is secret_mgmt.oauth_cfg.SubjectType.GROUP:
                if any(subject.matches(group) for group in user_identifier.groups):
                    return subject

            elif subject.type is secret_mgmt.oauth_cfg.SubjectType.SUB:
                if subject.matches(user_identifier.username):
                    return subject

    for role_binding in oauth_cfg.role_bindings:
        if not (subject := find_subject(subjects=role_binding.subjects)):
            continue

        group = None
        username = None
        if subject.type is secret_mgmt.oauth_cfg.SubjectType.GROUP:
            group = subject.name
        elif subject.type is secret_mgmt.oauth_cfg.SubjectType.SUB:
            username = subject.name

        yield from (
            dm.RoleBinding(
                name=role,
                origin=dm.OAuthRoleBindingOrigin(
                    issuer=user_identifier.issuer,
                    username=username,
                    group=group,
                ),
            )
            for role in role_binding.roles
        )


def hash_refresh_token_identifier(identifier: str) -> str:
    return hashlib.sha256(identifier.encode()).hexdigest()


async def set_session_and_refresh_token(
    user_id: str,
    issuer: str,
    db_session: sqlasync.session.AsyncSession,
    existing_refresh_token_identifier: str | None = None,
    signing_cfg: secret_mgmt.signing_cfg.SigningCfg | None = None,
    use_refresh_token: bool = True,
) -> aiohttp.web.Response:
    if not signing_cfg:
        secret_factory = ctx_util.secret_factory()
        signing_cfg = find_signing_cfg(
            signing_cfgs=secret_factory.signing_cfg(),
        )

    if not (user := await db_session.get(dm.User, user_id)):
        raise aiohttp.web.HTTPUnauthorized(text=f'Did not find user with {user_id=}')

    if not (role_bindings := user.role_bindings):
        raise aiohttp.web.HTTPUnauthorized(text='User is not authorised to access this service')

    now = datetime.datetime.now(tz=datetime.timezone.utc)
    refresh_tokens = list(user.refresh_tokens)

    if existing_refresh_token_identifier is not None:
        existing_hash = hash_refresh_token_identifier(existing_refresh_token_identifier)
        # check if provided refresh token is valid (not expired) and if so, remove it from list of
        # persisted tokens -> user will get a new refresh token
        for refresh_token in refresh_tokens:
            token_exp = datetime.datetime.fromtimestamp(
                timestamp=refresh_token['exp'],
                tz=datetime.timezone.utc,
            )
            if token_exp <= now:
                continue
            if refresh_token['identifier'] == existing_hash:
                refresh_tokens.remove(refresh_token)
                break
        else:
            raise aiohttp.web.HTTPUnauthorized(text='The provided refresh token is not valid')

    refresh_token_identifier = str(uuid.uuid4())
    refresh_token_exp = now + REFRESH_TOKEN_MAX_AGE

    if use_refresh_token:
        refresh_tokens.append(
            {
                'identifier': hash_refresh_token_identifier(refresh_token_identifier),
                'exp': int(refresh_token_exp.timestamp()),
            },
        )

    # remove already expired refresh tokens
    user.refresh_tokens = [
        refresh_token
        for refresh_token in refresh_tokens
        if datetime.datetime.fromtimestamp(
            timestamp=refresh_token['exp'],
            tz=datetime.timezone.utc,
        )
        > now
    ]

    db_session.add(user)
    await db_session.commit()

    session_token = {
        'version': 'v2',
        'iss': issuer,
        'iat': int(now.timestamp()),
        'exp': int((now + SESSION_TOKEN_MAX_AGE).timestamp()),
        'key_id': signing_cfg.id,
        'sub': user_id,
        'roles': list({role_binding['name'] for role_binding in role_bindings}),
    }

    # the signed JWT (with all claims, incl. `sub` and `roles`) is delivered only via the
    # httponly cookie below; the response body carries just what the client needs to schedule a
    # proactive refresh (`exp`) and to validate the token version it is talking to (`version`),
    # so no user identity or role information ends up in JS-readable storage
    response = aiohttp.web.json_response(
        data={
            'version': session_token['version'],
            'exp': session_token['exp'],
        },
    )

    response.set_cookie(
        name=odg_client.jwt.JWT_KEY,
        value=jwt.encode(
            session_token,
            _prepared_signing_key(signing_cfg.private_key, signing_cfg.algorithm),
            algorithm=signing_cfg.algorithm,
        ),
        httponly=True,
        samesite='strict',
        secure=True,
        max_age=int(SESSION_TOKEN_MAX_AGE.total_seconds()),
    )

    if not use_refresh_token:
        return response

    refresh_token = {
        'iss': issuer,
        'exp': int(refresh_token_exp.timestamp()),
        'key_id': signing_cfg.id,
        'sub': user_id,
        'identifier': refresh_token_identifier,
    }

    response.set_cookie(
        name=odg_client.jwt.REFRESH_TOKEN_KEY,
        value=jwt.encode(
            refresh_token,
            _prepared_signing_key(signing_cfg.private_key, signing_cfg.algorithm),
            algorithm=signing_cfg.algorithm,
        ),
        httponly=True,
        samesite='strict',
        secure=True,
        max_age=int(REFRESH_TOKEN_MAX_AGE.total_seconds()),
    )

    return response


def _emit_auth_failure(
    *,
    action: str,
    request: aiohttp.web.Request,
    error: BaseException,
) -> None:
    """
    Emit a failed-authentication audit event (`auth_login` / `auth_token_refresh`). Rejection
    reasons are operator-facing texts (no credential values; compare `OAuthLogin.post`), so
    they are safe to record; they let SIEM distinguish wrong credentials from service errors.
    """
    if isinstance(error, aiohttp.web.HTTPException):
        status = error.status
        reason = error.text or error.reason
        if status in (http.HTTPStatus.UNAUTHORIZED, http.HTTPStatus.FORBIDDEN):
            outcome = odg.audit.Outcome.DENIED
        else:
            outcome = odg.audit.Outcome.ERROR
    else:
        status = None
        reason = str(error)
        outcome = odg.audit.Outcome.ERROR

    odg.audit.emit(
        action=action,
        msg=f'{action.replace("_", " ")} failed',
        network_peer_address=request.remote,
        odg_audit_outcome=outcome,
        odg_audit_detail={
            'http_status': status,
            'reason': str(reason)[:500],
        },
    )


@dataclasses.dataclass
class AuthRequest:
    """request body of `POST /auth` (mirror of the `AuthRequest` schema in swagger.yaml)"""

    code: str | None = None
    client_id: str | None = None
    access_token: str | None = None
    api_url: str | None = None
    redirect_uri: str | None = None
    use_refresh_token: bool | None = None
    code_verifier: str | None = None


@noauth
class OAuthLogin(aiohttp.web.View):
    async def get(self):
        """
        ---
        tags:
        - Authentication
        deprecated: true
        description: >
          Removed. Credentials in the URL query string end up in access logs and browser
          history, so login is POST /auth with a JSON body.
        responses:
          "410":
            description: Login via GET is gone, use POST /auth with a JSON body.
        """
        raise aiohttp.web.HTTPGone(
            text=(
                'Login is POST /auth with a JSON body: GitHub login: "code" and '
                '"client_id" (or "access_token" and "api_url"); OIDC login: bearer token '
                'in the Authorization header or "access_token" in the JSON body.'
            ),
        )

    async def post(self):
        """
        ---
        tags:
        - Authentication
        parameters:
        - in: header
          name: Authorization
          required: false
          schema:
            type: string
          description: >
            OIDC bearer token in the form "Bearer <token>". Alternative to passing the
            token as access_token without api_url. No refresh token is issued for OIDC logins.
        requestBody:
          required: true
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/AuthRequest'
        responses:
          "200":
            description: Successfully logged in.
            content:
              application/json:
                schema:
                  $ref: '#/components/schemas/AuthToken'
          "400":
            description: The request body was empty, not valid JSON, or not a JSON object.
          "401":
            description: The provided auth information is not valid.
          "413":
            description: >
              The request body exceeds the maximum size of 16 KiB.
          "415":
            description: The request body must be sent as "application/json".
        """
        issuer = self.request.app[consts.APP_BASE_URL]
        db_session: sqlasync.session.AsyncSession = self.request[consts.REQUEST_DB_SESSION]

        if self.request.headers.get('Authorization', '').startswith('Bearer '):
            return await self._do_authenticate(
                issuer=issuer,
                db_session=db_session,
                code=None,
                client_id=None,
                access_token=None,
                api_url=None,
                redirect_uri=None,
                use_refresh_token=False,
            )

        if self.request.content_type != 'application/json':
            raise aiohttp.web.HTTPUnsupportedMediaType(
                text='POST /auth requires an "application/json" body',
            )

        if self.request.content_length and self.request.content_length > POST_AUTH_BODY_MAX_SIZE:
            raise aiohttp.web.HTTPRequestEntityTooLarge(
                max_size=POST_AUTH_BODY_MAX_SIZE,
                actual_size=self.request.content_length,
            )

        body_bytes = bytearray()
        async for chunk in self.request.content.iter_any():
            body_bytes.extend(chunk)
            if len(body_bytes) > POST_AUTH_BODY_MAX_SIZE:
                # also bound chunked bodies (they bypass the Content-Length check above)
                raise aiohttp.web.HTTPRequestEntityTooLarge(
                    max_size=POST_AUTH_BODY_MAX_SIZE,
                    actual_size=len(body_bytes),
                )

        try:
            body = orjson.loads(body_bytes)
        except orjson.JSONDecodeError:  # also raised for invalid UTF-8
            raise aiohttp.web.HTTPBadRequest(text='POST /auth requires a JSON object body') from None

        # dacite silently accepts non-dict iterables (e.g. JSON lists/strings) as empty instances
        if not isinstance(body, dict):
            raise aiohttp.web.HTTPBadRequest(text='POST /auth requires a JSON object body')

        try:
            auth_request = dacite.from_dict(
                data_class=AuthRequest,
                data=body,
                config=dacite.Config(strict=True),  # reject unknown (e.g. misspelled) fields
            )
        except TypeError, dacite.DaciteError:
            # dacite errors contain the offending value (e.g. a token) -> suppress the context so
            # credential values do not end up in the traceback logged by errors_middleware
            raise aiohttp.web.HTTPBadRequest(
                text='POST /auth requires a JSON object body',
            ) from None

        if (use_refresh_token := auth_request.use_refresh_token) is None:
            # if login via access-token, don't use refresh tokens
            use_refresh_token = not bool(auth_request.access_token)

        return await self._do_authenticate(
            issuer=issuer,
            db_session=db_session,
            code=auth_request.code,
            client_id=auth_request.client_id,
            access_token=auth_request.access_token,
            api_url=auth_request.api_url,
            redirect_uri=auth_request.redirect_uri,
            use_refresh_token=use_refresh_token,
            code_verifier=auth_request.code_verifier,
        )

    async def _do_authenticate(
        self,
        *,
        issuer: str,
        db_session: sqlasync.session.AsyncSession,
        code: str | None,
        client_id: str | None,
        access_token: str | None,
        api_url: str | None,
        redirect_uri: str | None,
        use_refresh_token: bool,
        code_verifier: str | None = None,
    ) -> aiohttp.web.StreamResponse:
        """
        Emits an `auth_login` audit event for every failed login attempt (SIEM: brute-force
        detection); the success event is emitted by `_authenticate`, where the user id is known.
        """
        try:
            return await self._authenticate(
                issuer=issuer,
                db_session=db_session,
                code=code,
                client_id=client_id,
                access_token=access_token,
                api_url=api_url,
                redirect_uri=redirect_uri,
                use_refresh_token=use_refresh_token,
                code_verifier=code_verifier,
            )
        except Exception as e:
            _emit_auth_failure(
                action='auth_login',
                request=self.request,
                error=e,
            )
            raise

    async def _authenticate(
        self,
        *,
        issuer: str,
        db_session: sqlasync.session.AsyncSession,
        code: str | None,
        client_id: str | None,
        access_token: str | None,
        api_url: str | None,
        redirect_uri: str | None,
        use_refresh_token: bool,
        code_verifier: str | None = None,
    ) -> aiohttp.web.StreamResponse:

        if (access_token and api_url) or (client_id and code):
            idp_type = None  # will be set later when we know if it is GitHub or usual OAuth

        elif not api_url and (
            oidc_token := (
                self.request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
                or access_token
            )
        ):
            idp_type = secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC
            use_refresh_token = False

        else:
            raise aiohttp.web.HTTPUnauthorized(
                headers={
                    'WWW-Authenticate': (
                        'POST a JSON body with either "code" and "client_id" '
                        'or a valid "access_token" with a github "api_url" '
                        'or pass a Bearer token in the Authorization header for OIDC'
                    ),
                },
            )

        secret_factory = ctx_util.secret_factory()

        try:
            oauth_cfgs = secret_factory.oauth_cfg()
        except secret_mgmt.SecretTypeNotFound:
            oauth_cfgs = []

        if idp_type is secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC:
            oidc_cfgs = [
                oauth_cfg
                for oauth_cfg in oauth_cfgs
                if oauth_cfg.type is secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC
            ]
            if not oidc_cfgs:
                raise aiohttp.web.HTTPUnauthorized(text='No OIDC providers configured')

            oauth_cfg = find_oidc_cfg(
                token=oidc_token,
                oidc_cfgs=oidc_cfgs,
            )
            user_identifier = await verify_oidc_token(
                token=oidc_token,
                oidc_cfg=oauth_cfg,
            )

        else:
            oauth_cfgs = [
                oauth_cfg
                for oauth_cfg in oauth_cfgs
                if oauth_cfg.type is not secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC
            ]
            if not oauth_cfgs:
                raise aiohttp.web.HTTPUnauthorized(text='No OAuth providers configured')

            oauth_cfg = find_oauth_cfg(
                oauth_cfgs=oauth_cfgs,
                api_url=api_url,
                client_id=client_id,
            )

            if oauth_cfg.type is secret_mgmt.oauth_cfg.OAuthCfgTypes.GITHUB:
                idp_type = secret_mgmt.oauth_cfg.OAuthCfgTypes.GITHUB

                user_identifier = await find_github_identifier(
                    oauth_cfg=oauth_cfg,
                    github_access_token=access_token,
                    github_code=code,
                    redirect_uri=redirect_uri,
                )

            else:
                idp_type = secret_mgmt.oauth_cfg.OAuthCfgTypes.OAUTH

                user_identifier = await find_oauth_identifier(
                    oauth_cfg=oauth_cfg,
                    access_token=access_token,
                    code=code,
                    redirect_uri=redirect_uri,
                    code_verifier=code_verifier,
                )

        user_idp = await db_session.get(
            dm.UserIdentifiers,
            {
                'type': idp_type,
                'identifier_normalised_digest': user_identifier.normalised_digest,
            },
        )

        # Migrate legacy OIDC rows whose digest was produced by the former OidcIdentifier
        # (normalised: `sub:<sub>_issuer:<issuer>`) rather than OAuthUserIdentifier
        # (`username:<username>_issuer:<issuer>`). Without this, re-login creates a new user.
        old_identifier = None
        if user_idp is None and idp_type is secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC:
            legacy_normalised = f'sub:{user_identifier.username}_issuer:{user_identifier.issuer}'
            legacy_digest = hashlib.sha1(
                legacy_normalised.encode('utf-8'),
                usedforsecurity=False,
            ).hexdigest()
            user_idp = await db_session.get(
                dm.UserIdentifiers,
                {
                    'type': idp_type,
                    'identifier_normalised_digest': legacy_digest,
                },
            )
            if user_idp is not None:
                old_identifier = user_idp.identifier
                user_idp.identifier = util.dict_serialisation(user_identifier)
                user_idp.identifier_normalised_digest = user_identifier.normalised_digest

        role_bindings = util.dict_serialisation(
            set(
                find_role_bindings(
                    oauth_cfg=oauth_cfg,
                    user_identifier=user_identifier,
                ),
            ),
        )

        if user_idp:
            user_id = user_idp.user_id

            try:
                user = await db_session.get(dm.User, user_id)

                # Preserve bindings from other IdP types (e.g. MANUAL, cross-IdP); only replace
                # bindings owned by the current IdP.
                # OIDC bindings may have been stored as either 'oidc' (legacy) or 'oauth' (current)
                replace_types = {str(idp_type)}
                if idp_type is secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC:
                    replace_types.add(str(dm.RoleBindingOriginType.OAUTH))
                preserved_bindings = [
                    rb
                    for rb in (user.role_bindings or [])
                    if rb.get('origin', {}).get('type') not in replace_types
                ]
                user.role_bindings = preserved_bindings + role_bindings

                if idp_type in (
                    secret_mgmt.oauth_cfg.OAuthCfgTypes.OAUTH,
                    secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
                ):
                    if old_identifier is None:
                        old_identifier = user_idp.identifier
                    # update non-identifying properties, e.g. assigned groups
                    user_idp.identifier = util.dict_serialisation(user_identifier)

                await db_session.commit()

                if idp_type in (
                    secret_mgmt.oauth_cfg.OAuthCfgTypes.OAUTH,
                    secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
                ):
                    odg.audit.emit(
                        action='user_identity_updated',
                        msg='user identity metadata updated',
                        user_id=user_id,
                        odg_audit_outcome=odg.audit.Outcome.ALLOWED,
                        odg_audit_detail={
                            'old_identifier': odg.audit.stringify(old_identifier),
                            'new_identifier': odg.audit.stringify(
                                util.dict_serialisation(user_identifier),
                            ),
                        },
                    )

            except Exception:
                await db_session.rollback()
                logger.warning('failed to update user on re-login', exc_info=True)
                raise aiohttp.web.HTTPInternalServerError(text='failed to update user on re-login')

        else:
            user_id = str(uuid.uuid4())

            try:
                db_session.add(
                    dm.User(
                        id=user_id,
                        role_bindings=role_bindings,
                        refresh_tokens=[],
                    ),
                )
                db_session.add(
                    dm.UserIdentifiers(
                        user_id=user_id,
                        type=idp_type,
                        identifier=util.dict_serialisation(user_identifier),
                        identifier_normalised_digest=user_identifier.normalised_digest,
                    ),
                )
                await db_session.commit()
            except:
                await db_session.rollback()
                raise

        response = await set_session_and_refresh_token(
            user_id=user_id,
            issuer=issuer,
            db_session=db_session,
            use_refresh_token=use_refresh_token,
        )

        user = await db_session.get(dm.User, user_id)
        odg.audit.emit(
            action='auth_login',
            msg='login succeeded',
            user_id=user_id,
            network_peer_address=self.request.remote,
            odg_audit_outcome=odg.audit.Outcome.ALLOWED,
            odg_audit_detail={
                'idp_type': str(idp_type),
                'use_refresh_token': use_refresh_token,
                'roles': odg.audit.capped(rb['name'] for rb in (user.role_bindings or [])),
            },
        )

        return response


@noauth
class OAuthRefresh(aiohttp.web.View):
    async def post(self):
        try:
            return await self._do_refresh()
        except Exception as e:
            _emit_auth_failure(
                action='auth_token_refresh',
                request=self.request,
                error=e,
            )
            raise

    async def _do_refresh(self):
        issuer = self.request.app[consts.APP_BASE_URL]
        db_session: sqlasync.session.AsyncSession = self.request[consts.REQUEST_DB_SESSION]

        refresh_token = self.request.cookies.get(odg_client.jwt.REFRESH_TOKEN_KEY)

        if not refresh_token:
            raise aiohttp.web.HTTPUnauthorized(
                text='Please provide a refresh token in your cookie',
            )

        decoded_refresh_token = decode_jwt(
            token=refresh_token,
            issuer=issuer,
            verify_signature=False,
        )

        secret_factory = ctx_util.secret_factory()

        signing_cfg = get_signing_cfg_for_key(
            secret_factory=secret_factory,
            key_id=decoded_refresh_token.get('key_id'),
        )

        loop = asyncio.get_running_loop()
        await loop.run_in_executor(
            None,
            functools.partial(
                decode_jwt,
                token=refresh_token,
                issuer=issuer,
                signing_cfg=signing_cfg,
                verify_signature=True,
            ),
        )

        user_id = decoded_refresh_token['sub']

        if 'identifier' not in decoded_refresh_token:
            raise aiohttp.web.HTTPUnauthorized(
                text='The provided refresh token is not valid',
            )
        refresh_token_identifier = decoded_refresh_token['identifier']

        response = await set_session_and_refresh_token(
            user_id=user_id,
            issuer=issuer,
            db_session=db_session,
            existing_refresh_token_identifier=refresh_token_identifier,
        )

        odg.audit.emit(
            action='auth_token_refresh',
            msg='session token refreshed',
            user_id=user_id,
            network_peer_address=self.request.remote,
            odg_audit_outcome=odg.audit.Outcome.ALLOWED,
        )

        return response


@noauth
class OAuthLogout(aiohttp.web.View):
    async def get(self):
        """
        ---
        tags:
        - Authentication
        responses:
          "200":
            description: Successfully logged out.
        """
        refresh_token = self.request.cookies.get(odg_client.jwt.REFRESH_TOKEN_KEY)

        response = aiohttp.web.Response()
        response.del_cookie(name=odg_client.jwt.JWT_KEY, path='/')
        response.del_cookie(name=odg_client.jwt.REFRESH_TOKEN_KEY, path='/')

        user_id, refresh_token_revoked = await self._revoke_refresh_token(
            refresh_token=refresh_token,
        )

        odg.audit.emit(
            action='auth_logout',
            msg='logout',
            user_id=user_id,
            network_peer_address=self.request.remote,
            odg_audit_outcome=odg.audit.Outcome.ALLOWED,
            odg_audit_detail={'refresh_token_revoked': refresh_token_revoked},
        )

        return response

    async def _revoke_refresh_token(
        self,
        *,
        refresh_token: str | None,
    ) -> tuple[str | None, bool]:
        """
        Removes the (still valid) refresh token from the persisted tokens of the user;
        returns (user_id, revoked). Logout stays silent on invalid/absent tokens, so callers
        cannot probe token validity — the audit event records what happened either way.
        """
        if not refresh_token:
            return None, False

        issuer = self.request.app[consts.APP_BASE_URL]
        db_session: sqlasync.session.AsyncSession = self.request[consts.REQUEST_DB_SESSION]

        try:
            decoded_refresh_token = decode_jwt(
                token=refresh_token,
                issuer=issuer,
                verify_signature=False,
            )
        except aiohttp.web.HTTPUnauthorized:
            return None, False

        user_id = decoded_refresh_token['sub']

        if 'identifier' not in decoded_refresh_token:
            return user_id, False

        if not (user := await db_session.get(dm.User, user_id)):
            return user_id, False

        identifier_hash = hash_refresh_token_identifier(
            decoded_refresh_token['identifier'],
        )
        user.refresh_tokens = [
            persisted_token
            for persisted_token in user.refresh_tokens
            if persisted_token['identifier'] != identifier_hash
        ]
        db_session.add(user)
        await db_session.commit()

        return user_id, True


@noauth
class OpenIDCfg(aiohttp.web.View):
    """
    Implements authentication flow according to OpenID specification (see
    https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationRequest
    for reference).
    """

    async def get(self):
        """
        ---
        tags:
        - Authentication
        responses:
          "200":
            description: Successful operation.
            content:
              application/json:
                schema:
                  $ref: '#/components/schemas/OpenIdConfig'
        """
        base_url = self.request.app[consts.APP_BASE_URL]

        return aiohttp.web.json_response(
            data={
                'issuer': base_url,
                'jwks_uri': f'{base_url}/openid/v1/jwks',
                'response_types_supported': [
                    'id_token',
                ],
                'subject_types_supported': [
                    'public',
                ],
                'id_token_signing_alg_values_supported': [
                    algorithm for algorithm in odg_client.jwt.Algorithm
                ],
            },
        )


@noauth
class OpenIDJwks(aiohttp.web.View):
    async def get(self):
        """
        ---
        tags:
        - Authentication
        responses:
          "200":
            description: Successful operation.
            content:
              application/json:
                schema:
                  type: object
                  required:
                  - keys
                  properties:
                    keys:
                      type: array
                      items:
                        type: object
        """
        secret_factory = ctx_util.secret_factory()

        try:
            signing_cfgs = secret_factory.signing_cfg()
        except secret_mgmt.SecretTypeNotFound as e:
            logger.warning(f'No signing configuration found: {e}')
            signing_cfgs = []

        return aiohttp.web.json_response(
            data={
                'keys': [jwt_from_signing_cfg(signing_cfg) for signing_cfg in signing_cfgs],
            },
            dumps=util.dict_to_json_factory,
        )


@functools.lru_cache(maxsize=32)
def _jwt_from_signing_cfg_fields(
    key_id: str,
    algorithm: str,
    public_key: str,
) -> odg_client.jwt.JSONWebKey:
    alg = odg_client.jwt.Algorithm(algorithm.upper())
    use = odg_client.jwt.Use.SIGNATURE

    if alg is odg_client.jwt.Algorithm.RS256:
        rsa_key = Crypto.PublicKey.RSA.import_key(public_key)

        return odg_client.jwt.RSAPublicKey(
            use=use,
            kid=key_id,
            n=odg_client.jwt.encodeBase64urlUInt(rsa_key.n),
            e=odg_client.jwt.encodeBase64urlUInt(rsa_key.e),
        )

    raise ValueError(f'unsupported signing {algorithm=}')


def jwt_from_signing_cfg(
    signing_cfg: secret_mgmt.signing_cfg.SigningCfg,
) -> odg_client.jwt.JSONWebKey:
    return _jwt_from_signing_cfg_fields(
        key_id=signing_cfg.id,
        algorithm=signing_cfg.algorithm,
        public_key=signing_cfg.public_key,
    )


def retrieve_role_bindings(
    secret_factory: secret_mgmt.SecretFactory,
) -> secret_mgmt.rbac.RoleBindings:
    try:
        rbac_cfgs = secret_factory.rbac()
        if len(rbac_cfgs) > 1:
            raise ValueError(f'There must be at most one rbac secret, found {len(rbac_cfgs)}')
        elif len(rbac_cfgs) == 1:
            return rbac_cfgs[0]
    except secret_mgmt.SecretTypeNotFound:
        pass

    return secret_mgmt.rbac.RoleBindings()  # default rbac cfg


def auth_middleware(
    default_auth: AuthType = AuthType.BEARER,
) -> aiohttp.typedefs.Middleware:

    @aiohttp.web.middleware
    async def middleware(
        request: aiohttp.web.Request,
        handler: aiohttp.typedefs.Handler,
    ) -> aiohttp.web.StreamResponse:
        if request.method == 'OPTIONS':
            return await handler(request)

        # auto-generated documentation routes, they are missing the "no-auth" decorator
        if request.path.startswith('/api/v1/doc'):
            return await handler(request)

        auth = getattr(handler, 'auth', default_auth)

        if auth is AuthType.NONE:
            return await handler(request)
        elif auth is AuthType.BEARER:
            pass
        else:
            raise NotImplementedError()

        token = get_token_from_request(request)

        check_jwt_header_content(jwt.get_unverified_header(token))

        issuer = request.app[consts.APP_BASE_URL]

        decoded_jwt = decode_jwt(
            token=token,
            issuer=issuer,
            verify_signature=False,
        )

        secret_factory = ctx_util.secret_factory()

        signing_cfg = get_signing_cfg_for_key(
            secret_factory=secret_factory,
            key_id=decoded_jwt.get('key_id'),
        )

        loop = asyncio.get_running_loop()
        await loop.run_in_executor(
            None,
            functools.partial(
                decode_jwt,
                token=token,
                issuer=issuer,
                signing_cfg=signing_cfg,
                verify_signature=True,
            ),
        )

        validate_jwt_payload(decoded_jwt)

        role_bindings = retrieve_role_bindings(secret_factory)

        user_role_names = decoded_jwt.get('roles', [])

        user_permissions = _iter_user_permissions(
            user_role_names=user_role_names,
            role_bindings=role_bindings,
        )

        _raise_on_missing_permissions(
            user_permissions=user_permissions,
            route=request.path,
            method=request.method,
        )

        request[consts.REQUEST_USER_ID] = decoded_jwt['sub']
        request[consts.REQUEST_USER_ROLES] = user_role_names

        return await handler(request)

    return middleware


def _iter_user_permissions(
    user_role_names: collections.abc.Sequence[str],
    role_bindings: secret_mgmt.rbac.RoleBindings,
) -> collections.abc.Generator[secret_mgmt.rbac.Permission, None, None]:
    for role in role_bindings.filter_roles(names=user_role_names):
        for permission_name in role.permissions:
            if permission := role_bindings.find_permission(
                name=permission_name,
                absent_ok=True,
            ):
                yield permission
                continue

            # raise 401 -> delivery-dashboard will require the user to re-authenticate
            raise aiohttp.web.HTTPUnauthorized(
                text=(
                    f'did not find permission with {permission_name=}, this means there is a '
                    'configuration error, please check the role definitions or contact an admin'
                ),
            )


def _raise_on_missing_permissions(
    user_permissions: collections.abc.Iterable[secret_mgmt.rbac.Permission],
    route: str,
    method: str,
):
    """
    If the `user_permissions` do not grant the necessary permissions to use the `method` for the
    `route`, this function will raise a HTTP 403 forbidden exception.
    """
    for user_permission in user_permissions:
        for permission_route in user_permission.routes:
            if re.fullmatch(permission_route, route):
                break
        else:
            continue  # `user_permission` does not grant access to `route`

        for permission_method in user_permission.methods:
            if re.fullmatch(permission_method, method, re.IGNORECASE):
                break
        else:
            continue  # `user_permission` does not grant access to `route` via `method`

        return  # user has required permissions

    raise aiohttp.web.HTTPForbidden(
        text=f'User is not allowed to perform the {method=} for {route=}',
    )


class Rbac(aiohttp.web.View):
    async def get(self):
        """
        ---
        description:
          Returns a list of all available roles and permissions.
        tags:
        - Authentication
        responses:
          "200":
            description: Successful operation.
            content:
              application/json:
                schema:
                  type: object
                  required:
                  - roles
                  - permissions
                  properties:
                    roles:
                      type: array
                      items:
                        type: object
                        required:
                        - name
                        - permissions
                        properties:
                          name:
                            type: string
                          permissions:
                            type: array
                            items:
                              type: string
                    permissions:
                      type: array
                      items:
                        type: object
                        required:
                        - name
                        - routes
                        - methods
                        properties:
                          name:
                            type: string
                          routes:
                            type: array
                            items:
                              type: string
                          methods:
                            type: array
                            items:
                              type: string
        """
        secret_factory = ctx_util.secret_factory()

        role_bindings = retrieve_role_bindings(secret_factory)

        return aiohttp.web.json_response(
            data=role_bindings,
            dumps=util.dict_to_json_factory,
        )


class User(aiohttp.web.View):
    async def get(self):
        """
        ---
        description:
          Returns information for the authenticated user, e.g. a list of the assigned roles and
          granted permissions.
        tags:
        - Authentication
        responses:
          "200":
            description: Successful operation.
            content:
              application/json:
                schema:
                  type: object
                  required:
                  - roles
                  - permissions
                  properties:
                    id:
                      type: string
                    identifiers:
                      type: array
                      items:
                        type: object
                        required:
                        - type
                        - identifier
                        properties:
                          type:
                            type: string
                          identifier:
                            oneOf:
                            - type: object
                              required: [username, hostname]
                              properties:
                                username:
                                  type: string
                                email_address:
                                  type: string
                                hostname:
                                  type: string
                            - type: object
                              required: [app_name, hostname]
                              properties:
                                app_name:
                                  type: string
                                hostname:
                                  type: string
                            - type: object
                              required: [username, hostname, groups]
                              properties:
                                username:
                                  type: string
                                hostname:
                                  type: string
                                groups:
                                  type: array
                                  items:
                                    type: string
                            - type: object
                              required: [sub, issuer]
                              properties:
                                sub:
                                  type: string
                                issuer:
                                  type: string
                    roles:
                      type: array
                      items:
                        type: object
                        required:
                        - name
                        - permissions
                        properties:
                          name:
                            type: string
                          permissions:
                            type: array
                            items:
                              type: string
                    permissions:
                      type: array
                      items:
                        type: object
                        required:
                        - name
                        - routes
                        - methods
                        properties:
                          name:
                            type: string
                          routes:
                            type: array
                            items:
                              type: string
                          methods:
                            type: array
                            items:
                              type: string
        """
        secret_factory = ctx_util.secret_factory()
        db_session: sqlasync.session.AsyncSession = self.request[consts.REQUEST_DB_SESSION]

        # when the service runs with `--disable-auth`, the auth middleware short-circuits before
        # populating the request with a user -> there is no authenticated user to describe
        if (user_id := self.request.get(consts.REQUEST_USER_ID)) is None:
            raise aiohttp.web.HTTPUnauthorized(text='no authenticated user (auth is disabled)')
        user_role_names = self.request.get(consts.REQUEST_USER_ROLES, [])

        role_bindings = retrieve_role_bindings(secret_factory)

        user_roles = role_bindings.filter_roles(names=user_role_names)

        user_permissions = _iter_user_permissions(
            user_role_names=user_role_names,
            role_bindings=role_bindings,
        )

        user = await db_session.get(
            dm.User,
            user_id,
            options=(sqlalchemy.orm.selectinload(dm.User.identifiers),),
        )

        if not user:
            raise aiohttp.web.HTTPUnauthorized(text=f'Did not find user with {user_id=}')

        return aiohttp.web.json_response(
            data={
                'id': user.id,
                'identifiers': [
                    {
                        'type': user_identifier.type,
                        'identifier': user_identifier.identifier,
                    }
                    for user_identifier in user.identifiers
                ],
                'roles': user_roles,
                'permissions': user_permissions,
            },
            dumps=util.dict_to_json_factory,
        )


def get_signing_cfg_for_key(
    secret_factory: secret_mgmt.SecretFactory,
    key_id: str | None,
) -> secret_mgmt.signing_cfg.SigningCfg:
    if not key_id:
        raise aiohttp.web.HTTPUnauthorized(text='Please specify a key_id')

    try:
        signing_cfgs = secret_factory.signing_cfg()
    except secret_mgmt.SecretTypeNotFound as e:
        logger.warning(f'No signing configuration found: {e}')
        signing_cfgs = []

    for signing_cfg in signing_cfgs:
        if signing_cfg.id == key_id:
            return signing_cfg

    raise aiohttp.web.HTTPUnauthorized(text='key_id is unknown')


logger = structlog.get_logger(__name__)


def decode_jwt(
    token: str,
    issuer: str,
    signing_cfg: secret_mgmt.signing_cfg.SigningCfg = None,
    verify_signature: bool = True,
) -> dict:
    if verify_signature and not signing_cfg:
        raise aiohttp.web.HTTPInternalServerError(text='Error decoding token')

    if signing_cfg:
        json_web_key = jwt_from_signing_cfg(signing_cfg)
    else:
        json_web_key = None

    try:
        return jwt.decode(
            jwt=token,
            key=json_web_key.key if json_web_key else None,
            algorithms=[json_web_key.alg if json_web_key else None],
            options={
                'verify_signature': verify_signature,
            },
            issuer=issuer,
        )
    except (ValueError, jwt.exceptions.DecodeError) as e:
        logger.warning('JWT decode failed', error=str(e))
        raise aiohttp.web.HTTPUnauthorized(
            reason='Unauthorized, invalid JWT signature',
        )

    except jwt.exceptions.ExpiredSignatureError as e:
        logger.debug('JWT expired', error=str(e))
        raise aiohttp.web.HTTPUnauthorized(
            reason='Unauthorized, token expired',
        )

    except jwt.exceptions.InvalidIssuedAtError as e:
        logger.warning('JWT iat in future', error=str(e))
        raise aiohttp.web.HTTPUnauthorized(
            reason='Bad Request, iat is in future',
        )

    except jwt.exceptions.ImmatureSignatureError as e:
        logger.debug('JWT not yet valid', error=str(e))
        raise aiohttp.web.HTTPUnauthorized(
            reason='Bad Request, token not yet valid',
        )

    except jwt.exceptions.InvalidIssuerError as e:
        logger.warning('JWT issuer not accepted', error=str(e))
        raise aiohttp.web.HTTPUnauthorized(
            reason='Unauthorized, issuer not accepted',
        )


def check_jwt_header_content(header: dict[str, str]):
    if (typ := header.get('typ', '')).lower() != 'jwt':
        raise aiohttp.web.HTTPUnauthorized(
            text=f'Token type {typ} in header can not be processed',
        )
    if algorithm := header.get('alg', ''):
        try:
            odg_client.jwt.Algorithm(algorithm.upper())
        except ValueError:
            raise aiohttp.web.HTTPNotImplemented(
                text=f'Algorithm {algorithm} is not supported',
            )
    else:
        raise aiohttp.web.HTTPUnauthorized(
            text='Please define an "alg" entry in your token header',
        )


def validate_jwt_payload(decoded_jwt: dict):
    try:
        _token_payload_validator.validate(decoded_jwt)
    except jsonschema.exceptions.ValidationError as e:
        raise aiohttp.web.HTTPUnauthorized(text=e.message)

    if (version := decoded_jwt.get('version')) and version != 'v2':
        raise aiohttp.web.HTTPUnauthorized(text='Token version does not match')


def get_token_from_request(request: aiohttp.web.Request) -> str:
    if 'Authorization' in request.headers:
        return _get_token_from_auth_header(request.headers.get('Authorization'))

    return _get_token_from_cookie(request)


def _get_token_from_cookie(request: aiohttp.web.Request) -> str:
    if token := request.cookies.get('bearer_token'):
        return token

    raise aiohttp.web.HTTPUnauthorized(text='Please provide a bearer token in your cookie')


def _get_token_from_auth_header(auth_header: str | None) -> str:
    if not auth_header:
        raise aiohttp.web.HTTPUnauthorized(text='Auth header not set')
    if not auth_header.startswith('Bearer '):
        raise aiohttp.web.HTTPUnauthorized(
            text='Please provide a correctly formatted auth header',
        )

    auth_header_parts = auth_header.split(' ')
    if len(auth_header_parts) != 2:
        raise aiohttp.web.HTTPUnauthorized(text='Auth header malformed')

    return auth_header_parts[1]
