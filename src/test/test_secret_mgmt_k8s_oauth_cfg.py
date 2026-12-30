import pathlib

import jwt
import pytest

import access_manager_extension
import deliverydb.model as dm
import secret_mgmt
import secret_mgmt.oauth_cfg

ISSUER = 'https://api.example.kyma.internal'
NAMESPACE = 'odg'
CFG_NAME = 'k8s-cluster'


def _make_token(claims: dict) -> str:
    return jwt.encode(claims, key='x' * 32, algorithm='HS256')


@pytest.fixture()
def sa_dir(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    (tmp_path / 'token').write_text(_make_token({'iss': ISSUER, 'sub': 'x'}) + '\n')
    (tmp_path / 'namespace').write_text(NAMESPACE + '\n')
    (tmp_path / 'ca.crt').write_text('ca')
    monkeypatch.setattr(secret_mgmt, '_K8S_SA_DIR', tmp_path)
    return tmp_path


def _injected_cfg(
    secrets_dict: dict[str, dict[str, object]] | None = None,
) -> secret_mgmt.oauth_cfg.OAuthCfg | None:
    factory = secret_mgmt.SecretFactory(secrets_dict=secrets_dict or {})
    try:
        return factory.secret_element_value('oauth-cfg', CFG_NAME)
    except secret_mgmt.SecretTypeNotFound:
        return None


def test_no_token_does_not_inject(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(secret_mgmt, '_K8S_SA_DIR', tmp_path)

    factory = secret_mgmt.SecretFactory(secrets_dict={})

    assert factory.secret_types() == []


def test_injects_cfg_from_token(sa_dir: pathlib.Path):
    cfg = _injected_cfg()

    assert cfg.type is secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC
    assert cfg.api_url == ISSUER
    assert cfg.issuer == ISSUER
    assert cfg.audiences == ['odg-delivery-service']
    assert cfg.ca_bundle == str(sa_dir / 'ca.crt')
    assert cfg.bearer_token_path == str(sa_dir / 'token')

    (role_binding,) = cfg.role_bindings
    assert role_binding.roles == ['writer']
    (subject,) = role_binding.subjects
    assert subject.type is secret_mgmt.oauth_cfg.SubjectType.SUB


@pytest.mark.parametrize(
    ('sub', 'expected'),
    (
        ('system:serviceaccount:odg:artefact-enumerator', True),
        ('system:serviceaccount:odg:any-future-extension', True),
        ('system:serviceaccount:other:artefact-enumerator', False),
        ('system:serviceaccount:odg:a:b', False),
        ('system:serviceaccount:odg:', False),
        ('system:serviceaccount:odgx:artefact-enumerator', False),
        ('system:node:odg', False),
    ),
)
def test_subject_is_scoped_to_own_namespace(sa_dir: pathlib.Path, sub: str, expected: bool):
    (subject,) = _injected_cfg().role_bindings[0].subjects

    assert subject.matches(sub) is expected


def test_namespace_is_regex_escaped(sa_dir: pathlib.Path):
    (sa_dir / 'namespace').write_text('od.g')

    (subject,) = _injected_cfg().role_bindings[0].subjects

    assert subject.matches('system:serviceaccount:od.g:sa')
    assert not subject.matches('system:serviceaccount:odxg:sa')


def test_explicit_cfg_takes_precedence(sa_dir: pathlib.Path):
    explicit = secret_mgmt.oauth_cfg.OAuthCfg(
        name=CFG_NAME,
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url='https://explicit.example.com',
        audiences=['custom'],
    )

    assert _injected_cfg({'oauth-cfg': {CFG_NAME: explicit}}) is explicit


def test_other_oauth_cfgs_are_kept(sa_dir: pathlib.Path):
    other = secret_mgmt.oauth_cfg.OAuthCfg(
        name='other',
        type=secret_mgmt.oauth_cfg.OAuthCfgTypes.OIDC,
        api_url='https://other.example.com',
        audiences=['custom'],
    )

    factory = secret_mgmt.SecretFactory(secrets_dict={'oauth-cfg': {'other': other}})

    assert factory.secret_element_names('oauth-cfg') == ['other', CFG_NAME]


@pytest.mark.parametrize(
    'token',
    (
        'not-a-jwt',
        _make_token({'sub': 'no-issuer-claim'}),
        # legacy secret-based token, oidc `OAuthCfg` rejects non-https issuers
        _make_token({'iss': 'kubernetes/serviceaccount'}),
    ),
)
def test_unusable_token_is_skipped(sa_dir: pathlib.Path, token: str):
    (sa_dir / 'token').write_text(token)

    assert _injected_cfg() is None


def test_missing_namespace_file_is_skipped(sa_dir: pathlib.Path):
    (sa_dir / 'namespace').unlink()

    assert _injected_cfg() is None


def _iter_role_names(
    oauth_cfgs: list[secret_mgmt.oauth_cfg.OAuthCfg],
    sub: str,
) -> list[str]:
    return [
        role_binding.name
        for role_binding in access_manager_extension.iter_oauth_role_bindings(
            identifier=dm.OAuthUserIdentifier(username=sub, issuer=ISSUER),
            oauth_cfgs=oauth_cfgs,
        )
    ]


def test_access_manager_grants_writer_with_injected_cfg(sa_dir: pathlib.Path):
    cfg = _injected_cfg()

    assert _iter_role_names(
        oauth_cfgs=[cfg],
        sub='system:serviceaccount:odg:artefact-enumerator',
    ) == ['writer']


def test_access_manager_revokes_without_injected_cfg(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
):
    # pod without mounted service account token (automountServiceAccountToken: false): the
    # access-manager then sees no oidc `oauth-cfg` and would drop the bindings granted at login
    monkeypatch.setattr(secret_mgmt, '_K8S_SA_DIR', tmp_path)

    factory = secret_mgmt.SecretFactory(secrets_dict={})

    assert factory.secret_types() == []
    assert (
        _iter_role_names(
            oauth_cfgs=[],
            sub='system:serviceaccount:odg:artefact-enumerator',
        )
        == []
    )
