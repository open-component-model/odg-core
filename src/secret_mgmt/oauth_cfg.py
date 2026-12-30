import dataclasses
import enum
import re

import util

RoleName = str


class OAuthCfgTypes(enum.StrEnum):
    GITHUB = 'github'
    OAUTH = 'oauth'
    OIDC = 'oidc'


class SubjectType(enum.StrEnum):
    GITHUB_APP = 'github-app'
    GITHUB_USER = 'github-user'
    GITHUB_ORG = 'github-org'
    GITHUB_TEAM = 'github-team'
    GROUP = 'group'
    SUB = 'sub'


@dataclasses.dataclass
class Subject:
    type: SubjectType
    name: str

    def matches(self, name: str) -> bool:
        return bool(re.fullmatch(self.name, name))


@dataclasses.dataclass
class RoleBinding:
    subjects: list[Subject]
    roles: list[RoleName]


@dataclasses.dataclass
class OAuthCfg:
    """
    `type` determines semantics and required fields:
    - `github` / `oauth`: interactive login; `client_id` and `client_secret` are required
    - `oidc`: machine-to-machine login with RS256-signed JWTs; `api_url` is the token issuer
      (compared verbatim against the `iss` claim, must use HTTPS) and `audiences` is required
    """

    name: str
    api_url: str
    client_id: str | None = None  # github/oauth only
    client_secret: str | None = dataclasses.field(default=None, repr=False)  # github/oauth only
    role_bindings: list[RoleBinding] = dataclasses.field(default_factory=list)
    well_known_url: str | None = None
    username_claim: str = 'sub'  # oauth/oidc only
    groups_claim: str = 'groups'  # oauth/oidc only
    scope: str = 'openid'  # github/oauth only
    audiences: list[str] = dataclasses.field(default_factory=list)  # oidc only
    ca_bundle: str | None = None  # oidc only: path to PEM CA bundle for issuer endpoints
    bearer_token_path: str | None = None  # oidc only: token for authenticated discovery (K8s)
    type: OAuthCfgTypes = OAuthCfgTypes.OAUTH

    def __post_init__(self):
        if not self.well_known_url:
            self.well_known_url = util.urljoin(self.api_url, '.well-known/openid-configuration')

        if self.type is OAuthCfgTypes.OIDC:
            if not self.api_url.startswith('https://'):
                raise ValueError(
                    f'oidc OAuthCfg api_url (issuer) must use HTTPS, got: {self.api_url!r}',
                )
            if not self.well_known_url.startswith('https://'):
                raise ValueError(
                    f'oidc OAuthCfg well_known_url must use HTTPS, got: {self.well_known_url!r}',
                )
            if not self.audiences:
                raise ValueError(f'oidc OAuthCfg {self.name!r} requires at least one audience')
        elif self.client_id is None or self.client_secret is None:
            raise ValueError(
                f'{self.type} OAuthCfg {self.name!r} requires client_id and client_secret',
            )

    @property
    def normalised_domain(self) -> str:
        return util.normalise_url_to_second_and_tld(self.api_url)

    @property
    def issuer(self) -> str:
        """
        Issuer of OIDC tokens (type `oidc`); compared verbatim against the token's `iss` claim.
        """
        return self.api_url

    @property
    def authorization_url(self) -> str | None:
        """
        Authorization endpoint — None for non-GitHub types (fetch from well_known_url instead).
        """
        if self.type is OAuthCfgTypes.GITHUB:
            return f'https://{self.normalised_domain}/login/oauth/authorize'
        return None

    @property
    def token_url(self) -> str | None:
        """
        Token endpoint — None for non-GitHub types (fetch from well_known_url instead).
        """
        if self.type is OAuthCfgTypes.GITHUB:
            return f'https://{self.normalised_domain}/login/oauth/access_token'
        return None

    @property
    def userinfo_url(self) -> str | None:
        """
        Userinfo endpoint — None for non-GitHub types (fetch from well_known_url instead).
        """
        if self.type is OAuthCfgTypes.GITHUB:
            return util.urljoin(self.api_url, 'user')
        return None
