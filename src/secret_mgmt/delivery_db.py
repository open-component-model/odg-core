import dataclasses
import enum

from sqlalchemy.engine import URL


class SSLMode(enum.StrEnum):
    """
    PostgreSQL `sslmode` connection parameter, see
    https://www.postgresql.org/docs/current/libpq-ssl.html#LIBPQ-SSL-SSLMODE-STATEMENTS
    """

    ALLOW = 'allow'
    DISABLE = 'disable'
    PREFER = 'prefer'
    REQUIRE = 'require'
    VERIFY_CA = 'verify-ca'
    VERIFY_FULL = 'verify-full'


@dataclasses.dataclass(kw_only=True)
class DeliveryDB:
    username: str = 'postgres'
    password: str = dataclasses.field(repr=False)
    hostname: str | None = None
    port: int = 5432
    database: str | None = None
    # `require` encrypts the connection (and fails instead of falling back to plaintext), but does
    # not authenticate the server. Set to `disable` for databases without TLS (e.g. local clusters).
    sslmode: SSLMode = SSLMode.REQUIRE

    def connection_url(
        self,
        namespace: str,
        service_name: str = 'delivery-db',
        schema: str = 'postgresql+psycopg',
    ) -> str:
        """
        Build a SQLAlchemy connection URL. If `hostname` is set on this instance (external DB),
        `namespace` and `service_name` are ignored. Otherwise both are used to resolve
        the in-cluster DNS name `<service_name>.<namespace>.svc.cluster.local`.
        """
        if self.hostname:
            hostname = self.hostname
        else:
            hostname = f'{service_name}.{namespace}.svc.cluster.local'
        return URL.create(
            drivername=schema,
            username=self.username,
            password=self.password,
            host=hostname,
            port=self.port,
            database=self.database or None,
            query={'sslmode': self.sslmode.value},
        ).render_as_string(hide_password=False)
