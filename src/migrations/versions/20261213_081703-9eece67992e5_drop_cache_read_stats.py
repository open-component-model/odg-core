"""Drop cache read stats

Cache hits do not track `last_read` / `read_count` anymore (writing them on every hit caused
row-level lock contention on hot keys), the cache is pruned by age instead.

Revision ID: 9eece67992e5
Revises: 8ded46598eca
Create Date: 2026-12-13 08:17:03.010464+00:00

"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '9eece67992e5'
down_revision: str | None = '8ded46598eca'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def schema_upgrade() -> None:
    # metadata-only change in postgres (brief ACCESS EXCLUSIVE lock, bounded by `lock_timeout`)
    op.drop_column('cache', 'read_count')
    op.drop_column('cache', 'last_read')


def data_upgrade() -> None:
    pass


def schema_downgrade() -> None:
    # same as in the initial schema (`cc90ad81441c`); the dropped stats are not restored
    op.add_column('cache', sa.Column('last_read', sa.DateTime(timezone=True), nullable=True))
    op.add_column('cache', sa.Column('read_count', sa.Integer(), nullable=True))


def data_downgrade() -> None:
    pass


def upgrade() -> None:
    schema_upgrade()
    data_upgrade()


def downgrade() -> None:
    data_downgrade()
    schema_downgrade()
