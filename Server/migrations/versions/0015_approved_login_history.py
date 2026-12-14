"""Keep an approved login's encrypted history envelope until receipt."""

from alembic import op
import sqlalchemy as sa

revision = "0015_approved_login_history"
down_revision = "0014_browser_root_device"
branch_labels = None
depends_on = None

_COLUMNS = ("history_recipient_key", "history_sender_key", "history_ciphertext")


def upgrade() -> None:
    for column in _COLUMNS:
        op.add_column("browser_login_requests", sa.Column(column, sa.LargeBinary()))


def downgrade() -> None:
    for column in reversed(_COLUMNS):
        op.drop_column("browser_login_requests", column)
