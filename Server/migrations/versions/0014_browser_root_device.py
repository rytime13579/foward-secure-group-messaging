"""Designate root browsers and track short-lived login requests."""

from alembic import op
import sqlalchemy as sa

revision = "0014_browser_root_device"
down_revision = "0013_account_group_access"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("browser_devices", sa.Column("is_root", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_check_constraint("ck_browser_root_approved", "browser_devices", "NOT is_root OR group_approved")
    op.create_index("uq_browser_root_account", "browser_devices", ["account_id"], unique=True,
                    postgresql_where=sa.text("is_root"))
    op.add_column("browser_sessions", sa.Column("signup_bootstrap", sa.Boolean(), nullable=False,
                                               server_default=sa.false()))
    _ = op.create_table(
        "browser_login_requests",
        sa.Column("request_id", sa.Uuid(), primary_key=True),
        sa.Column("session_id", sa.Uuid(), sa.ForeignKey("browser_sessions.session_id", ondelete="CASCADE"),
                  nullable=False, unique=True),
        sa.Column("signing_public_key", sa.LargeBinary(), nullable=False),
        sa.Column("code_digest", sa.LargeBinary(), nullable=False),
        sa.Column("state", sa.Text(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("browser_name", sa.Text()),
        sa.Column("os_name", sa.Text()),
        sa.CheckConstraint("state IN ('pending', 'approved', 'denied')", name="ck_browser_login_state"),
        sa.CheckConstraint("attempts BETWEEN 0 AND 5", name="ck_browser_login_attempts"),
    )


def downgrade() -> None:
    op.drop_table("browser_login_requests")
    op.drop_column("browser_sessions", "signup_bootstrap")
    op.drop_index("uq_browser_root_account", table_name="browser_devices")
    op.drop_constraint("ck_browser_root_approved", "browser_devices", type_="check")
    op.drop_column("browser_devices", "is_root")
