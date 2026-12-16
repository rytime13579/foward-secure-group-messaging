"""Add call slots, expiring device leases, dismissals and account budgets."""

from alembic import op
import sqlalchemy as sa

revision = "0017_voice_calls"
down_revision = "0016_media_attachments"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("browser_live_connections", sa.Column("voice_enabled", sa.Boolean(), server_default=sa.false(),
                                                        nullable=False))
    _ = op.create_table(
        "voice_calls",
        sa.Column("call_id", sa.Uuid(), primary_key=True),
        sa.Column("group_id", sa.Text(), sa.ForeignKey("chat_groups.group_id", ondelete="CASCADE"), nullable=False),
        sa.Column("slot", sa.Integer(), nullable=False),
        sa.Column("creator_account_id", sa.Uuid()),
        sa.Column("creator_device_id", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True)),
        sa.Column("active", sa.Boolean(), sa.Computed("ended_at IS NULL", persisted=True), nullable=False),
        sa.ForeignKeyConstraint(["creator_account_id", "creator_device_id"],
                                ["browser_devices.account_id", "browser_devices.device_id"], ondelete="SET NULL"),
        sa.CheckConstraint("slot BETWEEN 1 AND 8", name="ck_voice_group_slot"),
        sa.CheckConstraint("ended_at IS NULL OR ended_at >= created_at", name="ck_voice_call_times"),
        sa.UniqueConstraint("call_id", "active", name="uq_voice_call_active"),
    )
    op.create_index("ix_voice_calls_group_id", "voice_calls", ["group_id"])
    op.create_index("ix_voice_calls_ended_at", "voice_calls", ["ended_at"])
    op.create_index("uq_voice_group_slot", "voice_calls", ["group_id", "slot"], unique=True,
                    postgresql_where=sa.text("ended_at IS NULL"), sqlite_where=sa.text("ended_at IS NULL"))
    _ = op.create_table(
        "voice_participants",
        sa.Column("device_id", sa.Text(), primary_key=True),
        sa.Column("account_id", sa.Uuid(), nullable=False),
        sa.Column("account_slot", sa.Integer(), nullable=False),
        sa.Column("call_id", sa.Uuid(), nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("session_id", sa.Uuid(), sa.ForeignKey("browser_sessions.session_id", ondelete="CASCADE"),
                  unique=True, nullable=False),
        sa.Column("generation", sa.Uuid(), unique=True, nullable=False),
        sa.Column("socket_id", sa.Uuid(), unique=True),
        sa.Column("last_sequence", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("joined_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_activity_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["call_id", "active"], ["voice_calls.call_id", "voice_calls.active"], ondelete="CASCADE"),
        sa.CheckConstraint("active", name="ck_voice_participant_active"),
        sa.ForeignKeyConstraint(["account_id", "device_id"],
                                ["browser_devices.account_id", "browser_devices.device_id"], ondelete="CASCADE"),
        sa.UniqueConstraint("account_id", "account_slot", name="uq_voice_account_slot"),
        sa.CheckConstraint("account_slot BETWEEN 1 AND 8", name="ck_voice_account_slot"),
        sa.CheckConstraint("last_sequence BETWEEN 0 AND 9007199254740991", name="ck_voice_sequence"),
        sa.CheckConstraint("expires_at > last_activity_at", name="ck_voice_lease"),
    )
    op.create_index("ix_voice_participants_call_id", "voice_participants", ["call_id"])
    op.create_index("ix_voice_participants_expires_at", "voice_participants", ["expires_at"])
    _ = op.create_table(
        "voice_dismissals",
        sa.Column("call_id", sa.Uuid(), sa.ForeignKey("voice_calls.call_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("device_id", sa.Text(), sa.ForeignKey("browser_devices.device_id", ondelete="CASCADE"), primary_key=True),
    )
    op.create_index("ix_voice_dismissals_device_id", "voice_dismissals", ["device_id"])
    _ = op.create_table(
        "voice_request_windows",
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id", ondelete="CASCADE"),
                  primary_key=True),
        sa.Column("minute", sa.BigInteger(), nullable=False),
        sa.Column("actions", sa.Integer(), server_default="0", nullable=False),
        sa.Column("starts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("credentials", sa.Integer(), server_default="0", nullable=False),
        sa.Column("signals", sa.Integer(), server_default="0", nullable=False),
        sa.Column("signal_bytes", sa.BigInteger(), server_default="0", nullable=False),
    )
    op.create_index("ix_voice_request_windows_minute", "voice_request_windows", ["minute"])

    # Group deletion is a database cascade (there is no group-delete API).
    # Capture the old socket addresses before their participant rows disappear.
    if op.get_context().dialect.name == "postgresql":
        op.execute("""
            CREATE FUNCTION voice_group_closed() RETURNS trigger LANGUAGE plpgsql
            SET search_path FROM CURRENT AS $$
            BEGIN
                PERFORM pg_notify('browser_voice_updates', socket_id::text || ':' || '0/1:' ||
                    json_build_object('type', 'voice.call.ended', 'group_id', OLD.group_id,
                                      'call_id', OLD.call_id)::text)
                FROM voice_participants WHERE call_id = OLD.call_id AND socket_id IS NOT NULL;
                RETURN OLD;
            END $$;
        """)
        op.execute("""
            CREATE TRIGGER voice_group_closed BEFORE DELETE ON voice_calls
            FOR EACH ROW WHEN (OLD.ended_at IS NULL) EXECUTE FUNCTION voice_group_closed()
        """)


def downgrade() -> None:
    if op.get_context().dialect.name == "postgresql":
        op.execute("DROP TRIGGER voice_group_closed ON voice_calls")
        op.execute("DROP FUNCTION voice_group_closed()")
    op.drop_table("voice_request_windows")
    op.drop_table("voice_dismissals")
    op.drop_table("voice_participants")
    op.drop_table("voice_calls")
    op.drop_column("browser_live_connections", "voice_enabled")
