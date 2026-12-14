"""Store encrypted attachment metadata, resumable uploads, and recipient grants."""

from alembic import op
import sqlalchemy as sa

revision = "0016_media_attachments"
down_revision = "0015_approved_login_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    _ = op.create_table('media_attachments',
        sa.Column('attachment_id', sa.Uuid(), nullable=False),
        sa.Column('reservation_id', sa.Uuid(), nullable=False),
        sa.Column('group_id', sa.Text(), nullable=False),
        sa.Column('account_id', sa.Uuid(), nullable=False),
        sa.Column('device_id', sa.Text(), nullable=False),
        sa.Column('storage_key', sa.Text(), nullable=False),
        sa.Column('plaintext_bytes', sa.BigInteger(), nullable=False),
        sa.Column('ciphertext_bytes', sa.BigInteger(), nullable=False),
        sa.Column('actual_bytes', sa.BigInteger(), nullable=True),
        sa.Column('ciphertext_digest', sa.LargeBinary(), nullable=False),
        sa.Column('format_version', sa.Integer(), nullable=False),
        sa.Column('chunk_bytes', sa.Integer(), nullable=False),
        sa.Column('state', sa.Text(), nullable=False),
        sa.Column('upload_id', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('storage_write_until', sa.DateTime(timezone=True), nullable=True),
        sa.Column('cleanup_after', sa.DateTime(timezone=True), nullable=True),
        sa.Column('cleanup_reason', sa.Text(), nullable=True),
        sa.CheckConstraint("(cleanup_reason IS NOT NULL) = (state IN ('cleanup_pending', 'deleted')) AND (cleanup_reason IS NULL OR cleanup_reason IN ('cancelled', 'expired'))", name='ck_media_cleanup_reason'),
        sa.CheckConstraint("(state = 'cleanup_pending') = (cleanup_after IS NOT NULL)", name='ck_media_cleanup_schedule'),
        sa.CheckConstraint("state <> 'uploading' OR upload_id IS NOT NULL", name='ck_media_upload_id'),
        sa.CheckConstraint("state IN ('pending', 'uploading', 'uploaded', 'committed', 'cleanup_pending', 'deleted')", name='ck_media_state'),
        sa.CheckConstraint("state NOT IN ('uploaded', 'committed') OR completed_at IS NOT NULL", name='ck_media_completed_state'),
        sa.CheckConstraint("state IN ('uploading', 'cleanup_pending') OR upload_id IS NULL", name='ck_media_finished_upload'),
        sa.CheckConstraint('(actual_bytes IS NULL) = (completed_at IS NULL)', name='ck_media_completion_pair'),
        sa.CheckConstraint('actual_bytes IS NULL OR actual_bytes = ciphertext_bytes', name='ck_media_actual_size'),
        sa.CheckConstraint('expires_at > created_at AND (completed_at IS NULL OR completed_at >= created_at)', name='ck_media_timestamps'),
        sa.CheckConstraint('length(ciphertext_digest) = 32 AND format_version > 0', name='ck_media_integrity'),
        sa.CheckConstraint('plaintext_bytes > 0 AND chunk_bytes > 0 AND ciphertext_bytes > plaintext_bytes', name='ck_media_sizes'),
        sa.ForeignKeyConstraint(['account_id', 'device_id'], ['browser_devices.account_id', 'browser_devices.device_id'], ),
        sa.ForeignKeyConstraint(['group_id'], ['chat_groups.group_id'], ),
        sa.PrimaryKeyConstraint('attachment_id'),
        sa.UniqueConstraint('group_id', 'attachment_id'),
        sa.UniqueConstraint('group_id', 'device_id', 'reservation_id', name='uq_media_reservation'),
        sa.UniqueConstraint('storage_key')
    )
    op.create_index('ix_media_account_state', 'media_attachments', ['account_id', 'state'], unique=False)
    op.create_index('ix_media_cleanup_retry', 'media_attachments', ['cleanup_after'], unique=False, postgresql_where=sa.text("state = 'cleanup_pending'"))
    op.create_index('ix_media_device_state', 'media_attachments', ['device_id', 'state'], unique=False)
    op.create_index('ix_media_expiration', 'media_attachments', ['expires_at'], unique=False, postgresql_where=sa.text("state IN ('pending', 'uploading', 'uploaded')"))
    _ = op.create_table('attachment_parts',
        sa.Column('attachment_id', sa.Uuid(), nullable=False),
        sa.Column('number', sa.Integer(), nullable=False),
        sa.Column('size_bytes', sa.Integer(), nullable=False),
        sa.Column('digest', sa.LargeBinary(), nullable=False),
        sa.Column('etag', sa.Text(), nullable=True),
        sa.CheckConstraint('number BETWEEN 1 AND 10000 AND size_bytes > 0 AND length(digest) = 32', name='ck_attachment_part'),
        sa.ForeignKeyConstraint(['attachment_id'], ['media_attachments.attachment_id'], ),
        sa.PrimaryKeyConstraint('attachment_id', 'number')
    )
    _ = op.create_table('attachment_recipients',
        sa.Column('attachment_id', sa.Uuid(), nullable=False),
        sa.Column('account_id', sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(['account_id'], ['browser_accounts.account_id'], ),
        sa.ForeignKeyConstraint(['attachment_id'], ['media_attachments.attachment_id'], ),
        sa.PrimaryKeyConstraint('attachment_id', 'account_id')
    )
    op.create_index(op.f('ix_attachment_recipients_account_id'), 'attachment_recipients', ['account_id'], unique=False)
    _ = op.create_table('message_attachments',
        sa.Column('group_id', sa.Text(), nullable=False),
        sa.Column('message_id', sa.Uuid(), nullable=False),
        sa.Column('position', sa.Integer(), nullable=False),
        sa.Column('attachment_id', sa.Uuid(), nullable=False),
        sa.CheckConstraint('position >= 0', name='ck_message_attachment_position'),
        sa.ForeignKeyConstraint(['group_id', 'attachment_id'], ['media_attachments.group_id', 'media_attachments.attachment_id'], ),
        sa.ForeignKeyConstraint(['group_id', 'message_id'], ['messages.group_id', 'messages.message_id'], ),
        sa.PrimaryKeyConstraint('group_id', 'message_id', 'position'),
        sa.UniqueConstraint('attachment_id')
    )
    _ = op.create_table('attachment_request_windows',
        sa.Column('account_id', sa.Uuid(), nullable=False),
        sa.Column('minute', sa.BigInteger(), nullable=False),
        sa.Column('requests', sa.Integer(), nullable=False),
        sa.CheckConstraint('requests > 0', name='ck_attachment_request_count'),
        sa.ForeignKeyConstraint(['account_id'], ['browser_accounts.account_id'], ),
        sa.PrimaryKeyConstraint('account_id')
    )


def downgrade() -> None:
    op.drop_table("attachment_request_windows")
    op.drop_table("message_attachments")
    op.drop_table("attachment_recipients")
    op.drop_table("attachment_parts")
    op.drop_table("media_attachments")
