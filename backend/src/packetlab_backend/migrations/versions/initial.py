import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

metadata = sa.MetaData()
analyses = sa.Table(
    "analyses",
    metadata,
    sa.Column("id", sa.String(32), primary_key=True),
    sa.Column("storage_name", sa.String(64), unique=True, nullable=False),
    sa.Column("attempt", sa.Integer, nullable=False, server_default="0"),
    sa.Column("status", sa.String(16), nullable=False, server_default="queued"),
    sa.Column("stage", sa.String(128), nullable=False, server_default="queued"),
    sa.Column("percent", sa.Integer, nullable=False, server_default="0"),
    sa.Column("error_code", sa.String(32)),
    sa.Column("size", sa.BigInteger, nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
    sa.Column("delete_hash", sa.LargeBinary(32), nullable=False),
    # JSONB would lose the order of the evidence.
    sa.Column("result", sa.JSON),
    sa.Column("explanation", sa.JSON),
    sa.CheckConstraint("percent BETWEEN 0 AND 100"),
    sa.Index("ix_analyses_recovery", "status", "updated_at"),
)
llm_cache = sa.Table(
    "llm_cache",
    metadata,
    sa.Column("cache_key", sa.String(64), primary_key=True),
    sa.Column("provider", sa.Text, nullable=False),
    sa.Column("model", sa.Text, nullable=False),
    sa.Column("prompt_version", sa.Text, nullable=False),
    sa.Column("reply", JSONB, nullable=False),
    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
)
revision = "0001"
down_revision = None


def upgrade() -> None:
    metadata.create_all(op.get_bind(), checkfirst=False)


def downgrade() -> None:
    metadata.drop_all(op.get_bind(), checkfirst=False)
