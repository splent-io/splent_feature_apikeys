"""What a token is limited to (AP-4).

``api_token_resource`` holds, for a token limited to some resources of a
kind a feature registers (dataset_api's datasets), one row per resource. A
token with no row of a kind reaches every resource of that kind its owner
reaches, as every token did before.

THE TOKENS THAT EXIST get no row, so each keeps reaching what it reached.

THE DOWNGRADE drops the table. A token that was limited to some datasets
then reaches every one its owner does: revoke the limited tokens before
going down.

Revision ID: apikeys0003_resources
Revises: apikeys0002_lifecycle
"""

import sqlalchemy as sa
from alembic import op

revision = "apikeys0003_resources"
down_revision = "apikeys0002_lifecycle"
branch_labels = None
depends_on = None

TABLE = "api_token_resource"


def upgrade():
    op.create_table(
        TABLE,
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("token_id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("resource_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["token_id"],
            ["api_token.id"],
            ondelete="CASCADE",
            name="fk_api_token_resource_token_id_api_token",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "token_id", "kind", "resource_id", name="uq_api_token_resource"
        ),
    )


def downgrade():
    op.drop_table(TABLE)
