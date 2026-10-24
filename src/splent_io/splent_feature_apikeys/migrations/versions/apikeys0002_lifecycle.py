"""Why a token was revoked, and which expiry notice its owner was sent.

``revoked_reason`` names who or what revoked a token: its owner, an
administrator, a new password, the account being switched off, or the
import that carried it over from another system already revoked
(models.REVOKED_*). The token page shows it, and so does the refusal a
client presenting the token gets.

``expiry_notice_days`` is the threshold of APIKEYS_EXPIRY_NOTICE_DAYS the
owner was last told about, so ``notify-expiring`` mails each one once.

THE TOKENS THAT EXIST get neither (NULL). A revoked one says no reason, and
one about to expire is told at the next threshold it reaches.

THE DOWNGRADE drops both columns. The reasons are lost, and an owner may be
told again about a threshold they were already told about.

Revision ID: apikeys0002_lifecycle
Revises: 089274640134
"""

import sqlalchemy as sa
from alembic import op

revision = "apikeys0002_lifecycle"
down_revision = "089274640134"
branch_labels = None
depends_on = None

TABLE = "api_token"


def upgrade():
    op.add_column(TABLE, sa.Column("revoked_reason", sa.String(32), nullable=True))
    op.add_column(TABLE, sa.Column("expiry_notice_days", sa.Integer(), nullable=True))


def downgrade():
    op.drop_column(TABLE, "expiry_notice_days")
    op.drop_column(TABLE, "revoked_reason")
