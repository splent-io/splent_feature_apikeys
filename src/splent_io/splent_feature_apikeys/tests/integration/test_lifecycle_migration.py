"""apikeys0002_lifecycle against the test database, up and down, over a
table of the shape 089274640134 created and a token already in it."""

import importlib.util
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

from splent_io.splent_feature_apikeys.services import ApiTokenService, hash_token
from splent_framework.db import db
from splent_framework.fixtures.fixtures import _reset_db

VERSIONS = Path(__file__).resolve().parents[2] / "migrations" / "versions"
COLUMNS = {"revoked_reason", "expiry_notice_days"}
OLD_TOKEN = "splent_" + "0" * 64


def _load(filename):
    spec = importlib.util.spec_from_file_location(
        f"{filename[:-3]}_under_test", VERSIONS / filename
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MIGRATION = _load("apikeys0002_lifecycle.py")


def _run(step):
    db.session.remove()
    with db.engine.connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            getattr(MIGRATION, step)()
        connection.commit()


def _columns():
    return {c["name"] for c in sa.inspect(db.engine).get_columns("api_token")}


def test_the_tokens_there_are_keep_working_and_get_no_reason(test_app, developer):
    assert len(MIGRATION.revision) <= 32
    assert MIGRATION.down_revision == "089274640134"
    with test_app.app_context():
        try:
            _run("downgrade")
            assert not COLUMNS & _columns()
            with db.engine.begin() as connection:
                connection.execute(
                    sa.text(
                        "INSERT INTO api_token (user_id, name, token_hash, prefix, "
                        "scopes, created_at, expires_at) VALUES (:user, 'old', "
                        ":digest, :prefix, 'read_spl', NOW(), "
                        "NOW() + INTERVAL 30 DAY)"
                    ),
                    {
                        "user": developer.id,
                        "digest": hash_token(OLD_TOKEN),
                        "prefix": OLD_TOKEN[:15],
                    },
                )

            _run("upgrade")
            assert COLUMNS <= _columns()
            with db.engine.connect() as connection:
                row = connection.execute(
                    sa.text("SELECT revoked_reason, expiry_notice_days FROM api_token")
                ).one()
            assert tuple(row) == (None, None)
            db.session.remove()
            assert ApiTokenService().verify(OLD_TOKEN) is not None

            _run("downgrade")
            assert not COLUMNS & _columns()
        finally:
            _reset_db()
