"""apikeys0003_resources against the test database, up and down: the
tokens there are keep reaching what they reached."""

import importlib.util
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

from splent_framework.db import db
from splent_framework.fixtures.fixtures import _reset_db

VERSIONS = Path(__file__).resolve().parents[2] / "migrations" / "versions"


def _load(filename):
    spec = importlib.util.spec_from_file_location(
        f"{filename[:-3]}_under_test", VERSIONS / filename
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MIGRATION = _load("apikeys0003_resources.py")


def _run(step):
    db.session.remove()
    with db.engine.connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            getattr(MIGRATION, step)()
        connection.commit()


def _tables():
    return set(sa.inspect(db.engine).get_table_names())


def test_the_table_comes_and_goes(test_app, developer_token):
    assert len(MIGRATION.revision) <= 32
    assert MIGRATION.down_revision == "apikeys0002_lifecycle"
    with test_app.app_context():
        try:
            _run("downgrade")
            assert "api_token_resource" not in _tables()
            _run("upgrade")
            assert "api_token_resource" in _tables()
            columns = {
                c["name"]
                for c in sa.inspect(db.engine).get_columns("api_token_resource")
            }
            assert columns == {"id", "token_id", "kind", "resource_id"}
            with db.engine.connect() as connection:
                assert (
                    connection.execute(
                        sa.text("SELECT COUNT(*) FROM api_token_resource")
                    ).scalar()
                    == 0
                )
        finally:
            _reset_db()


def test_a_token_goes_with_its_restriction(test_app, developer):
    """The purge deletes tokens in bulk: the database takes their rows with
    them (ON DELETE CASCADE)."""
    from splent_io.splent_feature_apikeys.models import ApiToken, ApiTokenResource

    with test_app.app_context():
        token = ApiToken(
            user_id=developer.id,
            name="t",
            token_hash="h" * 64,
            prefix="splent_x",
            scopes="read_spl",
        )
        token.resources = [ApiTokenResource(kind="report", resource_id=1)]
        db.session.add(token)
        db.session.commit()

        ApiToken.query.delete(synchronize_session=False)
        db.session.commit()

        assert ApiTokenResource.query.count() == 0
