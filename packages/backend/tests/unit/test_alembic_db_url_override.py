import pytest
from alembic.config import Config
from alembic import command


def test_alembic_x_db_url_takes_precedence_and_offline_sql_works(capsys, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pw@localhost:5432/other_db")
    cfg = Config("alembic.ini")
    cfg.cmd_opts = type("Opts", (), {"x": ["db_url=postgresql://u:p@127.0.0.1:54399/aegivion_rls_verify"]})()

    command.upgrade(cfg, "b0016_protect_legacy_unscoped", sql=True)

    sql_text = capsys.readouterr().out
    assert "CREATE TABLE organizations" in sql_text
    assert "127.0.0.1:54399/aegivion_rls_verify" in cfg.get_main_option("sqlalchemy.url")


@pytest.mark.parametrize(
    "unsafe_url",
    [
        "postgresql://user:pw@localhost:5432/aegivion_db",
        "postgresql://postgres:pw@db.example.supabase.co:5432/postgres",
        "postgresql://u:p@127.0.0.1:5432/aegivion_rls_verify",
        "postgresql://u:p@127.0.0.1:54399/other_db",
        "postgresql://u:p@/aegivion_rls_verify",
    ],
)
def test_alembic_x_db_url_rejects_unsafe_targets(unsafe_url):
    cfg = Config("alembic.ini")
    cfg.cmd_opts = type("Opts", (), {"x": [f"db_url={unsafe_url}"]})()

    with pytest.raises(ValueError):
        command.upgrade(cfg, "b0016_protect_legacy_unscoped", sql=True)
