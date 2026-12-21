import ast
import importlib.util
from pathlib import Path
import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.base import Base
from app.models.cloud import CloudIdentity, Relationship
from app.models.cloud_account import CloudAccountV2
from app.models.organization import Organization


def _load_b0013_module():
    path = (
        Path(__file__).resolve().parents[2]
        / "alembic"
        / "versions"
        / "b0013_automation_history_and_missing_tables.py"
    )
    spec = importlib.util.spec_from_file_location("b0013_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, path.read_text(encoding="utf-8")


def _extract_create_table_columns(source: str, table_name: str):
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "create_table":
                if node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == table_name:
                    cols = {}
                    for arg in node.args[1:]:
                        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "Column":
                            if arg.args and isinstance(arg.args[0], ast.Constant):
                                col_name = arg.args[0].value
                                nullable = True
                                for kw in arg.keywords:
                                    if kw.arg == "nullable" and isinstance(kw.value, ast.Constant):
                                        nullable = bool(kw.value.value)
                                cols[col_name] = nullable
                    return cols
    raise AssertionError(f"create_table({table_name!r}) not found in b0013")


def test_b0013_models_and_rls_consistency():
    mod, src = _load_b0013_module()

    assert mod.down_revision == "b0012_cloud_accounts_sync_cols"
    assert "cloud_identities" in mod.RLS_TABLES
    assert "legacy_relationships" in mod.RLS_TABLES

    ci_cols = _extract_create_table_columns(src, "cloud_identities")
    expected_ci_cols = set(CloudIdentity.__table__.columns.keys())
    assert expected_ci_cols == set(ci_cols.keys())
    assert ci_cols["organization_id"] is False
    assert "native_id" in ci_cols
    assert "account_id" in ci_cols
    assert "cloud_account_id" in ci_cols
    assert "privileges" in ci_cols

    lr_cols = _extract_create_table_columns(src, "legacy_relationships")
    expected_lr_cols = set(Relationship.__table__.columns.keys())
    assert expected_lr_cols == set(lr_cols.keys())
    assert "organization_id" in lr_cols
    assert "ENABLE ROW LEVEL SECURITY" in src
    assert "FORCE ROW LEVEL SECURITY" in src
    assert "app.current_org_id" in src


def test_cloud_identity_and_legacy_relationship_tenant_isolation():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(
        bind=engine,
        tables=[
            Organization.__table__,
            CloudAccountV2.__table__,
            CloudIdentity.__table__,
            Relationship.__table__,
        ],
    )
    SessionLocal = sessionmaker(bind=engine)
    db = SessionLocal()

    org_a = uuid.uuid4()
    org_b = uuid.uuid4()
    acc_a = uuid.uuid4()
    acc_b = uuid.uuid4()
    db.add(Organization(id=org_a, name="Org A", slug=f"ci-a-{org_a.hex[:6]}"))
    db.add(Organization(id=org_b, name="Org B", slug=f"ci-b-{org_b.hex[:6]}"))
    db.add(CloudAccountV2(id=acc_a, organization_id=org_a, provider="aws", account_id="111111111111"))
    db.add(CloudAccountV2(id=acc_b, organization_id=org_b, provider="aws", account_id="222222222222"))

    id_a = CloudIdentity(
        id=uuid.uuid4(),
        organization_id=org_a,
        cloud_account_id=acc_a,
        account_id="111111111111",
        provider="aws",
        identity_id="id-a",
        native_id="arn:aws:iam::111111111111:role/role-a",
        identity_type="IAMRole",
        name="role-a",
    )
    id_b = CloudIdentity(
        id=uuid.uuid4(),
        organization_id=org_b,
        cloud_account_id=acc_b,
        account_id="222222222222",
        provider="aws",
        identity_id="id-b",
        native_id="arn:aws:iam::222222222222:role/role-b",
        identity_type="IAMRole",
        name="role-b",
    )
    rel_a = Relationship(id=uuid.uuid4(), organization_id=org_a, source_id="a1", target_id="a2", type="USES")
    rel_b = Relationship(id=uuid.uuid4(), organization_id=org_b, source_id="b1", target_id="b2", type="USES")
    db.add_all([id_a, id_b, rel_a, rel_b])
    db.commit()

    org_a_ids = db.query(CloudIdentity).filter(CloudIdentity.organization_id == org_a).all()
    assert len(org_a_ids) == 1 and org_a_ids[0].native_id == "arn:aws:iam::111111111111:role/role-a"

    org_a_rels = db.query(Relationship).filter(Relationship.organization_id == org_a).all()
    assert len(org_a_rels) == 1 and org_a_rels[0].source_id == "a1"

    db.close()
