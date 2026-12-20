import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

from app.api.v1.cloud_accounts import list_cloud_accounts
from app.api.v1.findings import get_all_findings
from app.models.cloud import CloudAccount, CloudAsset
from app.models.cloud_account import CloudAccountV2


class _FakeQuery:
    def __init__(self, rows):
        self._rows = rows

    def filter(self, *args, **kwargs):
        return self

    def group_by(self, *args, **kwargs):
        return self

    def first(self):
        return self._rows[0] if self._rows else None

    def all(self):
        return self._rows


def test_list_cloud_accounts_deduplicates_and_preserves_v1_last_success_and_error(monkeypatch):
    org_id = uuid.uuid4()
    canonical_id = uuid.UUID("d08da5c1-035c-4a6e-aa74-10e81eab9924")
    dup_v1_id = uuid.UUID("ae7aad5a-1371-4b58-aa70-3f338d3b7bb2")

    ts_latest = datetime(2026, 12, 20, 14, 27, 26, tzinfo=timezone.utc)
    ts_older = datetime(2026, 12, 20, 6, 10, 8, tzinfo=timezone.utc)

    v2_canonical = SimpleNamespace(
        id=canonical_id,
        organization_id=org_id,
        provider="aws",
        account_id="556501832657",
        account_name="My AWS",
        default_region="ap-south-1",
        connection_status="connected",
        role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
        last_sync_at=ts_latest,
        last_error=None,
    )
    v1_canonical = SimpleNamespace(
        id=canonical_id,
        organization_id=org_id,
        provider="aws",
        provider_account_id="556501832657",
        name="My AWS",
        aws_region="ap-south-1",
        status="HEALTHY",
        role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
        last_sync_at=ts_latest,
        last_success_at=ts_latest,
        last_error="previous transient warning",
    )
    v1_duplicate = SimpleNamespace(
        id=dup_v1_id,
        organization_id=org_id,
        provider="aws",
        provider_account_id="556501832657",
        name="My AWS",
        aws_region="ap-south-1",
        status="HEALTHY",
        role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
        last_sync_at=ts_older,
        last_success_at=ts_older,
        last_error=None,
    )

    db = MagicMock()

    def _query_side_effect(*entities):
        if entities == (CloudAccountV2,):
            return _FakeQuery([v2_canonical])
        if entities == (CloudAccount,):
            return _FakeQuery([v1_canonical, v1_duplicate])
        # Asset count query: canonical owns 9 assets, duplicate owns 0
        return _FakeQuery([(canonical_id, 9)])

    db.query.side_effect = _query_side_effect

    monkeypatch.setattr("app.api.v1.cloud_accounts.get_current_organization", lambda _u, _db: str(org_id))
    current_user = {"user_id": "user-1", "organization_id": str(org_id)}
    resp = list_cloud_accounts(current_user=current_user, db=db)

    assert resp["success"] is True
    accounts = resp["accounts"]
    assert len(accounts) == 1
    assert accounts[0]["id"] == str(canonical_id)
    assert accounts[0]["provider_account_id"] == "556501832657"
    assert accounts[0]["last_success_at"] == ts_latest.isoformat()
    assert accounts[0]["last_error"] == "previous transient warning"
    db.delete.assert_not_called()


def test_get_all_findings_attributes_cloud_account_id_with_tenant_isolation(monkeypatch):
    org_id = uuid.uuid4()
    account_a_id = uuid.UUID("d08da5c1-035c-4a6e-aa74-10e81eab9924")
    account_b_id = uuid.UUID("ae7aad5a-1371-4b58-aa70-3f338d3b7bb2")

    finding_obj = SimpleNamespace(
        id=uuid.UUID("90ac8505-25b7-4a62-bd8d-c388fe953bd1"),
        organization_id=org_id,
        title="SSH Exposed to Internet",
        description="Port 22 open to 0.0.0.0/0",
        severity="high",
        status="open",
        resource_id="sg:sg-079a235d409757761",
        resource_type="security_group",
        cloud_provider="AWS",
        resource_name="aegivion-test-ssh-open-temp",
        resource_region="ap-south-1",
        rule_id="AWS-SG-001",
        risk_score=75.0,
        assigned_to=None,
        notes=[],
        timeline=[],
        evidence={},
        remediation_steps=["Restrict SSH ingress"],
        dict=lambda: {
            "id": "90ac8505-25b7-4a62-bd8d-c388fe953bd1",
            "rule_id": "AWS-SG-001",
            "resource_id": "sg:sg-079a235d409757761",
        },
    )

    monkeypatch.setattr(
        "app.api.v1.findings.FindingRepository",
        lambda _db: SimpleNamespace(get_by_organization=lambda _org: [finding_obj]),
    )

    db = MagicMock()

    monkeypatch.setattr("app.api.v1.findings.get_current_organization", lambda _u, _db: str(org_id))

    def _query_side_effect(*entities):
        if len(entities) == 1 and entities[0] is CloudAccountV2.id:
            return _FakeQuery([(account_a_id,), (account_b_id,)])
        if len(entities) == 2 and entities[0] is CloudAsset.resource_id and entities[1] is CloudAsset.account_id:
            return _FakeQuery([("sg:sg-079a235d409757761", account_a_id)])
        return _FakeQuery([])

    db.query.side_effect = _query_side_effect

    resp = get_all_findings(
        current_user={"user_id": "user-1", "organization_id": str(org_id)},
        db=db,
    )

    assert len(resp["findings"]) == 1
    item = resp["findings"][0]
    assert item["id"] == "90ac8505-25b7-4a62-bd8d-c388fe953bd1"
    assert item["cloud_account_id"] == str(account_a_id)
    assert item["cloud_account_id"] != str(account_b_id)


def test_list_cloud_accounts_keeps_multiple_unlinked_accounts_separate(monkeypatch):
    org_id = uuid.uuid4()
    acc_1 = SimpleNamespace(
        id=uuid.uuid4(),
        organization_id=org_id,
        provider="aws",
        provider_account_id=None,
        name="Pending Setup 1",
        aws_region="ap-south-1",
        status="disconnected",
        role_arn=None,
        last_sync_at=None,
        last_success_at=None,
        last_error=None,
    )
    acc_2 = SimpleNamespace(
        id=uuid.uuid4(),
        organization_id=org_id,
        provider="aws",
        provider_account_id=None,
        name="Pending Setup 2",
        aws_region="us-east-1",
        status="disconnected",
        role_arn=None,
        last_sync_at=None,
        last_success_at=None,
        last_error=None,
    )

    db = MagicMock()

    def _query_side_effect(*entities):
        if entities == (CloudAccountV2,):
            return _FakeQuery([])
        if entities == (CloudAccount,):
            return _FakeQuery([acc_1, acc_2])
        return _FakeQuery([])

    db.query.side_effect = _query_side_effect
    monkeypatch.setattr("app.api.v1.cloud_accounts.get_current_organization", lambda _u, _db: str(org_id))

    resp = list_cloud_accounts(
        current_user={"user_id": "user-1", "organization_id": str(org_id)},
        db=db,
    )
    assert resp["success"] is True
    assert len(resp["accounts"]) == 2
    assert {a["id"] for a in resp["accounts"]} == {str(acc_1.id), str(acc_2.id)}


def test_get_all_findings_returns_none_when_asset_has_no_matching_v2_account(monkeypatch):
    org_id = uuid.uuid4()
    finding_obj = SimpleNamespace(
        id=uuid.uuid4(),
        organization_id=org_id,
        title="Orphaned Finding",
        description="Asset not linked to a V2 account",
        severity="medium",
        status="open",
        resource_id="sg:sg-unlinked",
        resource_type="security_group",
        cloud_provider="AWS",
        resource_name="unlinked-sg",
        resource_region="ap-south-1",
        rule_id="AWS-SG-001",
        risk_score=40.0,
        assigned_to=None,
        notes=[],
        timeline=[],
        evidence={},
        remediation_steps=["Review SG"],
        dict=lambda: {"id": "unlinked", "rule_id": "AWS-SG-001", "resource_id": "sg:sg-unlinked"},
    )

    monkeypatch.setattr(
        "app.api.v1.findings.FindingRepository",
        lambda _db: SimpleNamespace(get_by_organization=lambda _org: [finding_obj]),
    )
    monkeypatch.setattr("app.api.v1.findings.get_current_organization", lambda _u, _db: str(org_id))

    db = MagicMock()
    db.query.side_effect = lambda *_entities: _FakeQuery([])

    resp = get_all_findings(
        current_user={"user_id": "user-1", "organization_id": str(org_id)},
        db=db,
    )
    assert len(resp["findings"]) == 1
    assert resp["findings"][0]["cloud_account_id"] is None
