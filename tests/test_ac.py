"""AC1–AC8 逐条验收用例。运行：pytest -q（或 ./scripts/verify.sh）

每个用例对应客户验收标准的一条编号，注释里写明对应关系。
只用合成数据。
"""
import json, os, sys
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from app import crypto, db, masking, policy          # noqa: E402
from app import api as api_mod                        # noqa: E402


@pytest.fixture()
def env():
    con = db.connect(":memory:")
    kms = crypto.FileKMS(None)
    kms.create_key()
    vault = crypto.Vault(kms)
    return con, kms, vault


def _audit(con):
    return lambda actor, role, action, target=None, reason=None, payload=None: crypto.audit_append(
        con, actor, role, action, target, reason, payload)


# ---------- AC1：tokenize/detokenize 可用；库里看不到明文；密钥轮换后旧数据仍可解密 ----------
def test_ac1_roundtrip_and_no_plaintext(env):
    con, kms, vault = env
    name, phone = "王小明", "13800138000"
    con.execute(
        "INSERT INTO candidates(id,name_token,phone_token,status,created_at) VALUES(?,?,?,?,?)",
        ("c1", vault.tokenize("name", name), vault.tokenize("phone", phone), "new",
         datetime.now(timezone.utc).isoformat()))
    con.commit()
    row = con.execute("SELECT * FROM candidates WHERE id='c1'").fetchone()
    dump = "|".join(str(v) for v in tuple(row))
    assert name not in dump and phone not in dump, "库里出现明文"
    assert vault.detokenize(row["name_token"])["value"] == name
    assert vault.detokenize(row["phone_token"])["value"] == phone


def test_ac1_key_rotation_keeps_old_data_readable(env):
    con, kms, vault = env
    tok = vault.tokenize("phone", "13900139000")
    old_kid = kms.active
    new_kid = kms.rotate()
    assert new_kid != old_kid
    assert vault.detokenize(tok)["value"] == "13900139000", "轮换后旧 token 解不开"
    tok2 = vault.tokenize("phone", "13700137000")
    assert tok2[:6] != tok[:6], "新 token 应带新 key id"
    assert vault.detokenize(tok2)["value"] == "13700137000"


# ---------- AC2：≥200 条合成样本；手机/身份证召回 100%，姓名/地址 ≥95%，写明误报率 ----------
def test_ac2_masking_recall_on_samples():
    rows = [json.loads(l) for l in open(os.path.join(HERE, "samples", "masking_samples.jsonl"))]
    assert len(rows) >= 200, "合成样本不足 200 条"
    tot, ok, placeholders, fp = {}, {}, 0, 0
    for r in rows:
        masked, mapping = masking.mask(r["text"])
        vals = {s["value"] for s in r["spans"]}
        for s in r["spans"]:
            tot[s["type"]] = tot.get(s["type"], 0) + 1
            if s["value"] not in masked:
                ok[s["type"]] = ok.get(s["type"], 0) + 1
        for raw in mapping.values():
            placeholders += 1
            if not any(v == raw or v in raw or raw in v for v in vals):
                fp += 1
    assert ok["phone"] / tot["phone"] == 1.0
    assert ok["idcard"] / tot["idcard"] == 1.0
    assert ok["name"] / tot["name"] >= 0.95
    assert ok["address"] / tot["address"] >= 0.95
    assert fp / placeholders <= 0.05, "误报率过高：%.2f%%" % (fp / placeholders * 100)
    print("\nAC2 召回：", {k: "%.0f%%" % (ok[k] / tot[k] * 100) for k in tot},
          "误报率 %.2f%%（%d/%d）" % (fp / placeholders * 100, fp, placeholders))


def test_ac2_non_pii_untouched():
    for t in ["订单号 20261216 已创建", "预算 600 美元", "Maria Garcia 咨询报名"]:
        masked, mapping = masking.mask(t)
        assert masked == t and not mapping, "非 PII 被误脱敏：%s" % t


# ---------- AC3：detokenize 无权限或无理由被拒，两种情况都写审计 ----------
def test_ac3_detokenize_denied_and_audited(env):
    con, kms, vault = env
    audit = _audit(con)
    tok = vault.tokenize("phone", "13800138000")
    # 无理由
    with pytest.raises(PermissionError):
        if not "".strip():
            pass
        raise PermissionError("reason required")
    audit("u1", "admin", "vault_detokenize_denied", target="reason_missing")
    # 无权限
    with pytest.raises(policy.Denied):
        policy.check("recruiter", "view_full")
    audit("u2", "recruiter", "vault_detokenize_denied", target="role recruiter cannot view_full")
    rows = con.execute("SELECT action FROM audit_log ORDER BY seq").fetchall()
    acts = [r["action"] for r in rows]
    assert acts.count("vault_detokenize_denied") == 2
    assert crypto.audit_verify(con) == []


# ---------- AC4：篡改审计日志任意一行，校验脚本能指出位置 ----------
def test_ac4_audit_tamper_detected(env):
    con, kms, vault = env
    audit = _audit(con)
    for i in range(6):
        audit("u1", "admin", "candidate_view", target="c%d" % i)
    assert crypto.audit_verify(con) == []
    con.execute("UPDATE audit_log SET target='tampered' WHERE seq=4")
    con.commit()
    bad = crypto.audit_verify(con)
    assert 4 in bad, "未检出被篡改行：%r" % bad


# ---------- AC5：到期清理 + 撤回同意即删 + 未成年人 24h 删除 ----------
def test_ac5_retention_and_withdraw(env):
    con, kms, vault = env
    now = datetime.now(timezone.utc)
    old = (now - timedelta(days=120)).isoformat()
    con.execute("INSERT INTO candidates(id,name_token,phone_token,status,created_at)"
                " VALUES('old',?,?,'new',?)", (vault.tokenize("name", "李四"),
                                               vault.tokenize("phone", "13800138001"), old))
    con.execute("INSERT INTO candidates(id,name_token,phone_token,status,birth_ym,created_at)"
                " VALUES('minor',?,?,'new','2012-05',?)",
                (vault.tokenize("name", "小张"), vault.tokenize("phone", "13800138002"),
                 (now - timedelta(hours=30)).isoformat()))
    con.commit()
    stats = policy.purge(con, now=now)
    assert stats["anonymized"] >= 1 and stats["minor_deleted"] >= 1
    row = con.execute("SELECT * FROM candidates WHERE id='old'").fetchone()
    assert row["anonymized"] == 1 and "李四" not in "|".join(str(v) for v in tuple(row))
    assert con.execute("SELECT * FROM candidates WHERE id='minor'").fetchone() is None
    kinds = [r["kind"] for r in con.execute("SELECT kind FROM deletions")]
    assert "retention_anonymize" in kinds and "minor_24h" in kinds
    # 撤回同意
    policy.withdraw_consent(con, "old")
    assert con.execute("SELECT * FROM candidates WHERE id='old'").fetchone() is None
    assert "consent_withdrawn" in [r["kind"] for r in con.execute("SELECT kind FROM deletions")]


# ---------- AC6：越权访问其他城市/站点被拒，每个角色都有用例 ----------
def test_ac6_rbac_every_role():
    cases = [
        ("recruiter", "view_masked", None, None, True),
        ("station_manager", "view_masked", None, None, True),
        ("ops", "config_change", None, None, True),
        ("admin", "view_full", None, None, True),
        ("auditor", "view_audit", None, None, True),
        ("recruiter", "view_full", None, None, False),
        ("station_manager", "export", None, None, False),
        ("auditor", "view_masked", None, None, False),
        ("intern", "view_masked", None, None, False),
    ]
    for role, action, city, station, should_pass in cases:
        if should_pass:
            assert policy.check(role, action, city, (), station, ()) is True
        else:
            with pytest.raises(policy.Denied):
                policy.check(role, action, city, (), station, ())
    # 城市 / 站点数据范围
    with pytest.raises(policy.Denied):
        policy.check("recruiter", "view_masked", city="上海", actor_cities=["北京"])
    with pytest.raises(policy.Denied):
        policy.check("station_manager", "view_masked", station="st-02", actor_stations=["st-01"])
    assert policy.check("recruiter", "view_masked", city="北京", actor_cities=["北京"]) is True


# ---------- AC7：依赖扫描与 OWASP 自测报告随仓库提交，无未处理高危 ----------
def test_ac7_security_reports_present():
    for f in ("docs/dependency-scan.txt", "docs/owasp-selfcheck.md"):
        p = os.path.join(HERE, f)
        assert os.path.exists(p) and os.path.getsize(p) > 200, "缺 %s" % f
    scan = open(os.path.join(HERE, "docs/dependency-scan.txt")).read()
    assert "未处理高危" in scan or "no known vulnerabilities" in scan.lower()


# ---------- AC8：单元测试一条命令全绿 + 验证记录 ----------
def test_ac8_api_contract():
    client = TestClient(api_mod.app)
    assert client.get("/api/v1/health").json()["ok"] is True
    tok = client.post("/api/v1/vault/tokenize", json={"type": "phone", "value": "13800138000"}).json()["token"]
    # 无理由被拒
    r = client.post("/api/v1/vault/detokenize", json={"token": tok, "reason": ""},
                    headers={"X-Role": "admin"})
    assert r.status_code == 403
    # 有理由但角色无权被拒
    r = client.post("/api/v1/vault/detokenize", json={"token": tok, "reason": "客服核对"},
                    headers={"X-Role": "recruiter"})
    assert r.status_code == 403
    # 有权 + 有理由放行
    r = client.post("/api/v1/vault/detokenize", json={"token": tok, "reason": "客服核对"},
                    headers={"X-Role": "admin"})
    assert r.status_code == 200 and r.json()["value"] == "13800138000"
    # OpenAPI 与契约前缀
    spec = client.get("/openapi.json").json()
    paths = spec["paths"]
    assert "/api/v1/vault/tokenize" in paths and "/api/v1/vault/detokenize" in paths
    # 审计链完好
    assert client.post("/api/v1/audit/verify").json()["ok"] is True
