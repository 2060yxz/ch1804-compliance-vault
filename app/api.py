"""FastAPI 服务：保险箱、脱敏、候选人、审计校验、保留期、同意与权利请求。

启动：uvicorn app.api:app --port 8080   （OpenAPI: /openapi.json, /docs）
"""
import os, uuid
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import crypto, db, masking, policy

app = FastAPI(title="骑手招聘 · 数据安全与合规模块（任务 5/5）", version="1.0.0")


@app.exception_handler(HTTPException)
async def contract_error(request: Request, exc: HTTPException):
    """契约 v1 错误体：{code, message}（不是 FastAPI 默认的 {detail}）。"""
    return JSONResponse(status_code=exc.status_code,
                        content={"code": exc.status_code, "message": str(exc.detail)})

CON = db.connect(os.environ.get("DB_PATH", ":memory:"))
KMS = crypto.FileKMS(os.environ.get("KMS_PATH"))
VAULT = crypto.Vault(KMS)


def audit(actor, role, action, target=None, reason=None, payload=None):
    return crypto.audit_append(CON, actor, role, action, target, reason, payload)


class TokenizeIn(BaseModel):
    type: str
    value: str


class DetokenizeIn(BaseModel):
    token: str
    reason: str = ""


class CandidateIn(BaseModel):
    name: str
    phone: str
    birth_ym: str | None = None
    area_text: str | None = None
    job_type: str | None = None
    has_ebike: bool | None = None
    city: str | None = None
    station_id: str | None = None
    source_channel: str | None = None


class ConsentIn(BaseModel):
    candidate_id: str
    version: str
    channel: str


class RightsIn(BaseModel):
    candidate_id: str
    kind: str


def caller(x_actor: str = Header("anonymous"), x_role: str = Header("recruiter"),
           x_cities: str = Header(""), x_stations: str = Header("")):
    return {"actor": x_actor, "role": x_role,
            "cities": [c for c in x_cities.split(",") if c],
            "stations": [s for s in x_stations.split(",") if s]}


@app.get("/api/v1/health")
def health():
    return {"ok": True, "contract": "v1", "kms_keys": len(KMS.keys), "active_key": KMS.active}


@app.post("/api/v1/vault/tokenize")
def tokenize(body: TokenizeIn, c=Depends(caller)):
    if not body.value:
        raise HTTPException(422, "value required")
    tok = VAULT.tokenize(body.type, body.value)
    audit(c["actor"], c["role"], "vault_tokenize", target=body.type)
    return {"token": tok}


@app.post("/api/v1/vault/detokenize")
def detokenize(body: DetokenizeIn, c=Depends(caller)):
    if not body.reason.strip():
        audit(c["actor"], c["role"], "vault_detokenize_denied", target="reason_missing")
        raise HTTPException(403, "reason required")
    try:
        policy.check(c["role"], "view_full")
    except policy.Denied as e:
        audit(c["actor"], c["role"], "vault_detokenize_denied", target=str(e))
        raise HTTPException(403, str(e))
    try:
        data = VAULT.detokenize(body.token)
    except Exception:
        audit(c["actor"], c["role"], "vault_detokenize_failed", target="bad_token")
        raise HTTPException(400, "invalid token")
    audit(c["actor"], c["role"], "vault_detokenize", target=data["type"], reason=body.reason)
    return {"type": data["type"], "value": data["value"]}


@app.post("/api/v1/candidates")
def create_candidate(body: CandidateIn, c=Depends(caller)):
    cid = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    keep = now + timedelta(days=policy.RETENTION["candidate_unhired_days"])
    CON.execute(
        "INSERT INTO candidates(id,name_token,phone_token,birth_ym,area_text,job_type,has_ebike,"
        " city,station_id,source_channel,status,retention_until,created_at,updated_at)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (cid, VAULT.tokenize("name", body.name), VAULT.tokenize("phone", body.phone),
         body.birth_ym, body.area_text, body.job_type,
         None if body.has_ebike is None else int(body.has_ebike),
         body.city, body.station_id, body.source_channel, "new",
         keep.isoformat(), now.isoformat(), now.isoformat()))
    CON.commit()
    audit(c["actor"], c["role"], "candidate_create", target=cid)
    return {"id": cid, "status": "new", "retention_until": keep.isoformat()}


@app.get("/api/v1/candidates/{cid}")
def get_candidate(cid: str, c=Depends(caller)):
    row = CON.execute("SELECT * FROM candidates WHERE id=?", (cid,)).fetchone()
    if not row:
        raise HTTPException(404, "candidate not found")
    try:
        policy.check(c["role"], "view_masked", city=row["city"],
                     actor_cities=c["cities"], station=row["station_id"],
                     actor_stations=c["stations"])
    except policy.Denied as e:
        audit(c["actor"], c["role"], "candidate_view_denied", target=cid, reason=str(e))
        raise HTTPException(403, str(e))
    name = VAULT.detokenize(row["name_token"])["value"] if not row["anonymized"] else "〔已匿名化〕"
    phone = VAULT.detokenize(row["phone_token"])["value"] if not row["anonymized"] else "〔已匿名化〕"
    audit(c["actor"], c["role"], "candidate_view", target=cid)
    return {"id": cid, "name_masked": name[0] + "**", "phone_masked": phone[:3] + "****" + phone[-4:],
            "city": row["city"], "station_id": row["station_id"], "status": row["status"],
            "anonymized": bool(row["anonymized"])}


@app.post("/api/v1/masking/preview")
def mask_text(payload: dict):
    masked, mapping = masking.mask(payload.get("text", ""))
    return {"masked": masked, "placeholders": len(mapping)}


@app.post("/api/v1/audit/verify")
def verify_audit():
    bad = crypto.audit_verify(CON)
    return {"ok": not bad, "tampered": bad,
            "rows": CON.execute("SELECT COUNT(*) c FROM audit_log").fetchone()["c"]}


@app.post("/api/v1/retention/run")
def run_retention(c=Depends(caller)):
    stats = policy.purge(CON, audit=lambda a, target, payload: audit(
        c["actor"], c["role"], a, target=target, payload=payload))
    return stats


@app.post("/api/v1/consent")
def consent(body: ConsentIn, c=Depends(caller)):
    rec = policy.record_consent(CON, body.candidate_id, body.version, body.channel)
    audit(c["actor"], c["role"], "consent_record", target=body.candidate_id,
          payload={"version": body.version, "channel": body.channel})
    return rec


@app.post("/api/v1/consent/withdraw")
def withdraw(body: ConsentIn, c=Depends(caller)):
    policy.withdraw_consent(CON, body.candidate_id,
                            audit=lambda a, target: audit(c["actor"], c["role"], a, target=target))
    return {"deleted": True}


@app.post("/api/v1/rights")
def rights(body: RightsIn, c=Depends(caller)):
    try:
        req = policy.open_rights_request(CON, body.candidate_id, body.kind)
    except ValueError as e:
        raise HTTPException(422, str(e))
    audit(c["actor"], c["role"], "rights_open", target=body.candidate_id,
          payload={"kind": body.kind})
    return req
