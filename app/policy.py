"""RBAC（角色 + 城市/站点数据范围）、保留期与删除、同意与权利请求。"""
from datetime import datetime, timedelta, timezone

ROLES = {
    "recruiter":     {"cities": "*", "actions": {"view_masked", "export_apply"}},
    "station_manager": {"cities": "*", "actions": {"view_masked"}},
    "ops":           {"cities": "*", "actions": {"view_masked", "config_change"}},
    "admin":         {"cities": "*", "actions": {"view_masked", "view_full", "export", "config_change", "delete"}},
    "auditor":       {"cities": "*", "actions": {"view_audit"}},
}


class Denied(PermissionError):
    pass


def check(role, action, city=None, actor_cities=(), station=None, actor_stations=()):
    """数据范围：actor 只能碰自己名下城市/站点的数据；admin 例外但仍记审计。"""
    spec = ROLES.get(role)
    if not spec:
        raise Denied("unknown role %r" % role)
    if action not in spec["actions"]:
        raise Denied("role %s cannot %s" % (role, action))
    if role == "admin":
        return True
    if actor_cities and city and city not in actor_cities:
        raise Denied("city %s out of scope" % city)
    if actor_stations and station and station not in actor_stations:
        raise Denied("station %s out of scope" % station)
    return True


# ---------------- 保留期与删除 ----------------

RETENTION = {
    "candidate_unhired_days": 90,
    "conversation_days": 30,
    "minor_hours": 24,
}


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat()


def purge(con, now=None, audit=None):
    """到期删除/匿名化 + 留删除记录。now 可注入以做时间快进。"""
    now = now or datetime.now(timezone.utc)
    stats = {"anonymized": 0, "deleted": 0, "minor_deleted": 0}
    rows = con.execute("SELECT * FROM candidates").fetchall()
    for r in rows:
        created = datetime.fromisoformat(r["created_at"]) if r["created_at"] else now
        age_days = (now - created).days
        minor = False
        if r["birth_ym"]:
            try:
                y = int(str(r["birth_ym"])[:4])
                minor = (now.year - y) < 18
            except ValueError:
                pass
        if minor and (now - created) >= timedelta(hours=RETENTION["minor_hours"]):
            con.execute("DELETE FROM candidates WHERE id=?", (r["id"],))
            con.execute("INSERT INTO deletions(candidate_id,kind,at,retained_fields)"
                        " VALUES(?,?,?,?)", (r["id"], "minor_24h", _iso(now), ""))
            stats["deleted"] += 1
            stats["minor_deleted"] += 1
            continue
        if r["status"] in ("new", "collecting") and age_days >= RETENTION["candidate_unhired_days"]:
            con.execute("UPDATE candidates SET name_token=?, phone_token=?, area_text=?,"
                        " anonymized=1, updated_at=? WHERE id=?",
                        ("〔已匿名化〕", "〔已匿名化〕", None, _iso(now), r["id"]))
            con.execute("INSERT INTO deletions(candidate_id,kind,at,retained_fields)"
                        " VALUES(?,?,?,?)", (r["id"], "retention_anonymize", _iso(now),
                                             "id,status,created_at"))
            stats["anonymized"] += 1
    con.commit()
    if audit:
        audit("retention_run", target="candidates", payload=stats)
    return stats


def withdraw_consent(con, candidate_id, now=None, audit=None):
    """撤回同意 = 立即删除，留记录。"""
    now = now or datetime.now(timezone.utc)
    con.execute("DELETE FROM candidates WHERE id=?", (candidate_id,))
    con.execute("INSERT INTO deletions(candidate_id,kind,at,retained_fields) VALUES(?,?,?,?)",
                (candidate_id, "consent_withdrawn", _iso(now), ""))
    con.commit()
    if audit:
        audit("consent_withdrawn_delete", target=candidate_id)
    return True


# ---------------- 同意与权利请求 ----------------

SLA_DAYS = {"view": 15, "correct": 15, "delete": 15, "export": 15}


def record_consent(con, candidate_id, version, channel, now=None):
    now = now or datetime.now(timezone.utc)
    con.execute("INSERT INTO consents(candidate_id,version,at,channel) VALUES(?,?,?,?)",
                (candidate_id, version, _iso(now), channel))
    con.execute("UPDATE candidates SET consent_version=?, consent_at=? WHERE id=?",
                (version, _iso(now), candidate_id))
    con.commit()
    return {"candidate_id": candidate_id, "version": version, "at": _iso(now), "channel": channel}


def open_rights_request(con, candidate_id, kind, now=None):
    if kind not in SLA_DAYS:
        raise ValueError("unknown request kind %r" % kind)
    now = now or datetime.now(timezone.utc)
    due = now + timedelta(days=SLA_DAYS[kind])
    cur = con.execute(
        "INSERT INTO rights_requests(candidate_id,kind,status,opened_at,due_at) VALUES(?,?,?,?,?)",
        (candidate_id, kind, "open", _iso(now), _iso(due)))
    con.commit()
    return {"id": cur.lastrowid, "kind": kind, "status": "open", "due_at": _iso(due)}


def close_rights_request(con, req_id, now=None):
    now = now or datetime.now(timezone.utc)
    con.execute("UPDATE rights_requests SET status='done', closed_at=? WHERE id=?",
                (_iso(now), req_id))
    con.commit()
    row = con.execute("SELECT * FROM rights_requests WHERE id=?", (req_id,)).fetchone()
    return dict(row)
