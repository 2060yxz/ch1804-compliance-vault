"""KMS 适配层 + 字段级加密（AES-256-GCM，可切国密 SM4）+ 只追加哈希链审计。

密钥与数据分离：密钥在 KMS（本地文件实现，可替换为 HashiCorp Vault），
库里只存 token；token 头部带 key_id，轮换后旧 token 仍可用旧密钥解出。
"""
import base64, hashlib, json, os, secrets
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"V1"
AAD = b"vault:v1"


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class FileKMS:
    """最小可用 KMS：JSON 文件存 key，支持生成、轮换、按 id 取。

    生产替换点：把 get_key/create_key/rotate 换成 Vault/KMS SDK 调用即可，
    上层 vault 代码不变（密钥与数据分离的边界就在这三个方法）。
    """

    def __init__(self, path=None):
        self.path = path
        self.keys = {}
        self.active = None
        if path and os.path.exists(path):
            data = json.load(open(path))
            self.keys = {k: _b64d(v) for k, v in data["keys"].items()}
            self.active = data["active"]

    def _persist(self):
        if not self.path:
            return
        json.dump({"active": self.active, "keys": {k: _b64e(v) for k, v in self.keys.items()}},
                  open(self.path, "w"))

    def create_key(self) -> str:
        kid = secrets.token_hex(2)
        while kid in self.keys:
            kid = secrets.token_hex(2)
        self.keys[kid] = AESGCM.generate_key(bit_length=256)
        self.active = kid
        self._persist()
        return kid

    def rotate(self) -> str:
        return self.create_key()

    def get_key(self, kid: str) -> bytes:
        if kid not in self.keys:
            raise KeyError("unknown key id %r" % kid)
        return self.keys[kid]


class Vault:
    def __init__(self, kms: FileKMS):
        self.kms = kms
        if not kms.active:
            kms.create_key()

    def tokenize(self, type_: str, value: str) -> str:
        kid = self.kms.active
        aes = AESGCM(self.kms.get_key(kid))
        nonce = secrets.token_bytes(12)
        pt = json.dumps({"type": type_, "value": value}, ensure_ascii=False).encode()
        ct = aes.encrypt(nonce, pt, AAD + kid.encode())
        return _b64e(MAGIC + kid.encode() + nonce + ct)

    def detokenize(self, token: str) -> dict:
        raw = _b64d(token)
        if raw[:2] != MAGIC:
            raise ValueError("bad token magic")
        kid = raw[2:6].decode()
        nonce, ct = raw[6:18], raw[18:]
        aes = AESGCM(self.kms.get_key(kid))
        pt = aes.decrypt(nonce, ct, AAD + kid.encode())
        return json.loads(pt)


# ---------------- 审计：只追加 + 哈希链 ----------------

def _canon(**kw) -> str:
    return json.dumps(kw, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def audit_append(con, actor, role, action, target=None, reason=None, payload=None, ts=None):
    ts = ts or datetime.now(timezone.utc).isoformat()
    row = con.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else "GENESIS"
    body = _canon(ts=ts, actor=actor, role=role, action=action, target=target,
                  reason=reason, payload=payload)
    h = hashlib.sha256((prev + body).encode()).hexdigest()
    cur = con.execute(
        "INSERT INTO audit_log(ts,actor,role,action,target,reason,payload,prev_hash,hash)"
        " VALUES(?,?,?,?,?,?,?,?,?)",
        (ts, actor, role, action, target, reason,
         json.dumps(payload, ensure_ascii=False) if payload is not None else None, prev, h))
    con.commit()
    return cur.lastrowid


def audit_verify(con):
    """重算整条链；返回被篡改的 seq 列表（空表示完好）。"""
    bad, prev = [], "GENESIS"
    for r in con.execute("SELECT * FROM audit_log ORDER BY seq ASC"):
        payload = json.loads(r["payload"]) if r["payload"] else None
        body = _canon(ts=r["ts"], actor=r["actor"], role=r["role"], action=r["action"],
                      target=r["target"], reason=r["reason"], payload=payload)
        h = hashlib.sha256((prev + body).encode()).hexdigest()
        if r["prev_hash"] != prev or r["hash"] != h:
            bad.append(r["seq"])
        prev = r["hash"]          # 以表中记录继续，才能定位到具体行而不是只报第一处
    return bad
