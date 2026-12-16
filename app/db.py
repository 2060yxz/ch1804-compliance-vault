"""SQLite 存储：候选人只存 token（密文引用），不存明文；审计、同意、权利请求同库。"""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS candidates (
  id TEXT PRIMARY KEY,
  name_token TEXT NOT NULL,
  phone_token TEXT NOT NULL,
  birth_ym TEXT,
  area_text TEXT,
  job_type TEXT,
  has_ebike INTEGER,
  start_text TEXT,
  experience_text TEXT,
  health_cert TEXT,
  source_channel TEXT,
  station_id TEXT,
  city TEXT,
  status TEXT DEFAULT 'new',
  consent_version TEXT,
  consent_at TEXT,
  retention_until TEXT,
  anonymized INTEGER DEFAULT 0,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  role TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  reason TEXT,
  payload TEXT,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS consents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  candidate_id TEXT, version TEXT, at TEXT, channel TEXT
);
CREATE TABLE IF NOT EXISTS rights_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  candidate_id TEXT, kind TEXT, status TEXT, opened_at TEXT, due_at TEXT, closed_at TEXT
);
CREATE TABLE IF NOT EXISTS deletions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  candidate_id TEXT, kind TEXT, at TEXT, retained_fields TEXT
);
"""


def connect(path=":memory:"):
    con = sqlite3.connect(path, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con
