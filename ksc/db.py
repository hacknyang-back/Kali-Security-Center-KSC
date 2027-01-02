"""SQLite storage. One file DB in the data dir (outside the source tree)."""
import contextlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

DATA_DIR = Path(os.environ.get("KSC_DATA", Path.home() / ".local/share/ksc"))
_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw_hash TEXT, must_change INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY, user_id INTEGER, csrf TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS academy_work (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  lesson TEXT NOT NULL, record TEXT NOT NULL,
  PRIMARY KEY(user_id, lesson));
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, purpose TEXT, description TEXT,
  status TEXT DEFAULT 'active', created REAL);
CREATE TABLE IF NOT EXISTS scope (
  id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  kind TEXT, value TEXT, exclude INTEGER DEFAULT 0, pinned TEXT, note TEXT, created REAL);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY, project_id INTEGER, tool TEXT, action TEXT, target TEXT,
  argv TEXT, display_cmd TEXT, options TEXT, status TEXT, exit_code INTEGER,
  created REAL, started REAL, finished REAL, out_dir TEXT, summary TEXT, error TEXT,
  helper TEXT);
CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  ip TEXT, mac TEXT, vendor TEXT, hostname TEXT, os TEXT, device_type TEXT,
  first_seen REAL, last_seen REAL, last_job_id INTEGER, is_sample INTEGER DEFAULT 0,
  UNIQUE(project_id, ip));
CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY, asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
  port INTEGER, proto TEXT, state TEXT, name TEXT, product TEXT, version TEXT,
  extrainfo TEXT, first_seen REAL, last_seen REAL, last_job_id INTEGER,
  UNIQUE(asset_id, port, proto));
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  asset_id INTEGER, port INTEGER, target TEXT, source_tool TEXT, job_id INTEGER,
  rule_id TEXT, title TEXT, severity TEXT, confidence TEXT, status TEXT DEFAULT 'discovered',
  cve TEXT, cwe TEXT, cvss TEXT, evidence TEXT, description TEXT, remediation TEXT,
  kb_id TEXT, dedup_key TEXT, first_seen REAL, last_seen REAL, resolved_at REAL,
  note TEXT, is_sample INTEGER DEFAULT 0, UNIQUE(project_id, dedup_key));
CREATE TABLE IF NOT EXISTS finding_events (
  id INTEGER PRIMARY KEY, finding_id INTEGER REFERENCES findings(id) ON DELETE CASCADE,
  ts REAL, kind TEXT, job_id INTEGER, detail TEXT);
CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY, project_id INTEGER, name TEXT, path TEXT, sha256 TEXT, size INTEGER,
  magic TEXT, mime TEXT, kind TEXT, source TEXT, created REAL, actor TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS easy_progress (project_id INTEGER, scenario TEXT, step INTEGER DEFAULT 0, data TEXT DEFAULT '{}',
  updated REAL, PRIMARY KEY (project_id, scenario));
CREATE TABLE IF NOT EXISTS agent_sessions (id TEXT PRIMARY KEY, project_id INTEGER, name TEXT, provider TEXT, cli_version TEXT, model TEXT,
  thread TEXT, lang TEXT, state TEXT, activity TEXT, control TEXT DEFAULT 'agent', token_hash TEXT, created REAL, ended REAL, error TEXT,
  turns INTEGER DEFAULT 0, calls INTEGER DEFAULT 0, tokens_in INTEGER DEFAULT 0, tokens_out INTEGER DEFAULT 0, baseline TEXT, started_by TEXT);
CREATE TABLE IF NOT EXISTS agent_events (id INTEGER PRIMARY KEY, session_id TEXT, ts REAL, round INTEGER, actor TEXT, kind TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS agent_actions (id INTEGER PRIMARY KEY, session_id TEXT, diag TEXT, tool TEXT, target TEXT, options TEXT, display TEXT,
  reason TEXT, expected TEXT, status TEXT, created REAL, decided REAL, decided_by TEXT, note TEXT, job_id INTEGER);
CREATE INDEX IF NOT EXISTS findings_target ON findings(project_id, target);
CREATE INDEX IF NOT EXISTS findings_asset ON findings(asset_id);
CREATE INDEX IF NOT EXISTS events_finding ON finding_events(finding_id);
CREATE INDEX IF NOT EXISTS events_job ON finding_events(job_id);
"""


def conn() -> sqlite3.Connection:
    c = getattr(_local, "c", None)
    if c is None:
        DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        c = sqlite3.connect(DATA_DIR / "ksc.db", timeout=10, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA journal_mode=WAL")
        _local.c = c
    return c


def init():
    conn().executescript(SCHEMA)


def q(sql, *args):
    return [dict(r) for r in conn().execute(sql, args).fetchall()]


def one(sql, *args):
    r = conn().execute(sql, args).fetchone()
    return dict(r) if r else None


def before_write(check):
    """Has `check` called before every write of this thread (None: no longer). It may raise: reading a result is one long row of writes."""
    _local.check = check


def run(sql, *args) -> int:
    if check := getattr(_local, "check", None):
        check()
    return conn().execute(sql, args).lastrowid


@contextlib.contextmanager
def tx():
    """Many writes as one: all or nothing, and one trip to the disk. Keep it short, because other writers wait."""
    run("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn().execute("ROLLBACK")
        raise
    conn().execute("COMMIT")


def next_id(table) -> str:
    """SQL for the id of a new project or job. SQLite gives the number of a deleted last row to the next one: an old browser tab,
    or a tool that is still being stopped, would then act on somebody else's row."""
    return (f"(SELECT MAX(IFNULL((SELECT MAX(id) FROM {table}),0),"
            f" IFNULL((SELECT CAST(value AS INTEGER) FROM settings WHERE key='last_{table}'),0))+1)")


def keep_last_id(table):
    """Call before deleting rows of a table that uses next_id()."""
    run(f"INSERT INTO settings(key,value) SELECT 'last_{table}', {next_id(table)}-1 WHERE true ON CONFLICT(key) DO UPDATE SET value=excluded.value")


def get_setting(key, default=None):
    r = one("SELECT value FROM settings WHERE key=?", key)
    return json.loads(r["value"]) if r else default


def set_setting(key, value):
    run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        key, json.dumps(value))


def audit(actor, action, detail=""):
    run("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)", time.time(), actor, action, detail)
