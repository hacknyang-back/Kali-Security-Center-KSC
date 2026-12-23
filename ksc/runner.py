"""Job engine: argv-only execution (no shell), process-group kill on cancel/timeout,
output size cap, concurrency limit, full history in the jobs table."""
import json
import os
import shlex
import signal
import sqlite3
import subprocess
import threading
import time
import traceback
from pathlib import Path

from . import db, findings

PARSERS = {}           # tool -> callable(job: dict, out_dir: Path) -> dict summary
_procs: dict[int, subprocess.Popen] = {}
_cancelled: set[int] = set()
_lock = threading.Lock()
_slots = threading.Condition()  # concurrency gate; the limit is re-read on every check so a saved setting applies at once
_active = 0
_stopping = False
INPUTS = {"resolvers.txt": "127.0.0.1:53\n"}  # small files a command names, written into the job folder before it starts
RETRY_WAIT, RETRIES = 5, 60  # a full disk refuses writes; the final state of a job is tried again for five minutes


def limits():
    return {"max_concurrent": db.get_setting("max_concurrent", 2),
            "timeout_min": db.get_setting("timeout_min", 30),
            "max_output_mb": db.get_setting("max_output_mb", 50)}


def display(argv: list[str]) -> str:
    """The on-screen command is always derived from the exact argv that runs."""
    return shlex.join(argv)


def recover():
    """Jobs left running by a previous process cannot be resumed."""
    db.run("UPDATE jobs SET status='interrupted', finished=? WHERE status IN ('queued','running')", time.time())


def submit(project_id, tool, action, target, argv, options=None, helper="", out_dir=None, pre=None) -> int:
    jid = db.run(f"""INSERT INTO jobs(id,project_id,tool,action,target,argv,display_cmd,options,status,created,helper)
                    VALUES({db.next_id('jobs')},?,?,?,?,?,?,?,'queued',?,?)""",
                 project_id, tool, action, target, json.dumps(argv), display(argv),
                 json.dumps(options or {}), time.time(), helper)
    out = Path(out_dir) if out_dir else job_dir(jid)
    try:
        out.mkdir(parents=True, exist_ok=True)
        db.run("UPDATE jobs SET out_dir=? WHERE id=?", str(out), jid)
        work, args = _run, (jid, argv, out, pre)
    except (OSError, sqlite3.OperationalError) as e:  # a full disk: without a thread the job would wait for ever
        work, args = _final, (jid, "failed", None, f"{type(e).__name__}: {e}")
    threading.Thread(target=work, args=args, daemon=True).start()
    return jid


def job_dir(jid: int) -> Path:
    return db.DATA_DIR / "jobs" / str(jid)


def _full() -> bool:
    try:
        return _active >= limits()["max_concurrent"]
    except sqlite3.OperationalError:  # busy or full: look again, or the job would stay queued with nobody waiting
        return True


def _run(jid, argv, out: Path, pre):
    global _active
    with _slots:
        while jid not in _cancelled and not _stopping and _full():
            _slots.wait(1)
        _active += 1
    try:
        _run_slot(jid, argv, out, pre)
    finally:
        with _slots:
            _active -= 1
            _slots.notify_all()


def _final(jid, status, code=None, err=None, summary=None):
    for left in range(RETRIES, -1, -1):
        try:
            return db.run("UPDATE jobs SET status=?, exit_code=?, finished=?, error=?, summary=? WHERE id=?",
                          status, code, time.time(), err, json.dumps(summary) if summary else None, jid)
        except sqlite3.OperationalError:
            if not left or _stopping:
                raise
            time.sleep(RETRY_WAIT)


def _run_slot(jid, argv, out: Path, pre):
    if jid in _cancelled or _stopping:
        _final(jid, "interrupted" if _stopping else "cancelled")
        return
    log = out / "output.txt"
    start = time.time()
    status, code, err, job, p = "failed", None, None, None, None
    try:
        lim = limits()
        db.run("UPDATE jobs SET status='running', started=? WHERE id=?", start, jid)
        job = db.one("SELECT * FROM jobs WHERE id=?", jid)
        if pre:
            pre()  # last-moment re-validation (e.g. DNS re-resolution) right before exec
        if job and not _stopping and jid not in _cancelled:  # deleted with its project or cancelled during pre(): never start the tool
            for name in INPUTS.keys() & set(argv):
                (out / name).write_text(INPUTS[name])
            with open(log, "wb") as fh:
                p = subprocess.Popen(argv, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     cwd=out, start_new_session=True, env=_env())
                with _lock:  # registration and the shutdown flag share the lock: no process can slip past shutdown() or cancel()
                    _procs[jid] = p
                    stop = _stopping or jid in _cancelled
                if stop:
                    _kill(p)
                while p.poll() is None:
                    time.sleep(0.5)
                    if time.time() - start > lim["timeout_min"] * 60:
                        err = "timeout"
                        _kill(p)
                    elif log.stat().st_size > lim["max_output_mb"] * 1024 * 1024:
                        err = "output_limit"
                        _kill(p)
                code = p.returncode
        if _stopping:
            status = "interrupted"
        elif jid in _cancelled:
            status = "cancelled"
        elif err:
            status = "failed"
        else:
            status = "success" if code == 0 else "failed"
    except FileNotFoundError:
        err = "tool_not_installed"
    except Exception as e:  # the job row must always reach a final state
        err = f"{type(e).__name__}: {e}"
    finally:
        if p and p.poll() is None:
            _kill(p)
        with _lock:
            _procs.pop(jid, None)
    summary = None
    if not job:  # the row is gone or could not be read: the tool never started
        return _final(jid, status, code, err)
    # nuclei writes each result as it finds it: a run that was stopped still keeps them, and is always incomplete
    partial = job["tool"] == "nuclei" and (status == "cancelled" or err in ("timeout", "output_limit"))
    if job["tool"] in PARSERS and (partial or status in ("success", "failed") and err is None):
        try:
            summary = PARSERS[job["tool"]]({**job, "status": status, "exit_code": code}, out)
            if summary and summary.get("status_override"):
                status = summary.pop("status_override")
            if summary and summary.get("error"):  # exit code 0 is not enough: the tool could not check the target
                status, err = "failed", summary["error"]
        except Exception:
            if not partial:
                status, err = "failed", "parse_error: " + traceback.format_exc(limit=2)[-500:]
    try:
        if status != "success":
            findings.hold(job, (err or status).split(":")[0])
        elif (summary or {}).get("incomplete"):
            findings.hold(job, "incomplete")
    finally:  # recorded before the job reads as finished, but never in the way of its final state
        _final(jid, status, code, err, summary)


def _env():
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "USER", "TERM")
    return {k: os.environ[k] for k in keep if k in os.environ}


def _kill(p: subprocess.Popen):
    """Ends the whole group: a child may outlive the tool that started it and keep scanning."""
    try:
        os.killpg(p.pid, signal.SIGTERM)
        for _ in range(10):
            p.poll()  # collects the tool itself, so that only running children keep the group alive
            os.killpg(p.pid, 0)
            time.sleep(0.3)
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def shutdown():
    """Server is stopping: kill every running tool (process group) so nothing keeps scanning without control."""
    global _stopping
    with _lock:
        _stopping = True
        procs = list(_procs.values())
    killers = [threading.Thread(target=_kill, args=(p,), daemon=True) for p in procs]  # in parallel: ~3s worst case total
    for t in killers:
        t.start()
    for t in killers:
        t.join()
    for _ in range(50):  # let worker threads read the result of a tool that had finished, and record the final state
        with _lock:
            if not _procs and not _active:
                break
        time.sleep(0.1)
    db.run("UPDATE jobs SET status='interrupted', finished=? WHERE status IN ('queued','running')", time.time())


def cancel(jid: int) -> bool:
    _cancelled.add(jid)
    with _lock:
        p = _procs.get(jid)
    if p:
        threading.Thread(target=_kill, args=(p,), daemon=True).start()
        return True
    return bool(db.one("SELECT id FROM jobs WHERE id=? AND status='queued'", jid))


def tail(jid: int, offset: int = 0, limit: int = 64 * 1024):
    job = db.one("SELECT out_dir FROM jobs WHERE id=?", jid)
    if not job or not job["out_dir"]:
        return "", offset
    f = Path(job["out_dir"]) / "output.txt"
    if not f.exists():
        return "", offset
    with open(f, "rb") as fh:
        fh.seek(offset)
        data = fh.read(limit)
    return data.decode("utf-8", "replace"), offset + len(data)
