"""Job engine: argv-only execution (no shell), process-group kill on cancel/timeout,
output size cap, concurrency limit, full history in the jobs table."""
import json
import math
import os
import shlex
import signal
import sqlite3
import subprocess
import threading
import time
import traceback
from pathlib import Path

from . import db, findings, sysinfo

PARSERS = {}           # tool -> callable(job: dict, out_dir: Path) -> dict summary
_procs: dict[int, subprocess.Popen] = {}
_cancelled: set[int] = set()
_lock = threading.Lock()
_slots = threading.Condition()  # concurrency gate; the limit is re-read on every check so a saved setting applies at once
_active = 0
_stopping = False
INPUTS = {"resolvers.txt": "127.0.0.1:53\n"}  # small files a command names, written into the job folder before it starts
READ_TIME = 60  # seconds a job may always take to read its result, also when the tool has used up the time limit
OWN_FILES = {"capture.pcapng"}  # dumpcap ends by itself at 50 MB
TEXT, ITEMS, TOTAL = 4000, 1000, 1_000_000  # characters of one text, entries of one list and characters of a whole job summary
RETRY_WAIT, RETRIES = 5, 60  # a full disk refuses writes; the final state of a job is tried again for five minutes


def limits():
    return {"max_concurrent": db.get_setting("max_concurrent", 2),
            "timeout_min": db.get_setting("timeout_min", 30),
            "max_output_mb": db.get_setting("max_output_mb", 50)}


class Stopped(Exception):
    """Reading a result was cancelled or took too long."""


def memory_limit() -> int:
    """Bytes one job may use. The target decides how much a tool has to read and keep: half of the machine, and on a small one
    up to three quarters, because Nuclei alone needs about 1 GB with the official templates."""
    total = sysinfo.memory()["MemTotal"]
    return max(total // 2, min(total * 3 // 4, 2 << 30))


def _memory(pgid: int) -> int:
    """Memory in use by a tool and every process it started (they share the process group), with what was moved out to swap."""
    total = 0
    for d in os.scandir("/proc"):
        if d.name.isdigit():
            try:
                f = Path(d.path, "stat").read_text().rsplit(")", 1)[1].split()  # the name before it may hold spaces and brackets
                if int(f[2]) == pgid:
                    total += 1024 * sum(int(ln.split()[1]) for ln in Path(d.path, "status").read_text().splitlines() if ln.startswith(("VmRSS:", "VmSwap:")))
            except (OSError, IndexError):
                continue  # ended meanwhile
    return total


def _too_much(pgid: int) -> bool:
    """Has it passed the limit of one job, or is it a big part of a computer that has almost nothing left? Several jobs run at once."""
    used, m = _memory(pgid), sysinfo.memory()
    return used > memory_limit() or used > m["MemTotal"] // 8 and m["MemAvailable"] < m["MemTotal"] // 16


def first_to_go(pid: int):
    """When memory runs out faster than KSC looks, the kernel ends this process and its children, never the server."""
    try:
        Path(f"/proc/{pid}/oom_score_adj").write_text("900")
    except OSError:  # ended already, or a program with rights of its own (nmap): then only _too_much() watches it
        pass


def _over(pgid: int, out: Path, max_mb: int) -> str | None:
    """The limit a running tool has passed, if any."""
    if _too_much(pgid):
        return "memory_limit"
    size = 0
    for f in out.rglob("*"):
        try:
            size += 0 if f.name in OWN_FILES else f.lstat().st_size
        except FileNotFoundError:
            continue  # renamed or deleted by the tool meanwhile
    return "output_limit" if size > max_mb * 1024 * 1024 else None


def trim(summary, total=TOTAL, text=TEXT):
    """What a tool or an imported file reported, in a size that a page can show and without half characters. Lists lose their end;
    a row and the fields of a summary stay complete, because a page takes them apart. trimmed=True says so on the screen."""
    left, cut = total, False

    def walk(v, row=False):
        nonlocal left, cut
        if isinstance(v, str):
            most = min(text, max(left, 200))
            cut = cut or len(v) > most
            v = v[:most].encode("utf-8", "replace").decode()
            left -= len(v)
        elif isinstance(v, float) and not math.isfinite(v):  # a file may hold 1e999 or NaN. JSON has no such number, and no page could load the result again
            v = str(v)
        elif isinstance(v, (list, tuple, dict)):
            pairs, out = isinstance(v, dict), []
            for x in v.items() if pairs else v:
                if len(out) >= ITEMS or left <= 0 and (not (pairs or row) or len(out) >= 50):  # up to 50 fields is a row
                    cut = True
                    break
                out.append((walk(x[0]), walk(x[1])) if pairs else walk(x, not row))
                left -= 4
            return dict(out) if pairs else out
        return v
    out = walk(summary)
    return {**out, "trimmed": True} if cut and isinstance(out, dict) else out


def display(argv: list[str]) -> str:
    """The on-screen command is always derived from the exact argv that runs."""
    return shlex.join(argv)


def _born(pid: int) -> str:
    """What tells this process from a later one with the same number: when it started, and in which run of the machine."""
    start = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    return f"{pid} {start} {Path('/proc/sys/kernel/random/boot_id').read_text().strip()}"


def recover():
    """Jobs left running by a previous process cannot be resumed. Their tools would go on scanning: a server that was killed
    could not end them, so the next one does."""
    for note in (db.DATA_DIR / "jobs").glob("*.pid"):
        try:
            was = note.read_text()
            pid = int(was.split()[0])
            if _born(pid) == was and os.getpgid(pid) == pid:
                _end_group(pid)
        except (OSError, ValueError, IndexError):
            pass  # it ended by itself, or the machine was off
        note.unlink(missing_ok=True)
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
    status, code, err, job, p, note = "failed", None, None, None, None, None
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
                first_to_go(p.pid)
                note = db.DATA_DIR / "jobs" / f"{jid}.pid"
                try:
                    note.parent.mkdir(parents=True, exist_ok=True)
                    note.write_text(_born(p.pid))
                except (OSError, IndexError):
                    pass  # it has ended already, or the disk is full: only recover() needs it
                with _lock:  # registration and the shutdown flag share the lock: no process can slip past shutdown() or cancel()
                    _procs[jid] = p
                    stop = _stopping or jid in _cancelled
                if stop:
                    _kill(p)
                while p.poll() is None:
                    time.sleep(0.25)
                    if time.time() - start > lim["timeout_min"] * 60:
                        err = "timeout"
                        _kill(p)
                    elif over := _over(p.pid, out, lim["max_output_mb"]):
                        err = over
                        _kill(p, now=over == "memory_limit")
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
        if note:
            note.unlink(missing_ok=True)
        with _lock:
            _procs.pop(jid, None)
    summary = None
    if not job:  # the row is gone or could not be read: the tool never started
        return _final(jid, status, code, err)
    # nuclei writes each result as it finds it: a run that was stopped still keeps them, and is always incomplete
    partial = job["tool"] == "nuclei" and (status == "cancelled" or err in ("timeout", "output_limit", "memory_limit"))
    if job["tool"] in PARSERS and (partial or status in ("success", "failed") and err is None):
        until = max(start + lim["timeout_min"] * 60, time.time() + READ_TIME)

        def wanted():
            if jid in _cancelled and not partial:
                raise Stopped("cancelled")
            if time.time() > until:
                raise Stopped("timeout")
        try:
            db.before_write(wanted)
            summary = PARSERS[job["tool"]]({**job, "status": status, "exit_code": code}, out)
            if summary and summary.get("status_override"):
                status = summary.pop("status_override")
            if summary and summary.get("error"):  # exit code 0 is not enough: the tool could not check the target
                status, err = "failed", summary["error"]
        except Stopped as e:
            status, err = ("cancelled", None) if str(e) == "cancelled" else (status if partial else "failed", err or "timeout")
        except Exception:
            if not partial:
                status, err = "failed", "parse_error: " + traceback.format_exc(limit=2)[-500:]
        finally:
            db.before_write(None)
    if summary and job["tool"] != "nmap":  # Nmap's own list is compared with other scans, and its parser limits every text
        summary = trim(summary)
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


def _kill(p: subprocess.Popen, now=False):
    _end_group(p.pid, now, p.poll)  # poll collects the tool itself, so that only running children keep the group alive


def _end_group(pgid: int, now=False, poll=lambda: None):
    """Ends the whole group: a child may outlive the tool that started it and keep scanning. now: without time to finish."""
    try:
        os.killpg(pgid, signal.SIGTERM)
        for _ in range(0 if now else 10):
            poll()
            os.killpg(pgid, 0)
            time.sleep(0.3)
        os.killpg(pgid, signal.SIGKILL)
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
    return bool(db.one("SELECT id FROM jobs WHERE id=? AND status IN ('queued','running')", jid))  # running: its result is being read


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
