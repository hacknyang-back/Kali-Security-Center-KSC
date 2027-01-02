"""Repeat the evidence-to-report workflow in Chromium using synthetic job data.

Run from the repository root with Selenium and system Chromium/ChromeDriver.
Use a loopback-only network namespace. SCOUT_DURATION is the minimum number
of seconds across the active repetitions and SCOUT_CYCLES defaults to 100.
The script starts and stops its own KSC process and prints JSON measurements.
"""
import base64
import contextlib
import json
import os
import re
import secrets
import signal
import sqlite3
import statistics
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support.expected_conditions import staleness_of

port = int(os.environ.get("SCOUT_PORT", "18771"))
url = f"http://127.0.0.1:{port}"
duration = int(os.environ.get("SCOUT_DURATION", "0"))
min_cycles = int(os.environ.get("SCOUT_CYCLES", "100"))


def child_pids(pid):
    # ChromeDriver can launch Chromium from a worker thread.
    found = set()
    for task in Path(f"/proc/{pid}/task").glob("*"):
        try:
            found.update((task / "children").read_text().split())
        except FileNotFoundError:
            continue
    return sorted(found)


def interrupted(_number, _frame):
    raise KeyboardInterrupt


signal.signal(signal.SIGTERM, interrupted)

with tempfile.TemporaryDirectory(prefix="scout-repeat-") as folder, contextlib.ExitStack() as stack:
    root = Path(folder)
    config = {**os.environ, "KSC_DATA": str(root), "KSC_BIND": "127.0.0.1", "KSC_PORT": str(port)}
    with (root / "server.log").open("w+") as log:
        app = subprocess.Popen(["./run.sh"], stdout=log, stderr=log, env=config)
        def stop():
            subprocess.run(["./run.sh","--stop"], env=config, check=True, capture_output=True, timeout=12)
            app.wait(timeout=12)
        stack.callback(stop)
        for _ in range(200):
            time.sleep(.05)
            try:
                urlopen(url + "/login", timeout=.2).close()
                break
            except OSError:
                if app.poll() is not None:
                    raise RuntimeError("start")
        log.seek(0)
        first = re.search(r"Login: admin / (\S+)", log.read())[1]
    db_path = root / "ksc.db"
    with sqlite3.connect(db_path) as db:
        pid = db.execute("INSERT INTO projects(name,created) VALUES('Classroom asset A',0)").lastrowid
        for index in range(2):
            # Offline synthetic job records for comparison. These do not assert real scans.
            db.execute("""INSERT INTO jobs(project_id, tool, action, target, argv, options, status,
                          created, started, finished, summary, exit_code)
                          VALUES(?,'webcheck','url','http://127.0.0.1:18111/','[]','{}','success',
                          ?,?,?,'{"findings":0,"status_code":200}',0)""", (pid, index, index, index))
    options = webdriver.ChromeOptions()
    options.binary_location = "/usr/bin/chromium"
    options.add_argument("--headless=new")
    options.add_argument("--disable-background-networking")
    options.add_argument("--window-size=1366,768")
    options.add_argument("--renderer-process-limit=2")
    options.add_argument("--disable-extensions")
    options.add_argument("--disk-cache-size=16777216")
    options.set_capability("goog:loggingPrefs", {"browser":"ALL"})
    driver = webdriver.Chrome(service=Service("/usr/bin/chromedriver"), options=options)
    stack.callback(driver.quit)
    find = lambda css: driver.find_element(By.CSS_SELECTOR, css)
    driver.get(url + "/login")
    find("#p").send_keys(first)
    find("form button.primary").click()
    password = secrets.token_urlsafe(20)
    for field, value in (("#c", first), ("#n", password), ("#f", password)):
        find(field).send_keys(value)
    find("form[action='/account/password'] button").click()
    WebDriverWait(driver, 12).until(lambda d: "ok=1" in d.current_url)

    def save(values):
        form = find("#workshop form")
        driver.execute_script("""const fields = arguments[0].elements;
            for (const [name, value] of Object.entries(arguments[1])) fields[name].value=value;
            arguments[0].requestSubmit();""", form, values)
        wait = WebDriverWait(driver, 12)
        wait.until(staleness_of(form))
        wait.until(lambda d: "#workshop" in d.current_url and
                   d.execute_script("return !!document.querySelector('#workshop [role=status]')"))

    def sample():
        proc = Path("/proc") / str(app.pid)
        s = (proc/"status").read_text()
        wal = db_path.with_name(db_path.name + "-wal")
        pids = child_pids(driver.service.process.pid)
        browser_rss = 0
        # ChromeDriver owns the browser, which in turn owns its renderers.
        for pid in pids:
            child = Path(f"/proc/{pid}")
            try:
                status = (child / "status").read_text()
                match = re.search(r"VmRSS:\s+(\d+)", status)
                if match:
                    browser_rss += int(match[1])
                pids.extend(child_pids(pid))
            except FileNotFoundError:
                continue
        available = int(re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text())[1])
        cpu = (proc/"stat").read_text().split()
        return {"available_kib": available, "cpu_s": round(sum(map(int, cpu[13:15])) / os.sysconf("SC_CLK_TCK"), 2),
                "rss_kib": int(re.search(r"VmRSS:\s+(\d+)", s)[1]),
                "browser_rss_kib": browser_rss, "fds": len(list((proc/"fd").iterdir())),
                "db_bytes": db_path.stat().st_size + (wal.stat().st_size if wal.exists() else 0)}

    started = time.monotonic()
    cycles = 0
    timings = []
    latencies = []
    first_resources = sample()
    verdicts = ("not_reproduced", "held", "different", "missing", "persists", "new")
    while cycles < min_cycles or time.monotonic()-started < duration:
        begin = time.monotonic()
        name = f"Classroom asset A observation {cycles}"
        notes = {"prediction":name,"evidence_one":"normal response","evidence_two":"dated fixture output",
                 "alternative":"shorter run","next_check":"confirm same scope"}
        driver.get(url + "/jobs/2?compare=1")
        assert len(driver.find_elements(By.CSS_SELECTOR, "#compare .split section")) == 2
        find("a[href*='/academy/ch11?job=2']").click()
        case = cycles % len(verdicts)
        find(f".work-cases a[href^='?case={case+1}&']").click()
        assert find("#workshop a[href='/jobs/2?compare=1']")
        save({**notes, "verdict":verdicts[case]})
        find("#workshop a[href='/jobs/2?compare=1']").click()
        assert "compare=1" in driver.current_url
        if duration:
            lesson = cycles % 19 + 1
            driver.get(url + f"/academy/ch{lesson:02}")
            assert find("h1").text and find("#workshop textarea")
        driver.get(url + "/academy/ch19")
        save({**notes, "scope":"A only, other assets omitted"})
        find("a[href='/academy/ch19/student/print']").click()
        assert name in find("main").text
        if cycles in (0, 99):
            data = driver.execute_cdp_cmd("Page.printToPDF", {"preferCSSPageSize":True})["data"]
            assert base64.b64decode(data).startswith(b"%PDF-")
        cycles += 1
        elapsed = time.monotonic()-started
        latencies.append(round(1000*(time.monotonic()-begin)))
        timings.append(elapsed)
        if cycles % 10 == 0:
            metrics = {"cycle":cycles,"elapsed_s":round(elapsed,2), **sample()}
            metrics["last10_ms"] = latencies[-10:]
            if metrics["available_kib"] < 145 * 1024:
                raise RuntimeError("Low memory, ending the classroom check safely")
            print(json.dumps(metrics), flush=True)
        if duration:
            time.sleep(1)
    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM academy_work").fetchone()[0] == min(cycles, len(verdicts)) + 1
        assert db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 2
    errors = [e for e in driver.get_log("browser") if e["level"] == "SEVERE"]
    assert not errors, errors
    def window(start, end):
        times = sorted(ms for t, ms in zip(timings, latencies) if start <= t <= end)
        if not times:
            return None
        return {"n": len(times), "median_ms": statistics.median(times),
                "p95_ms": times[(95 * len(times) - 1) // 100], "max_ms": max(times)}

    p95 = sorted(latencies)[int(len(latencies)*.95+.999)-1]
    print(json.dumps({"cycles":cycles,"elapsed_s":round(time.monotonic()-started,2),"first":first_resources,
                      "last":sample(),"median_ms":statistics.median(latencies),"p95_ms":p95,"max_ms":max(latencies),
                      "first600":window(0, 600),"last600":window(elapsed - 600, elapsed),
                      "first10_ms":latencies[:10],"last10_ms":latencies[-10:],"browser_errors":0}, sort_keys=True),flush=True)
print("KSC shut down cleanly.", flush=True)
