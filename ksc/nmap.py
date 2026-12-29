"""Nmap: allow-listed option builder (same argv for display and exec) + XML parser."""
import ipaddress
import json
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from . import db, tools

COMMON_PORTS = "21,22,23,25,53,80,110,135,139,143,443,445,1433,3306,3389,5432,5900,6379,8080,8443"
DEFAULTS = {"scan": "sT", "ports": "top1000", "sV": True, "sC": False, "O": False, "Pn": False, "timing": "T3"}
CHOICES = {"scan": ("sT", "sS", "sn"), "ports": ("top100", "top1000", "common", "all"), "timing": ("T2", "T3")}


PORTS, PORTS_ALL = 1000, 20_000  # ports kept of one host and of one scan. A host can answer on all 65,535: nobody reads those rows, and every screen would show them


class OptionError(ValueError):
    pass


id, bin, want, learn = "nmap", "nmap", "host", "tool-nmap"


def normalize(opts: dict) -> dict:
    o = dict(DEFAULTS)
    for k, v in (opts or {}).items():
        if k in CHOICES:
            if v not in CHOICES[k]:
                raise OptionError(k)
            o[k] = v
        elif k in ("sV", "sC", "O", "Pn"):
            o[k] = v in (True, "true", "1", "on", 1)
    return o


def build(target, opts: dict):
    """-> (argv, explanations[(token, key)]). target is a scope.Target (already validated)."""
    o = normalize(opts)
    raw = tools.nmap_raw_capable()
    if (o["scan"] == "sS" or o["O"]) and not raw:
        raise OptionError("needs_raw")
    argv, ex = ["nmap"], []

    def add(tokens, key):
        argv.extend(tokens)
        ex.append((" ".join(tokens), key))

    add([f"-{o['scan']}"], f"nmap.{o['scan']}")
    add([f"-{o['timing']}"], "nmap.timing")
    if o["scan"] == "sn":  # host discovery only: port/version/script/OS options do not apply
        o.update(sV=False, sC=False, O=False, Pn=False, ports="none")
    elif o["ports"] == "top100":
        add(["-F"], "nmap.F")
    elif o["ports"] == "common":
        add(["-p", COMMON_PORTS], "nmap.common")
    elif o["ports"] == "all":
        add(["-p-"], "nmap.all")
    elif o["ports"] == "top1000":
        ex.append(("(default)", "nmap.top1000"))
    if o["sV"]:
        add(["-sV"], "nmap.sV")
    if o["sC"]:
        add(["-sC"], "nmap.sC")
    if o["sV"] or o["sC"]:  # both run scripts, and those follow a redirect to any host of the target's domain: without a name there is no domain
        add(["-n"], "nmap.n")
    if o["O"]:
        add(["-O"], "nmap.O")
    if o["Pn"]:
        add(["-Pn"], "nmap.Pn")
    add(["--reason"], "nmap.reason")
    add(["--stats-every", "10s"], "nmap.stats")
    add(["-oX", "nmap.xml"], "nmap.oX")
    if ":" in target.value:  # without it nmap scans nothing and still exits with 0
        add(["-6"], "nmap.v6")
    if target.excludes:
        add(["--exclude", ",".join(target.excludes)], "nmap.exclude")
    add([target.value], "nmap.target")
    return argv, ex, o


def _each(path: Path, tag: str):
    """One element after the other: the whole file as objects takes about ten times its size, and the hosts decide its size."""
    root = None
    for ev, e in ET.iterparse(path, ("start", "end")):
        if root is None:
            root = e
        elif ev == "end" and e.tag in ("host", "scaninfo"):
            if e.tag == tag:
                yield e
            root.clear()


def _silent(h) -> dict:
    """{proto: ports} that Nmap only counts and that gave no answer (filtered). None instead of ports: an older Nmap that does not name them."""
    out = {}
    for x in h.findall("ports/extraports"):
        if "filtered" in (x.get("state") or ""):
            for r in x.findall("extrareasons") or [x]:
                out[r.get("proto") or ""] = _ports(r.get("ports")) if r.get("ports") else None
    return out


def _ports(spec) -> set:
    out = set()
    for part in filter(None, (spec or "").split(",")):
        a, _, b = part.partition("-")
        out.update(range(int(a), int(b or a) + 1))
    return out


def parse_xml(path: Path) -> list[dict]:
    """Hosts that are up. `ports` holds at most PORTS of a host, open_total says how many were open and `also` which ones were left out."""
    hosts, left = [], PORTS_ALL
    for h in _each(path, "host"):
        st = h.find("status")
        if st is None or st.get("state") != "up":
            continue
        ip = mac = vendor = ""
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr"), a.get("vendor", "")
        hn = h.find("hostnames/hostname")
        osm = h.find("os/osmatch")
        osc = osm.find("osclass") if osm is not None else None
        ports = []
        also, open_total = [], 0
        for p in h.findall("ports/port"):
            s = p.find("state")
            open_total += s is not None and s.get("state") == "open"
            if len(ports) >= min(PORTS, left):
                also.append((int(p.get("portid")), p.get("protocol")))
                continue
            svc = p.find("service")
            ports.append({
                "port": int(p.get("portid")), "proto": p.get("protocol"),
                "state": s.get("state") if s is not None else "",
                "reason": s.get("reason", "") if s is not None else "",
                "name": svc.get("name", "") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": " ".join(filter(None, [svc.get("version", ""), svc.get("extrainfo", "")])) if svc is not None else "",
                "method": svc.get("method", "") if svc is not None else "",
                "scripts": [{"id": sc.get("id"), "output": (sc.get("output") or "")[:2000]} for sc in p.findall("script")],
            })
        left -= len(ports)
        hosts.append({"ip": ip, "open_total": open_total, "also": also, "silent": _silent(h), "mac": mac, "vendor": vendor,
                      "hostname": hn.get("name") if hn is not None else "",
                      "os": f"{osm.get('name')} ({osm.get('accuracy')}%)" if osm is not None else "",
                      "device_type": osc.get("type", "") if osc is not None else "",
                      "ports": ports})
    return hosts


def scanned_ports(path: Path) -> dict:
    """{proto: set(ports)} this scan probed, from <scaninfo services="1-5,22,...">."""
    out = {}
    for si in _each(path, "scaninfo"):
        out.setdefault(si.get("protocol", "tcp"), set()).update(_ports(si.get("services")))
    return out


def store(project_id: int, job_id: int, hosts: list[dict], scanned: dict | None = None):
    now = time.time()
    for h in hosts:
        with db.tx():
            a = db.one("SELECT id FROM assets WHERE project_id=? AND ip=?", project_id, h["ip"])
            if a:
                aid = a["id"]
                db.run("""UPDATE assets SET mac=COALESCE(NULLIF(?,''),mac), vendor=COALESCE(NULLIF(?,''),vendor),
                          hostname=COALESCE(NULLIF(?,''),hostname), os=COALESCE(NULLIF(?,''),os),
                          device_type=COALESCE(NULLIF(?,''),device_type), last_seen=?, last_job_id=? WHERE id=?""",
                       h["mac"], h["vendor"], h["hostname"], h["os"], h["device_type"], now, job_id, aid)
            else:
                aid = db.run("""INSERT INTO assets(project_id,ip,mac,vendor,hostname,os,device_type,first_seen,last_seen,last_job_id)
                                VALUES(?,?,?,?,?,?,?,?,?,?)""", project_id, h["ip"], h["mac"], h["vendor"],
                             h["hostname"], h["os"], h["device_type"], now, now, job_id)
            for p in h["ports"]:
                if p["state"] == "closed":  # only record a closure for a service we already knew (verification)
                    db.run("UPDATE services SET state='closed', last_seen=?, last_job_id=? WHERE asset_id=? AND port=? AND proto=?",
                           now, job_id, aid, p["port"], p["proto"])
                    continue
                db.run("""INSERT INTO services(asset_id,port,proto,state,name,product,version,first_seen,last_seen,last_job_id)
                          VALUES(?,?,?,?,?,?,?,?,?,?)
                          ON CONFLICT(asset_id,port,proto) DO UPDATE SET state=excluded.state,
                          name=COALESCE(NULLIF(excluded.name,''),name), product=COALESCE(NULLIF(excluded.product,''),product),
                          version=COALESCE(NULLIF(excluded.version,''),version), last_seen=excluded.last_seen,
                          last_job_id=excluded.last_job_id""",
                       aid, p["port"], p["proto"], p["state"], p["name"], p["product"], p["version"], now, now, job_id)
            # ports this scan probed but summarized as <extraports> (closed/filtered) are no longer open
            reported = {(p["port"], p["proto"]) for p in h["ports"]} | set(h.get("also", ()))
            for s in db.q("SELECT id, port, proto FROM services WHERE asset_id=? AND state='open'", aid):
                if s["port"] in (scanned or {}).get(s["proto"], ()) and (s["port"], s["proto"]) not in reported:
                    quiet = h.get("silent") or {}
                    named = quiet.get(s["proto"], quiet.get(""))
                    state = "filtered" if quiet and (named is None or s["port"] in named) else "closed"  # no answer is not "nothing listens there"
                    db.run("UPDATE services SET state=?, last_seen=?, last_job_id=? WHERE id=?", state, now, job_id, s["id"])


def parse_job(job: dict, out: Path) -> dict:
    x = out / "nmap.xml"
    if not x.exists() or x.stat().st_size == 0:
        return {"hosts": [], "note": "no_xml"}
    try:
        hosts = parse_xml(x)
    except ET.ParseError:  # interrupted scans leave truncated XML
        return {"hosts": [], "note": "xml_incomplete"}
    store(job["project_id"], job["id"], hosts, scanned_ports(x))
    return {"hosts": [{"ip": h["ip"], "hostname": h["hostname"],
                       "ports": [f"{p['port']}/{p['proto']}" for p in h["ports"] if p["state"] == "open"]} for h in hosts],
            "host_count": len(hosts),
            "open_ports": sum(h["open_total"] for h in hosts)}


def unseen(a: dict):
    """The newest finished scan that looked at this known host and got no answer, or None. nmap leaves such hosts out of its result."""
    try:
        ip = ipaddress.ip_address(a["ip"])
    except ValueError:  # an unreadable address an earlier version stored
        return None
    for j in db.q("SELECT id, argv, summary, finished FROM jobs WHERE project_id=? AND tool='nmap' AND status='success' AND finished>? ORDER BY id DESC",
                  a["project_id"], a["last_seen"]):
        argv, s = json.loads(j["argv"]), json.loads(j["summary"] or "{}")
        try:
            skipped = argv[argv.index("--exclude") + 1].split(",") if "--exclude" in argv else []
            looked = ip in ipaddress.ip_network(argv[-1], strict=False) and not any(ip in ipaddress.ip_network(n) for n in skipped)
        except (ValueError, IndexError):
            continue
        if looked and not s.get("note") and "hosts" in s:
            return None if any(h["ip"] == a["ip"] for h in s["hosts"]) else j
    return None


def diff(a: dict, b: dict) -> list[dict]:
    """Compare two job summaries: per host, ports opened/closed since the older scan."""
    old = {h["ip"]: set(h["ports"]) for h in (a or {}).get("hosts", [])}
    new = {h["ip"]: set(h["ports"]) for h in (b or {}).get("hosts", [])}
    out = []
    for ip in sorted(old.keys() | new.keys()):
        o, n = old.get(ip, set()), new.get(ip, set())
        out.append({"ip": ip, "added": sorted(n - o), "removed": sorted(o - n), "same": sorted(o & n),
                    "host": "new" if ip not in old else "gone" if ip not in new else "both"})
    return out
