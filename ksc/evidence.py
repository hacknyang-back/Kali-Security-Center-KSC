"""Evidence store (forensics, PCAP) + tools that analyse stored files: exiftool, tshark, dumpcap capture.

Intake hashes the file once, stores a read-only copy, and every analysis re-hashes it afterwards so a report can
show the original was never modified (chain-of-custody basics). Nothing here touches a remote system except
dumpcap, which only listens, and only for traffic to/from an in-scope IP.
"""
import collections
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

from starlette.concurrency import run_in_threadpool

from . import db, findings
from .nmap import OptionError

MAX_BYTES = 200 << 20
PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _file(args, path) -> str:
    try:
        return subprocess.run(["file", "-b", *args, str(path)], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def store(project_id, name, src: Path, source, actor) -> dict:
    """Move a file into the evidence store read-only and record its intake hash."""
    # "." / ".." would turn the destination into a directory (the evidence/<id> folder itself or the whole store)
    name = SAFE.sub("_", os.path.basename(name or "")).lstrip(".")[:120] or "evidence"
    with src.open("rb") as f:
        kind = "pcap" if f.read(4) in PCAP_MAGIC else "file"
    eid = db.run("INSERT INTO evidence(project_id,name,created,actor,source,sha256,size,magic,mime,kind) VALUES(?,?,?,?,?,?,?,?,?,?)", project_id, name,
                 time.time(), actor, source, sha256(src), src.stat().st_size, _file([], src), _file(["--mime-type"], src), kind)
    dest = db.DATA_DIR / "evidence" / str(eid) / name
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(src, 0o444)
        db.run("UPDATE evidence SET path=? WHERE id=?", str(dest), eid)
        os.replace(src, dest)  # last: nothing after it can fail and lose the file
    except Exception:
        db.run("DELETE FROM evidence WHERE id=?", eid)  # no file, no record
        raise
    db.audit(actor, "evidence_intake", f"#{eid} {name} ({source})")
    return db.one("SELECT * FROM evidence WHERE id=?", eid)


async def intake(project_id, upload, actor) -> dict:
    """Stream an UploadFile to disk with a size cap, then store()."""
    tmp = db.DATA_DIR / "evidence" / f".upload-{os.getpid()}-{time.time_ns()}"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    size = 0
    try:
        with open(tmp, "wb") as f:
            while chunk := await upload.read(1 << 20):
                size += len(chunk)
                if size > MAX_BYTES:
                    raise OptionError("too_large")
                f.write(chunk)
        return await run_in_threadpool(store, project_id, upload.filename, tmp, "upload", actor)  # hashing 200 MB takes a while
    finally:
        tmp.unlink(missing_ok=True)  # moved away by store(); a full disk must not stay full because of a half upload


def verify(ev) -> bool:
    """False also for a row an interrupted intake left without a path or hash."""
    return bool(ev["path"] and ev["sha256"]) and Path(ev["path"]).is_file() and sha256(Path(ev["path"])) == ev["sha256"]


def _ev(job):
    return db.one("SELECT * FROM evidence WHERE id=?", json.loads(job["options"] or "{}").get("evidence_id"))


# ------------------------------------------------------------------ exiftool (forensics)
META_MAX = 8 << 20  # metadata of one file; as objects it takes up to 20 times as much


class ExifTool:
    id, bin, learn = "exiftool", "exiftool", "tool-exiftool"

    def build(self, ev):
        return ["exiftool", "-json", "-G1", "-a", "-n", ev["path"]]

    def parse(self, job, out: Path):
        ev = _ev(job)
        if (out / "output.txt").stat().st_size > META_MAX:
            return {"error": "too_big: results"}
        txt = (out / "output.txt").read_text("utf-8", "replace")
        start = txt.find("[")
        meta = json.loads(txt[start:])[0] if start >= 0 else {}
        drop = ("SourceFile", "System:Directory", "ExifTool:ExifToolVersion", "System:FilePermissions")
        meta = {k: v for k, v in meta.items() if k not in drop}
        groups = collections.defaultdict(dict)
        for k, v in meta.items():
            g, _, name = k.partition(":")
            groups[g][name] = v if isinstance(v, (int, float)) else str(v)[:300]
        # what deserves attention when the file is shared: location, people, software, timestamps
        flags = [k for k in meta if re.search(r"GPS|Author|Creator|Artist|Owner|Serial|Software|Producer|LastModifiedBy|Company", k, re.I)]
        return {"evidence_id": ev["id"], "groups": groups, "privacy": flags, "integrity_ok": verify(ev)}


# ------------------------------------------------------------------ tshark (traffic)
PLAINTEXT = {"HTTP": "vuln-plain-http", "TELNET": "vuln-telnet", "FTP": "concept-plaintext", "POP": "concept-plaintext",
             "IMAP": "concept-plaintext", "SMTP": "concept-plaintext", "SNMP": "concept-plaintext", "LDAP": "concept-plaintext"}
FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "_ws.col.Protocol", "tcp.srcport", "tcp.dstport",
          "udp.srcport", "udp.dstport", "frame.len", "dns.qry.name", "http.host", "tls.handshake.extensions_server_name"]
MAX_PACKETS = 200000  # shortcut: per-packet lines are aggregated in Python; huge captures are cut at 200k packets


class TShark:
    id, bin, learn = "tshark", "tshark", "tool-tshark"

    def build(self, ev):
        argv = ["tshark", "-r", ev["path"], "-n", "-c", str(MAX_PACKETS), "-T", "fields", "-E", "separator=/t"]
        for f in FIELDS:
            argv += ["-e", f]
        return argv

    def parse(self, job, out: Path):
        ev = _ev(job)
        protos, convs, talkers, timeline = collections.Counter(), {}, collections.Counter(), collections.Counter()
        dns, hosts, sni = collections.Counter(), collections.Counter(), collections.Counter()
        plain = collections.defaultdict(set)
        n, t0, t1, total = 0, None, None, 0
        with open(out / "output.txt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                c = line.rstrip("\n").split("\t")
                if len(c) < len(FIELDS) or not re.match(r"^\d+\.\d+$", c[0]):
                    continue
                n += 1
                ts, size = float(c[0]), int(c[10] or 0)
                t0, t1, total = ts if t0 is None else t0, ts, total + size
                src, dst = c[1] or c[3], c[2] or c[4]
                proto = (c[5] or "?").split(",")[0]
                protos[proto] += 1
                sport, dport = c[6] or c[8], c[7] or c[9]
                key = tuple(sorted([(src, sport), (dst, dport)]))
                cv = convs.setdefault(key, [0, 0, ()])  # small: every packet can be a flow of its own
                cv[0] += 1
                cv[1] += size
                if proto not in cv[2]:
                    cv[2] += (proto,)
                talkers[src] += size
                timeline[int(ts) // 10 * 10] += 1
                for i, ctr in ((11, dns), (12, hosts), (13, sni)):
                    if c[i]:
                        ctr[c[i].split(",")[0]] += 1
                base = re.sub(r"v?\d.*$", "", proto.upper())
                if base in PLAINTEXT and src and dst:
                    plain[base].add((src, sport, dst, dport))
        seen = set()
        for proto, flows in plain.items():
            kb = PLAINTEXT[proto]
            ex = sorted(flows)[:5]
            evd = f"{proto} in {ev['name']} (sha256 {ev['sha256'][:16]}…)\n" + "\n".join(f"{a}:{b} → {c}:{d}" for a, b, c, d in ex)
            seen.add(findings.upsert(job["project_id"], job["id"], self.id, f"pcap:{ev['name']}", f"pcap{ev['id']}", None,
                                     f"pcap-plaintext-{proto.lower()}", f"Plaintext {proto} observed in capture", "medium" if proto != "TELNET" else "high",
                                     kb_id=kb, evidence=evd, confidence="confirmed",
                                     description=f"{len(flows)} {proto} flow(s) were readable without decryption."))
        top = [{"a": ":".join(a), "b": ":".join(b), "packets": p, "bytes": size, "protos": sorted(protos)}
               for (a, b), (p, size, protos) in sorted(convs.items(), key=lambda kv: -kv[1][1])[:25]]
        return {"evidence_id": ev["id"], "packets": n, "bytes": total, "truncated": n >= MAX_PACKETS,
                "duration": round((t1 - t0), 3) if n else 0, "start": t0,
                "protocols": protos.most_common(15), "conversations": top, "talkers": talkers.most_common(10),
                "timeline": sorted(timeline.items()), "dns": dns.most_common(20), "http_hosts": hosts.most_common(10),
                "tls_sni": sni.most_common(10), "plaintext": {k: len(v) for k, v in plain.items()},
                "findings": len(seen), "integrity_ok": verify(ev)}


# ------------------------------------------------------------------ dumpcap (live capture of in-scope traffic)
def interfaces() -> list[str]:
    try:
        out = subprocess.run(["dumpcap", "-D"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [m.group(1) for m in re.finditer(r"^\d+\.\s+(\S+)", out, re.M) if not m.group(1).startswith(("ciscodump", "dpauxmon", "randpkt", "sdjournal", "sshdump", "udpdump", "wifidump", "etwdump"))]


class Capture:
    id, bin, want, learn = "dumpcap", "dumpcap", "host", "tool-tshark"

    @property
    def OPTIONS(self):  # interface choices come from dumpcap itself, so only real interfaces can be selected
        ifs = interfaces() or ["any"]
        return [{"name": "iface", "kind": "select", "choices": ifs, "default": "any" if "any" in ifs else ifs[0]},
                {"name": "duration", "kind": "select", "choices": ["10", "30", "60"], "default": "30"}]

    def build(self, t, o):
        iface = o["iface"]
        if not t.ips:  # a network: the filter below is for one host
            raise OptionError("single_host")
        ip = t.ips[0]
        filt = f"host {ip}"  # only traffic to/from the verified in-scope IP
        argv = ["dumpcap", "-i", iface, "-f", filt, "-a", f"duration:{o['duration']}", "-a", "filesize:51200", "-q", "-w", "capture.pcapng"]
        ex = [("-i " + iface, "dumpcap.i"), (f'-f "{filt}"', "dumpcap.f"), (f"-a duration:{o['duration']}", "dumpcap.dur"),
              ("-a filesize:51200", "dumpcap.size"), ("-w capture.pcapng", "dumpcap.w")]
        return argv, ex

    def parse(self, job, out: Path):
        pcap = out / "capture.pcapng"
        if not pcap.exists() or pcap.stat().st_size == 0:
            return {"error": "no_capture"}
        tmp = out / ".capture.move"
        os.replace(pcap, tmp)
        ev = store(job["project_id"], f"capture-{job['id']}.pcapng", tmp, f"dumpcap job #{job['id']}", "ksc")
        from . import runner  # local import: runner imports parsers at app start
        jid = runner.submit(job["project_id"], "tshark", "analyse", ev["name"], TSHARK.build(ev), {"evidence_id": ev["id"]})
        return {"evidence_id": ev["id"], "analysis_job": jid, "size": ev["size"]}


EXIFTOOL, TSHARK, CAPTURE = ExifTool(), TShark(), Capture()
