"""The commands the lessons show. scripts/academy_runs.py runs them; ksc/content/academy/runs.json holds what came out.

id, ch (lesson), cmd (shown and run) · kind: ok | fail (must fail) | answer (proof of a quiz answer) · exit, expect, absent (meaning)
server: lab (scripts/academy_lab.py) or a page of lesson 11 · setup: prepares files, not shown · pick: only these lines are kept
ns: a separate network made for this one command (firewall rules, two computers); the text is its preparation, not shown
real: what is run when the shown command needs a path of this machine · needs: programs that must be installed · varies: values change
"""
from pathlib import Path

LAB, SITE = "http://127.0.0.1:8099", "http://127.0.0.1:8098"


def pair(name, ch, path, weak, fixed, *, args="", weak_exit=0, **kw):
    """The same request to the weak and to the fixed half of the practice server."""
    return [{"id": f"{name}-{half}", "ch": ch, "server": "lab", "tools": ["curl"], "expect": [want],
             "cmd": f"curl -s {args} '{LAB}/{half}/{path}'".replace("  ", " "), **kw} for half, want in (("weak", weak), ("fixed", fixed))]


CSV = "printf 'id,name,balance\\n1,kim,500\\n2,lee,300\\n' > customers.csv\n"  # made up
SUM = "sha256sum customers.csv > customers.sha256\n"
KEY = "00112233445566778899aabbccddeeff"  # for the lesson only
LOGS = """for i in 1 2 3 4; do for n in 1 2; do echo "Dec 31 03:0$n:1$i web$i sshd[10$i]: Failed password for admin from 203.0.113.7 port 5$i$n ssh2"; done > web$i.log; done
echo "Dec 31 03:05:01 web2 sshd[109]: Failed password for lee from 198.51.100.4 port 5555 ssh2" >> web2.log"""  # made up; addresses are for documentation
LISTEN = """python3 -c "import socket,time
for a, p in (('0.0.0.0', 22), ('{a}', 3306)):
    s = socket.socket(); s.setsockopt(1, 2, 1); s.bind((a, p)); s.listen(); globals()[f's{{p}}'] = s
time.sleep(9)" & sleep 1"""
WEB = "python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 & sleep 1\n"
DROP = "nft 'add table inet t; add chain inet t in {{ type filter hook input priority 0; }}; add rule inet t in tcp dport {p} drop'\n"
CAPTURE = "dumpcap -q -i lo -a duration:3 -w web.pcapng >/dev/null 2>&1 & sleep 1; {do}; sleep 3\n"
TWO = """mount -t tmpfs none /run; ip netns add b; ip link add v0 type veth peer name v1; ip link set v1 netns b
ip addr add 192.0.2.1/24 dev v0; ip link set v0 up; ip -n b addr add 192.0.2.2/24 dev v1; ip -n b link set v1 up; ip -n b link set lo up; sleep 1
"""  # two computers in a network of their own; the addresses are for documentation
PEER_WEB = """ip netns exec b python3 -m http.server 8080 --bind 0.0.0.0 >/dev/null 2>&1 & sleep 1
ip netns exec b nft 'add table inet t; add chain inet t in { type filter hook input priority 0; }; add rule inet t in iifname v1 tcp dport 8080 drop'
"""
SSHD = "ssh-keygen -q -t ed25519 -N '' -f hostkey\n"
SIGN = """echo 'result: 0 critical' > report.txt; openssl genpkey -algorithm ed25519 -out priv.pem; openssl pkey -in priv.pem -pubout -out pub.pem
openssl pkeyutl -sign -inkey priv.pem -rawin -in report.txt -out report.sig
"""
CHAIN = """openssl req -x509 -newkey ed25519 -nodes -days 30 -subj '/CN=Lab Root CA' -keyout root.key -out root.crt
openssl req -newkey ed25519 -nodes -subj '/CN=localhost' -keyout server.key -out server.csr; openssl x509 -req -in server.csr -CA root.crt -CAkey root.key -days 20 -out server.crt
openssl req -x509 -newkey ed25519 -nodes -days 20 -subj '/CN=localhost' -keyout self.key -out self.crt
"""
CHAIN_TLS = "(" + CHAIN + ") >/dev/null 2>&1; openssl s_server -accept 127.0.0.1:8443 -cert server.crt -key server.key -quiet >/dev/null 2>&1 & sleep 1"
SCOPE = """cat > scope_check.py <<'EOF'
from ksc import db, scope
db.init()
pid = db.run("INSERT INTO projects(name,created) VALUES('lab',0)")
scope.add_entry(pid, "127.0.0.1")
for target in ("127.0.0.1", "192.0.2.10"):
    try:
        scope.check(pid, target)
        print(target, True)
    except scope.ScopeError as e:
        print(target, False, e)
EOF
"""
TRIVY = {"TRIVY_CACHE_DIR": str(Path.home() / ".cache" / "trivy")}


EXAMPLES = [
    # 01 --------------------------------------------------------------------------------------------------------
    {"id": "01-perm-open", "ch": 1, "tools": ["coreutils"], "setup": CSV + "chmod 644 customers.csv", "cmd": "stat -c '%A %n' customers.csv", "expect": ["^-rw-r--r--"]},
    {"id": "01-perm-closed", "ch": 1, "tools": ["coreutils"], "setup": CSV + "chmod 600 customers.csv", "cmd": "stat -c '%A %n' customers.csv", "expect": ["^-rw-------"]},
    {"id": "01-sum-ok", "ch": 1, "tools": ["coreutils"], "setup": CSV + SUM, "cmd": "sha256sum -c customers.sha256", "expect": ["customers.csv: OK"]},
    {"id": "01-sum-bad", "ch": 1, "kind": "fail", "exit": 1, "tools": ["coreutils"], "setup": CSV + SUM + "sed -i 's/500/900/' customers.csv", "cmd": "sha256sum -c customers.sha256",
     "expect": ["customers.csv: FAILED"]},
    {"id": "01-web-up", "ch": 1, "server": "fixed", "tools": ["curl"], "cmd": f"curl -sS -o /dev/null -w '%{{http_code}}\\n' {SITE}/", "expect": ["^200$"]},
    {"id": "01-web-down", "ch": 1, "kind": "fail", "exit": 7, "tools": ["curl"], "cmd": f"curl -sS -o /dev/null -w '%{{http_code}}\\n' {SITE}/", "expect": ["connect"]},
    # 02 --------------------------------------------------------------------------------------------------------
    {"id": "02-one-log", "ch": 2, "tools": ["grep"], "setup": LOGS, "cmd": "grep -c 'Failed password' web1.log", "expect": ["^2$"]},
    {"id": "02-all-logs", "ch": 2, "tools": ["grep", "coreutils"], "setup": LOGS,
     "cmd": "grep -h 'Failed password' *.log | grep -o 'from [0-9.]*' | sort | uniq -c", "expect": [r"^\s+8 from 203\.0\.113\.7$", r"^\s+1 from 198\.51\.100\.4$"]},
    # 03 --------------------------------------------------------------------------------------------------------
    {"id": "03-listen-local", "ch": 3, "ns": LISTEN.format(a="127.0.0.1"), "tools": ["iproute2"], "cmd": "ss -ltn", "expect": [r"127\.0\.0\.1:3306"], "absent": [r"0\.0\.0\.0:3306"]},
    {"id": "03-listen-all", "ch": 3, "ns": LISTEN.format(a="0.0.0.0"), "tools": ["iproute2"], "cmd": "ss -ltn", "expect": [r"0\.0\.0\.0:3306"]},
    {"id": "03-sshd-weak", "ch": 3, "needs": ["ssh-keygen"], "tools": ["openssh-server"], "setup": SSHD + "echo 'PasswordAuthentication yes' > sshd_config",
     "cmd": "/usr/sbin/sshd -T -f ./sshd_config -h ./hostkey | grep -i '^passwordauthentication'", "expect": ["(?i)^passwordauthentication yes"]},
    {"id": "03-sshd-fixed", "ch": 3, "needs": ["ssh-keygen"], "tools": ["openssh-server"], "setup": SSHD + "echo 'PasswordAuthentication no' > sshd_config",
     "cmd": "/usr/sbin/sshd -T -f ./sshd_config -h ./hostkey | grep -i '^passwordauthentication'", "expect": ["(?i)^passwordauthentication no"]},
    # 04 --------------------------------------------------------------------------------------------------------
    {"id": "04-handshake", "ch": 4, "ns": WEB + CAPTURE.format(do="curl -s http://127.0.0.1:8080/ >/dev/null"), "needs": ["dumpcap", "tshark"], "tools": ["tshark"], "varies": True,
     "cmd": "tshark -r web.pcapng 2>/dev/null -Y 'tcp.flags.syn==1 || tcp.seq==1 && tcp.len==0' -T fields -e ip.src -e tcp.srcport -e tcp.dstport -e tcp.flags.str | head -3",
     "expect": [r"8080\s+·+S·", r"·A··S·"]},
    {"id": "04-arp", "ch": 4, "ns": TWO + "ping -c1 -W2 192.0.2.2 >/dev/null", "tools": ["iproute2"], "varies": True, "cmd": "ip neigh", "expect": [r"192\.0\.2\.2 dev \S+ lladdr"]},
    {"id": "04-route", "ch": 4, "ns": TWO + "ip route add default via 192.0.2.2", "tools": ["iproute2"], "cmd": "ip route", "expect": ["^default via 192.0.2.2", "192.0.2.0/24 dev"]},
    {"id": "04-cidr", "ch": 4, "tools": ["python3"], "cmd": "python3 -c \"import ipaddress as i; [print(n, i.ip_network(n).num_addresses) for n in ('192.0.2.0/24','192.0.2.0/28','192.0.2.7/32')]\"",
     "expect": ["/24 256", "/28 16", "/32 1$"]},
    {"id": "04-fw-open", "ch": 4, "ns": WEB, "tools": ["nmap"], "varies": True, "cmd": "nmap -n -Pn -sT -p 8080 --reason 127.0.0.1", "expect": [r"8080/tcp open .*syn-ack"]},
    {"id": "04-fw-drop", "ch": 4, "ns": WEB + DROP.format(p=8080), "tools": ["nmap"], "varies": True, "cmd": "nmap -n -Pn -sT -p 8080 --reason 127.0.0.1", "expect": [r"8080/tcp filtered .*no-response"]},
    # 05 --------------------------------------------------------------------------------------------------------
    {"id": "05-nologin", "ch": 5, "server": "lab", "tools": ["curl"], "cmd": f"curl -s -w '%{{http_code}}\\n' '{LAB}/fixed/order?id=1'", "expect": ["log in first", "^401$"]},
    {"id": "05-own", "ch": 5, "server": "lab", "tools": ["curl"], "cmd": f"curl -s -w '%{{http_code}}\\n' -b sid=alice-session '{LAB}/fixed/order?id=1'", "expect": ["owner=alice", "^200$"]},
    {"id": "05-other", "ch": 5, "server": "lab", "tools": ["curl"], "cmd": f"curl -s -w '%{{http_code}}\\n' -b sid=alice-session '{LAB}/fixed/order?id=2'", "expect": ["no such order", "^404$"]},
    {"id": "05-dac-denied", "ch": 5, "kind": "fail", "exit": 1, "tools": ["coreutils"], "cmd": "cat /etc/shadow", "expect": ["Permission denied"]},
    # 06 --------------------------------------------------------------------------------------------------------
    {"id": "06-utf8", "ch": 6, "tools": ["xxd"], "cmd": "printf 'A가' | xxd", "expect": ["41ea b080"]},
    {"id": "06-b64", "ch": 6, "tools": ["coreutils"], "cmd": "printf 'hello' | base64", "expect": ["^aGVsbG8=$"]},
    {"id": "06-b64-back", "ch": 6, "kind": "answer", "tools": ["coreutils"], "cmd": "echo 'cGFzc3dvcmQxMjM=' | base64 -d", "expect": ["^password123$"]},
    {"id": "06-sha", "ch": 6, "tools": ["coreutils"], "cmd": "for w in 'hello' 'hello!'; do printf '%s' \"$w\" | sha256sum; done", "expect": ["^2cf24dba5fb0a30e", "^ce06092fb948d9ff"]},
    {"id": "06-sha3", "ch": 6, "tools": ["openssl"], "cmd": "printf 'hello' | openssl dgst -sha3-256", "expect": ["3338be694f50c5f3"]},
    {"id": "06-ecb", "ch": 6, "tools": ["openssl", "xxd"], "cmd": f"printf 'SAME BLOCK 16 B.SAME BLOCK 16 B.' | openssl enc -aes-128-ecb -nopad -K {KEY} | xxd -p -c 16", "expect": [r"^([0-9a-f]{32})\n\1$"]},
    {"id": "06-cbc", "ch": 6, "tools": ["openssl", "xxd"], "varies": True,
     "cmd": f"printf 'SAME BLOCK 16 B.SAME BLOCK 16 B.' | openssl enc -aes-128-cbc -nopad -K {KEY} -iv $(openssl rand -hex 16) | xxd -p -c 16", "expect": [r"^[0-9a-f]{32}\n[0-9a-f]{32}$"], "absent": [r"^([0-9a-f]{32})\n\1$"]},
    {"id": "06-hmac", "ch": 6, "tools": ["openssl"], "cmd": "for k in key-1 key-2; do printf 'amount=100' | openssl dgst -sha256 -hmac $k; done", "expect": ["= [0-9a-f]{64}"]},
    {"id": "06-sign-ok", "ch": 6, "tools": ["openssl"], "setup": SIGN, "cmd": "openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in report.txt -sigfile report.sig", "expect": ["Signature Verified Successfully"]},
    {"id": "06-sign-bad", "ch": 6, "kind": "fail", "exit": 1, "tools": ["openssl"], "setup": SIGN + "echo x >> report.txt",
     "cmd": "openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in report.txt -sigfile report.sig", "expect": ["Signature Verification Failure"]},
    {"id": "06-kdf", "ch": 6, "tools": ["openssl"], "cmd": "for s in 01 02; do openssl kdf -keylen 16 -kdfopt pass:hunter2 -kdfopt hexsalt:${s}00000000000000 -kdfopt n:131072 -kdfopt r:8 -kdfopt p:1 -kdfopt maxmem_bytes:200000000 SCRYPT; done",
     "expect": [r"^([0-9A-F:]{47})\n+(?!\1)[0-9A-F:]{47}$"]},
    {"id": "06-chain-ok", "ch": 6, "tools": ["openssl"], "setup": CHAIN, "cmd": "openssl verify -CAfile root.crt server.crt", "expect": ["^server.crt: OK$"]},
    {"id": "06-chain-bad", "ch": 6, "kind": "fail", "exit": 2, "tools": ["openssl"], "setup": CHAIN, "cmd": "openssl verify -CAfile root.crt self.crt", "expect": ["self-signed certificate"]},
    {"id": "06-pqc", "ch": 6, "ns": CHAIN_TLS, "tools": ["openssl"], "cmd": "openssl s_client -connect 127.0.0.1:8443 -CAfile root.crt < /dev/null 2>/dev/null | grep -E 'Negotiated|Protocol|Verification|Cipher is'",
     "expect": ["X25519MLKEM768", "Verification: OK", "TLSv1.3"]},
    # 07 --------------------------------------------------------------------------------------------------------
    {"id": "07-scope", "ch": 7, "tools": ["nmap"], "varies": True, "cmd": "nmap -sL -n 192.0.2.8/29 --exclude 192.0.2.10", "expect": [r"Nmap scan report for 192\.0\.2\.8", r"\(0 hosts up\)"], "absent": [r"for 192\.0\.2\.10$"]},
    {"id": "07-out", "ch": 7, "tools": ["python3"], "cmd": "python3 scope_check.py", "setup": SCOPE, "real": "$PY scope_check.py", "env": {"KSC_DATA": "./data"}, "expect": ["^127.0.0.1 True", "^192.0.2.10 False"]},
    # 08 --------------------------------------------------------------------------------------------------------
    {"id": "08-states", "ch": 8, "ns": WEB + DROP.format(p=3306), "tools": ["nmap"], "varies": True, "cmd": "nmap -n -Pn -sT -p 22,3306,8080 --reason 127.0.0.1",
     "expect": [r"22/tcp\s+closed .*conn-refused", r"3306/tcp filtered .*no-response", r"8080/tcp open .*syn-ack"]},
    {"id": "08-hosts", "ch": 8, "ns": TWO, "tools": ["nmap"], "varies": True, "cmd": "nmap -sn -n 192.0.2.0/29", "expect": [r"192\.0\.2\.2", r"\(2 hosts up\)"]},
    {"id": "08-inside", "ch": 8, "ns": TWO + PEER_WEB, "tools": ["nmap"], "varies": True, "cmd": "nmap -n -Pn -sT -p 8080 192.0.2.2", "real": "ip netns exec b nmap -n -Pn -sT -p 8080 192.0.2.2", "expect": [r"8080/tcp open"]},
    {"id": "08-outside", "ch": 8, "ns": TWO + PEER_WEB, "tools": ["nmap"], "varies": True, "cmd": "nmap -n -Pn -sT -p 8080 192.0.2.2", "expect": [r"8080/tcp filtered"]},
    # 09 --------------------------------------------------------------------------------------------------------
    {"id": "09-kb", "ch": 9, "tools": ["exploitdb"], "needs": ["searchsploit"], "cmd": "searchsploit --cve 2021-41773 --disable-colour", "expect": ["(?i)apache.*2\\.4\\.49"]},
    # 10 --------------------------------------------------------------------------------------------------------
    {"id": "10-sca", "ch": 10, "needs": ["trivy"], "tools": ["trivy"], "setup": "printf 'PyYAML==5.3.1\\n' > requirements.txt", "env": TRIVY, "varies": True, "timeout": 300,
     "cmd": "trivy fs --quiet --scanners vuln --offline-scan --skip-db-update --format json . | grep -E '\"(VulnerabilityID|PkgName|InstalledVersion|FixedVersion)\"'", "expect": ["CVE-2020-14343", "PyYAML"]},
    {"id": "10-sca-fixed", "ch": 10, "needs": ["trivy"], "tools": ["trivy"], "setup": "printf 'PyYAML==6.0.2\\n' > requirements.txt", "env": TRIVY, "varies": True, "timeout": 300,
     "cmd": "trivy fs --quiet --scanners vuln --offline-scan --skip-db-update --format json . | grep -cE '\"VulnerabilityID\"'", "exit": 1, "kind": "answer", "expect": ["^0$"]},
    {"id": "10-config", "ch": 10, "needs": ["trivy"], "tools": ["trivy"], "setup": "printf 'FROM debian:12\\nCOPY app /app\\nCMD [\"/app\"]\\n' > Dockerfile", "env": TRIVY, "varies": True, "timeout": 300,
     "cmd": "trivy config --quiet --skip-check-update --format json . | grep -E '\"(ID|Title|Severity)\"'", "expect": ["(?i)user"]},
    {"id": "10-sast", "ch": 10, "needs": ["bandit"], "tools": ["bandit"], "cmd": "bandit -r app/"},
    {"id": "10-secret", "ch": 10, "needs": ["gitleaks"], "tools": ["gitleaks"], "cmd": "gitleaks dir app/"},
    {"id": "10-malware", "ch": 10, "needs": ["clamscan"], "tools": ["clamav"], "cmd": "clamscan -r upload/"},
    # 11 --------------------------------------------------------------------------------------------------------
    {"id": "11-ksc", "ch": 11, "scenario": True, "tools": ["nmap", "curl", "sslscan", "nikto"], "needs": ["nmap", "curl", "sslscan", "nikto"], "varies": True,
     "steps": {"few_ports": {"job": "job.success"}, "open_port": {"job": "job.success"},
               "found": {"outcome": "cov.findings", "status": "fs.discovered"},
               "server_off": {"job": "job.failed", "outcome": "cov.failed", "status": "fs.resolved", "event": "ev.not_verified"},
               "other_scope": {"job": "job.success", "status": "fs.resolved", "event": "ev.not_detected", "why": "evr.scope_differs"},
               "service_broken": {"status": "fs.resolved"},
               "retested": {"job": "job.success", "status": "fs.reverified", "event": "ev.reverified"},
               "came_back": {"status": "fs.needs_review"},
               "tool_failed": {"job": "job.failed"}}},
    {"id": "11-banner", "ch": 11, "server": "listing", "tools": ["nmap"], "varies": True,
     "cmd": "nmap -sT -sV -n -p 8098 127.0.0.1", "expect": [r"8098/tcp open\s+http\s+Apache httpd 2\.4\.49"]},
    {"id": "11-off-curl", "ch": 11, "kind": "fail", "exit": 7, "tools": ["curl"], "cmd": f"curl -sS {SITE}/", "expect": ["Could ?n.t connect|Failed to connect"]},
    # 12 --------------------------------------------------------------------------------------------------------
    *pair("12-sqli", 12, "search", "unreleased-item", "^0 rows$", args="-G --data-urlencode \"name=x' OR '1'='1\""),
    *pair("12-xss", 12, "hello", "<script>alert", "&lt;script&gt;alert", args="-G --data-urlencode 'name=<script>alert(1)</script>'"),
    *pair("12-idor", 12, "order?id=2", "owner=bob item=medicine", "^no such order$", args="-b sid=alice-session"),
    *pair("12-path", 12, "file?name=../secret.txt", "db_password", "^not allowed$"),
    *pair("12-csrf", 12, "email", "email is now", "missing or wrong CSRF token", args="-b sid=alice-session -d email=other@example.com"),
    *pair("12-cookie", 12, "login", r"^Set-Cookie: sid=\S+; Path=/$", r"HttpOnly; Secure; SameSite=Strict$", args="-D - -o /dev/null", varies=True),
    *pair("12-error", 12, "divide?by=0", "ZeroDivisionError", "Reference: E-1001"),
    {"id": "12-headers", "ch": 12, "server": "listing", "tools": ["curl"], "varies": True, "cmd": f"curl -s -D - -o /dev/null {SITE}/",
     "expect": ["^HTTP/1.0 200", "^Server:"], "absent": ["Content-Security-Policy"]},
]
