import ipaddress
import json
import time
from types import SimpleNamespace

import pytest

from conftest import use_project
from ksc import db, launch, runner, scope, tools
from ksc.scope import ScopeError


@pytest.fixture
def pid(project):
    scope.add_entry(project, "192.168.56.0/24")
    scope.add_entry(project, "192.168.56.99", exclude=True)
    scope.add_entry(project, "127.0.0.1")
    scope.add_entry(project, "localhost")
    return project


def test_empty_scope_denies(project):
    with pytest.raises(ScopeError, match="empty_scope"):
        scope.check(project, "127.0.0.1")


@pytest.mark.parametrize("ok", ["192.168.56.10", "192.168.56.0/28", "127.0.0.1", "localhost"])
def test_in_scope(pid, ok):
    assert scope.check(pid, ok)


@pytest.mark.parametrize("bad,reason", [
    ("10.0.0.1", "out_of_scope"), ("192.168.57.1", "out_of_scope"), ("192.168.0.0/16", "too_large"),
    ("192.168.56.0/23", "out_of_scope"), ("192.168.55.0/24", "out_of_scope"), ("192.168.56.99", "excluded"),
    ("::ffff:10.0.0.1", "out_of_scope"), ("::2", "out_of_scope"), ("fe80::1%eth0", "invalid"),
    ("example.com", "host_not_registered"), ("127.0.0.1;id", "invalid"), ("127.0.0.1 -oN /tmp/x", "invalid"),
    ("-iL/etc/passwd", "invalid"), ("$(id)", "invalid"), ("`id`", "invalid"), ("127.1", "invalid"),
    ("0x7f000001", "host_not_registered"), ("", "invalid"), ("a" * 400, "invalid"),
])
def test_out_of_scope_rejected(pid, bad, reason):
    with pytest.raises(ScopeError, match=reason):
        scope.check(pid, bad)


def test_ipv4_mapped_ipv6_is_normalized(pid):
    assert scope.check(pid, "::ffff:192.168.56.10").value == "192.168.56.10"


def test_cidr_overlapping_exclusion_is_passed_on(pid):
    assert scope.check(pid, "192.168.56.96/29").excludes == ["192.168.56.99/32"]


def test_hostname_resolves_to_verified_ip(pid):
    t = scope.check(pid, "localhost")
    assert t.value == "127.0.0.1" and t.kind == "ip"


@pytest.mark.parametrize("bad,reason", [
    ("http://10.0.0.1/", "out_of_scope"), ("ftp://127.0.0.1/", "invalid_url"), ("http://user:pw@127.0.0.1/", "invalid_url"),
    ("http://127.0.0.1/<script>", "invalid_url"), ("http://127.0.0.1/a b", "invalid"), ("http://evil.example/", "host_not_registered"),
])
def test_url_rejected(pid, bad, reason):
    with pytest.raises(ScopeError, match=reason):
        scope.check(pid, bad, want="url")


def test_url_ok(pid):
    t = scope.check(pid, "http://localhost:8080/app?x=1", want="url")
    assert "127.0.0.1" in t.ips and t.port == 8080 and t.value == "http://localhost:8080/app?x=1"


def test_public_range_needs_ack(project):
    with pytest.raises(ScopeError, match="public_ack_required"):
        scope.add_entry(project, "8.8.8.8")
    assert scope.add_entry(project, "8.8.8.8", public_ack=True)


@pytest.mark.parametrize("bad", ["0.0.0.0/0", "10.0.0.0/7", "not a host", "a;b", "http://x/../<>"])
def test_bad_scope_entries(project, bad):
    with pytest.raises(ScopeError):
        scope.add_entry(project, bad, public_ack=True)


# ---------------------------------------------------------------- an excluded device really is excluded
@pytest.fixture
def names(monkeypatch):
    """Name lookups answered from a dict (nothing leaves the test); a missing name does not resolve."""
    known = {}

    def resolve(host):
        if host not in known:
            raise ScopeError("resolve_failed")
        return [ipaddress.ip_address(known[host])]
    monkeypatch.setattr(scope, "resolve", resolve)
    return known


@pytest.fixture
def lab(project):
    scope.add_entry(project, "192.168.56.0/24")
    return project


def _blind(pid, value="old.lab.test"):
    """An exclusion saved by an earlier version while its name did not resolve: no address behind it."""
    return db.run("INSERT INTO scope(project_id,kind,value,exclude,pinned,note,created) VALUES(?,'host',?,1,'[]','',0)", pid, value)


@pytest.mark.parametrize("value", ["db.lab.test", "http://db.lab.test:8080"])
def test_exclusion_that_does_not_resolve_is_refused(lab, names, value):
    with pytest.raises(ScopeError, match="exclude_unresolved"):
        scope.add_entry(lab, value, exclude=True)
    assert not db.one("SELECT 1 FROM scope WHERE project_id=? AND exclude=1", lab)


def test_moved_exclusion_covers_the_old_and_the_new_address(lab, names):
    names["db.lab.test"] = "192.168.56.5"
    scope.add_entry(lab, "db.lab.test", exclude=True)
    names["db.lab.test"] = "192.168.56.6"
    assert scope.check(lab, "192.168.56.0/28").excludes == ["192.168.56.5/32", "192.168.56.6/32"]
    for target, want in (("192.168.56.5", "host"), ("192.168.56.6", "host"), ("http://192.168.56.6/", "url")):
        with pytest.raises(ScopeError, match="excluded"):
            scope.check(lab, target, want=want)
    del names["db.lab.test"]  # no answer now: both addresses still apply
    assert scope.check(lab, "192.168.56.0/28").excludes == ["192.168.56.5/32", "192.168.56.6/32"]


def test_a_slow_lookup_falls_back_to_the_stored_address(lab, names, monkeypatch):
    names.update({"a.lab.test": "192.168.56.5", "b.lab.test": "192.168.56.6"})
    for n in list(names):
        scope.add_entry(lab, n, exclude=True)
    monkeypatch.setattr(scope, "LOOKUP_WAIT", 0.2)
    monkeypatch.setattr(scope, "resolve", lambda host: time.sleep(1.5) or [])
    t = time.time()
    assert scope.check(lab, "192.168.56.0/28").excludes == ["192.168.56.5/32", "192.168.56.6/32"]
    assert time.time() - t < 1  # one deadline for all names together


def test_exclusion_without_an_address_stops_network_scans_and_is_shown(lab, names, client):
    _blind(lab)
    with pytest.raises(ScopeError, match="exclusion_blind"):
        scope.check(lab, "192.168.56.0/28")
    assert scope.check(lab, "192.168.56.9").value == "192.168.56.9"
    names["old.lab.test"] = "192.168.56.9"
    with pytest.raises(ScopeError, match="excluded"):
        scope.check(lab, "192.168.56.9")
    for lang, text in (("ko", "제외되지 않고 있음"), ("en", "Not being excluded")):
        client.cookies.set("lang", lang)
        assert text in client.get(f"/projects/{lab}").text
    client.cookies.set("lang", "ko")
    assert db.one("SELECT 1 FROM scope WHERE project_id=? AND value='old.lab.test'", lab)  # never removed silently


def test_ipv4_mapped_networks_are_refused(lab):
    """::ffff:a.b.c.d/n would be compared as IPv6 and so exclude (or allow) nothing in IPv4."""
    with pytest.raises(ScopeError, match="invalid"):
        scope.add_entry(lab, "::ffff:192.168.56.0/120", exclude=True)
    with pytest.raises(ScopeError, match="invalid"):
        scope.check(lab, "::ffff:192.168.56.0/124")


@pytest.fixture
def held(monkeypatch):
    """Runs `change` between submit and the re-check inside the job, and records any tool start."""
    ran, real, hook = [], runner.submit, SimpleNamespace(change=lambda: None, ran=[])

    def submit(*a, pre=None, **kw):
        return real(*a, pre=lambda: (hook.change(), pre()), **kw)
    monkeypatch.setattr(runner, "submit", submit)
    monkeypatch.setattr(tools, "installed", lambda b: True)
    monkeypatch.setattr(runner, "subprocess", SimpleNamespace(Popen=lambda argv, **kw: hook.ran.append(argv) or SimpleNamespace(poll=lambda: 0, returncode=0, pid=0), STDOUT=-2, DEVNULL=-3))
    return hook


def finished(jid):
    for _ in range(100):
        j = db.one("SELECT * FROM jobs WHERE id=?", jid)
        if j["status"] not in ("queued", "running"):
            return j
        time.sleep(0.05)


def test_exclusion_added_while_waiting_stops_the_job(lab, held):
    held.change = lambda: scope.add_entry(lab, "192.168.56.5", exclude=True)
    j = finished(launch.submit({"id": lab}, "nmap", "192.168.56.0/28", {}, "t"))
    assert held.ran == [] and j["status"] == "failed" and j["error"] == "ScopeError: changed"
    held.change = lambda: None  # control: with nothing changed the tool starts, with the exclusion in its command
    finished(launch.submit({"id": lab}, "nmap", "192.168.56.0/28", {}, "t"))
    assert [a[a.index("--exclude") + 1] for a in held.ran] == ["192.168.56.5/32"]


def test_url_job_stops_when_its_pinned_address_changed(lab, held, names):
    """A name whose checked address changed while the job waited is refused."""
    names["web.lab.test"] = "192.168.56.20"
    scope.add_entry(lab, "web.lab.test")

    def move():
        names["web.lab.test"] = "192.168.56.21"
        scope.add_entry(lab, "192.168.56.20", exclude=True)
    held.change = move
    j = finished(launch.submit({"id": lab}, "nikto", "http://web.lab.test/", {}, "t"))
    assert held.ran == [] and j["error"] == "ScopeError: changed"


def test_url_job_stops_when_only_its_url_is_still_allowed(lab, held):
    """Its command was made for every port of the host; the narrower scope would have made another one."""
    scope.add_entry(lab, "192.168.56.20")
    scope.add_entry(lab, "http://192.168.56.20/")
    held.change = lambda: db.run("DELETE FROM scope WHERE project_id=? AND value NOT LIKE 'http%'", lab)
    j = finished(launch.submit({"id": lab}, "nuclei", "http://192.168.56.20/", {}, "t"))
    assert held.ran == [] and j["error"] == "ScopeError: changed"


def test_reports_page_marks_excluded_addresses(lab, client):
    scope.add_entry(lab, "192.168.56.5", exclude=True)
    use_project(client, lab)
    dd = client.get("/reports").text.split('data-rep-scope')[1].split("</dd>")[0]
    allowed, excluded = dd.split("192.168.56.5")
    assert "192.168.56.0/24" in allowed and "제외" not in allowed and "제외" in excluded


def test_link_local_answer_does_not_hide_the_new_address(lab, monkeypatch):
    """Lookups may add fe80::1%eth0 to the answer; the other addresses of an excluded name must still count."""
    answer = ["192.168.56.5"]
    monkeypatch.setattr(scope.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", (ip, 0)) for ip in answer])
    scope.add_entry(lab, "db.lab.test", exclude=True)
    answer[:] = ["192.168.56.6", "fe80::1%eth0"]
    with pytest.raises(ScopeError, match="excluded"):
        scope.check(lab, "192.168.56.6")


def test_stored_ipv4_mapped_exclusion_covers_its_ipv4_hosts(lab):
    db.run("INSERT INTO scope(project_id,kind,value,exclude,pinned,note,created) VALUES(?,'cidr','::ffff:192.168.56.0/125',1,'[]','',0)", lab)
    with pytest.raises(ScopeError, match="excluded"):
        scope.check(lab, "192.168.56.5")
    assert scope.check(lab, "192.168.56.0/28").excludes == ["192.168.56.0/29"]


@pytest.mark.parametrize("tid", ["webcheck", "whatweb", "nuclei", "nikto"])
def test_a_comma_in_a_url_cannot_add_a_second_target(lab, tid):
    """nuclei -u and nikto -h split their value at commas, so the part after one would never have been checked."""
    for url in ("http://192.168.56.5/a,http://192.0.2.9/", "http://192.168.56.5/?a=1,192.0.2.9"):
        argv = launch.prepare({"id": lab}, tid, url, {})[2]
        target = next(a for a in argv if a.startswith("http://192.168.56.5"))
        assert "," not in target and "%2C" in target


@pytest.mark.parametrize("tid", ["webcheck", "sslscan", "whatweb", "nuclei", "nikto"])
def test_web_tools_connect_to_the_checked_address_not_the_name(lab, names, tid):
    """A tool that looks the name up again could reach a device the check never saw. The name goes in the Host header instead."""
    names["web.lab.test"] = "192.168.56.5"
    scope.add_entry(lab, "web.lab.test")
    argv = launch.prepare({"id": lab}, tid, "https://web.lab.test:8443/app", {})[2]
    if tid == "webcheck":
        assert "web.lab.test:8443:192.168.56.5" in argv
        return
    assert not any(a.startswith(("https://web.lab.test", "web.lab.test")) for a in argv if a != "web.lab.test")
    if tid != "sslscan":
        assert "https://192.168.56.5:8443/app" in argv and "Host: web.lab.test:8443" in argv
    if tid == "nuclei":
        assert argv[argv.index("-sni") + 1] == "web.lab.test"


@pytest.mark.parametrize("tid", ["whatweb", "nuclei", "nikto"])
def test_an_ip_target_needs_no_host_header(lab, tid):
    argv = launch.prepare({"id": lab}, tid, "http://192.168.56.5/", {})[2]
    assert "http://192.168.56.5/" in argv and not any("Host:" in a for a in argv) and "-sni" not in argv


def test_nuclei_never_follows_redirects(lab):
    assert "-dr" in launch.prepare({"id": lab}, "nuclei", "http://192.168.56.5/", {})[2]


def test_ipv6_url_keeps_its_brackets(lab):
    scope.add_entry(lab, "fd00::9")
    assert scope.check(lab, "http://[fd00::9]:8080/a", want="url").value == "http://[fd00::9]:8080/a"


@pytest.mark.parametrize("url,want", [
    ("http://192.168.56.9?@192.168.56.5/", "http://192.168.56.9/?@192.168.56.5/"),  # nikto takes the host from what follows "@" when no "/" comes first
    ("http://web.lab.test?@192.0.2.9:8080/x", "http://192.168.56.9/?@192.0.2.9:8080/x"),
    ("http://[::ffff:192.168.56.9]:8080/a", "http://192.168.56.9:8080/a"),
    ("http://[fd00:0::9]:8080/", "http://[fd00::9]:8080/"),
    ("https://s/x", "https://192.168.56.9/x"),
])
@pytest.mark.parametrize("tid", ["whatweb", "nuclei", "nikto"])
def test_every_tool_reads_the_same_host_as_the_check(lab, names, tid, url, want):
    names.update({"web.lab.test": "192.168.56.9", "s": "192.168.56.9"})
    for e in ("web.lab.test", "s", "fd00::9"):
        scope.add_entry(lab, e)
    scope.add_entry(lab, "192.168.56.5", exclude=True)
    argv = launch.prepare({"id": lab}, tid, url, {})[2]
    assert want in argv, argv
    assert not any(a.startswith("Host:") and ("@" in a or "/" in a) for a in argv)
