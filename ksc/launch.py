"""The one path that starts a target diagnostic: scope check -> option allow-list -> argv -> scope re-check right before exec.
The UI (a person clicks Run) and approved AI proposals both use it, so neither can skip a check."""
from . import db, evidence, nmap, runner, scope, tools, webtools

TOOLS = {"nmap": nmap, **webtools.TOOLS, "dumpcap": evidence.CAPTURE}

# Education mode (no project): commands are previewed against RFC 5737 documentation addresses, never run.
DEMO = {"host": scope.Target("ip", "192.0.2.10", "192.0.2.10", ["192.0.2.10"]),
        "url": scope.Target("url", "https://192.0.2.10:443/", "https://192.0.2.10/", ["192.0.2.10"], host="192.0.2.10", port=443, scheme="https")}


class ToolMissing(Exception):
    pass


def prepare(p, tid, target, options, demo_ok=False):
    """-> (tool, scope.Target, argv, explanations, normalized options). Raises ScopeError / OptionError."""
    tool = TOOLS.get(tid)
    if not tool:
        raise nmap.OptionError("unknown_tool")
    if not p and not demo_ok:
        raise scope.ScopeError("no_project")
    t = scope.check(p["id"], str(target or ""), want=tool.want) if p else DEMO[tool.want]
    if tool is nmap:
        argv, ex, opts = nmap.build(t, options or {})
    else:
        opts = webtools.normalize(tool, options or {})
        argv, ex = tool.build(t, opts)
    return tool, t, argv, ex, opts


def submit(p, tid, target, options, actor, via="", shown=None) -> int:
    """shown: the command a person approved earlier; anything else is refused."""
    tool, t, argv, _, opts = prepare(p, tid, target, options)
    if shown is not None and runner.display(argv) != shown:
        raise scope.ScopeError("changed")
    if not tools.installed(tool.bin):
        raise ToolMissing(tool.bin)
    target = str(target).strip()  # as the scope check read it: stored with a space, its result could not be read back

    def pre():  # re-check scope (and re-resolve DNS) at exec time: everything the scope put into argv must still be the same
        now = scope.check(p["id"], target, want=tool.want)
        if (now.value, now.ips[:1], now.excludes) != (t.value, t.ips[:1], t.excludes) or now.origin_only and not t.origin_only:
            raise scope.ScopeError("changed")
    helper = "nmap (cap_net_raw)" if tool is nmap and (opts["scan"] == "sS" or opts["O"]) else ""
    jid = runner.submit(p["id"], tid, tool.want, target, argv, options={**opts, "_ip": t.ips[0] if t.ips else ""}, pre=pre, helper=helper)
    db.audit(actor, "job_submit", f"#{jid} {tid} {t.value}{via}")
    return jid
