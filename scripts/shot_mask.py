"""What a published screenshot must not show, for every script that takes one: addresses of the host (loopback, documentation ranges and
0.0.0.0 stay readable), its name and the data folder. More words to hide: KSC_SHOT_HIDE=word,word."""
import os
import socket

_JS = r"""(hide) => { const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n;
  while ((n = w.nextNode())) {
    let t = n.nodeValue;
    for (const h of hide) t = t.split(h).join('…');
    t = t.replace(/\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g, (m, a, b) => (a === '127' || a === '0' || (a === '192' && b === '0') ? m : a + '.' + b + '.•••.•••'));
    t = t.replace(/(?<![\w:])(?=[0-9a-f]*:[0-9a-f:]*:)[0-9a-f:]{6,39}(?![\w:])/gi, m => (/^\d\d:\d\d:\d\d$/.test(m) || /^2001:0?db8:/i.test(m) ? m : m.split(':')[0] + ':•••'));
    if (t !== n.nodeValue) n.nodeValue = t;
  } }"""


def hide() -> list[str]:
    host = socket.gethostname()
    words = [w for w in os.environ.get("KSC_SHOT_HIDE", "").split(",") if w] + [os.path.expanduser("~")]
    return sorted({*words, *([host] if len(host) > 3 and host.lower() not in ("kali", "localhost") else [])}, key=len, reverse=True)


def mask(pg):
    """Call it right before every screenshot of a page that is signed in."""
    pg.evaluate(_JS, hide())
