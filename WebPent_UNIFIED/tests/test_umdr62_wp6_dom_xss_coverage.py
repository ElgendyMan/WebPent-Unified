"""UM-DR-62 WP-6 — the DOM XSS taint coverage test (the gate's
measurement, BEFORE any code: the opening entry's law —
`gated_pending_measurement`, "no code until the coverage test names
the gap").

WHAT THIS TEST MEASURES (and why):
The module's own registries declare more sources and sinks than the
existing tests exercise. This test measures the NAMED gap honestly:
for every registered-but-untested pair it asks one question — does
`find_taint_flows` actually detect it on a minimal snippet? It does
NOT fix the module. If a pair is measured undetected, the test names
it in the failure message; that NAMED gap is the only mandate the
window's law allows for follow-up code.

The measured pairs (existing test coverage vs the registries):
  sources tested by test_dom_xss.py: location.hash, location.search,
    location.href, document.referrer, postMessage
  sources REGISTERED but never tested: document.baseURI,
    document.documentURI, window.name, window.location,
    localStorage.getItem, sessionStorage.getItem
  sinks tested: innerHTML, document.write, eval, setTimeout,
    jQuery .html
  sinks REGISTERED but never tested: outerHTML (member),
    document.writeln, Function, setInterval, location.assign,
    location.replace, insertAdjacentHTML (jQuery call family:
    append/prepend/after)
"""
from __future__ import annotations

from webpent.agents.dom_xss import find_taint_flows, parse_script


def _flows(code: str) -> list[tuple[str, str, str]]:
    parsed = parse_script(code, max_nodes=50_000)
    return [(f.source, f.sink, f.sink_kind) for f in find_taint_flows(parsed.tree)]


def _detected(code: str, source: str, sink: str) -> bool:
    return any(source in s and sink in k for s, k, _ in _flows(code))


# -- the NAMED gap: registered-but-unmeasured source/sink pairs ------
REGISTERED_UNTESTED = [
    # (label, snippet, expected source, expected sink)
    ("document.baseURI -> innerHTML",
     'd.innerHTML = document.baseURI;', "document.baseURI", "innerHTML"),
    ("document.documentURI -> innerHTML",
     'd.innerHTML = document.documentURI;', "document.documentURI", "innerHTML"),
    ("window.name -> innerHTML",
     'd.innerHTML = window.name;', "window.name", "innerHTML"),
    ("window.location -> innerHTML",
     'd.innerHTML = window.location;', "window.location", "innerHTML"),
    ("localStorage.getItem -> innerHTML",
     'd.innerHTML = localStorage.getItem("k");',
     "localStorage.getItem", "innerHTML"),
    ("sessionStorage.getItem -> innerHTML",
     'd.innerHTML = sessionStorage.getItem("k");',
     "sessionStorage.getItem", "innerHTML"),
    ("location.hash -> outerHTML",
     'd.outerHTML = location.hash;', "location.hash", "outerHTML"),
    ("location.hash -> document.writeln",
     'document.writeln(location.hash);', "location.hash", "document.writeln"),
    ("location.hash -> Function",
     'Function(location.hash)();', "location.hash", "Function"),
    ("location.hash -> setInterval",
     "setInterval(\"alert('\" + location.hash + \"')\");",
     "location.hash", "setInterval"),
    ("location.hash -> location.assign",
     'location.assign(location.hash);', "location.hash", "location.assign"),
    ("location.hash -> location.replace",
     'location.replace(location.hash);', "location.hash", "location.replace"),
    ("location.hash -> jQuery append",
     '$("#o").append(location.hash);', "location.hash", "append"),
    ("location.hash -> jQuery prepend",
     '$("#o").prepend(location.hash);', "location.hash", "prepend"),
    ("location.hash -> jQuery after",
     '$("#o").after(location.hash);', "location.hash", "after"),
]


def test_registered_untested_pairs_are_measured() -> None:
    """Each named pair is measured on a minimal snippet; undetected
    pairs are NAMED in the failure (the window's law: this list is
    the only mandate for follow-up code)."""
    undetected = []
    for label, snippet, source, sink in REGISTERED_UNTESTED:
        if not _detected(snippet, source, sink):
            undetected.append(label)
    assert not undetected, (
        "NAMED COVERAGE GAP (the WP-6 gate's measurement): these "
        "registered source/sink pairs were NEVER tested and are NOT "
        "detected by find_taint_flows on minimal snippets — this list "
        "is the follow-up work's only mandate: "
        + "; ".join(undetected)
    )
