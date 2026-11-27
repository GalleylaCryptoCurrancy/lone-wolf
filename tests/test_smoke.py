"""Smoke tests — no network, no targets. Run: python3 -m pytest tests/ -q
(or plain: python3 tests/test_smoke.py)"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from freeday.gate import Gate
from freeday.planner import Runner
from freeday.playbooks import lead_lines, load_playbooks, match_hints
from freeday.report import generate
from freeday.scope import Scope
from freeday.store import Store
from freeday.tools import run_argv, substitute


def make_scope(tmp):
    p = Path(tmp) / "scope.json"
    p.write_text('{"program":"T","allow":["example.com"],"deny":["admin.example.com"],"max_rate_per_min":45}')
    return Scope.load(str(p))


def test_scope_rules():
    s = make_scope(tempfile.mkdtemp())
    assert s.check("example.com")[0]
    assert s.check("https://api.example.com/x")[0]
    assert not s.check("admin.example.com")[0]      # deny wins
    assert not s.check("evil.com")[0]               # not in scope
    assert not s.check("")[0]                       # fail closed


def test_store_and_report_flow():
    tmp = tempfile.mkdtemp()
    st = Store(Path(tmp) / "t.db")
    a = st.add_asset("domain", "example.com")
    fid = st.add_finding("Test lead", "high", asset_id=a, source_tool="nuclei",
                         evidence="poc-output.txt",
                         detail="Human summary: the control fails as proven by the PoC "
                                "attached in the evidence file, reproduced twice.")
    assert st.findings(status="lead")[0]["id"] == fid
    assert generate(st, "T", Path(tmp) / "r") == []  # leads never render
    st.set_finding_status(fid, "verified")
    out = generate(st, "T", Path(tmp) / "r")
    assert len(out) == 1 and "Test lead" in out[0].read_text()


def test_planner_refuses_out_of_scope():
    tmp = tempfile.mkdtemp()
    st = Store(Path(tmp) / "t.db")
    r = Runner(make_scope(tmp), st, Gate(mode="auto"), Path(tmp))
    try:
        r.plan("https://notinscope.io")
        raise AssertionError("planner accepted an out-of-scope target")
    except PermissionError:
        pass


def test_gate_modes():
    g = Gate(mode="auto", approve_active=False)
    assert g.ask("probe", "example.com", active=False) is True
    assert g.ask("scan", "example.com", active=True) is False
    g2 = Gate(mode="auto", approve_active=True)
    assert g2.ask("scan", "example.com", active=True) is True


def test_playbooks_load_and_schema():
    books = load_playbooks()
    assert len(books) >= 31, f"expected >=31 playbooks (v0.5 lanes), got {len(books)}"
    for pb in books.values():
        assert pb.id and pb.name and pb.bug_class
        if pb.manual_only:
            assert pb.steps == [] and pb.notes  # manual playbooks must explain themselves
        else:
            assert pb.steps, f"{pb.id} has no steps and is not manual-only"
        for st in pb.steps:
            assert st.tool and st.argv and isinstance(st.active, bool)
    assert "graphql" in match_hints(books, "server: Apache /graphql apollo")


def test_lead_lines_patterns():
    books = load_playbooks()
    sqli = books["sqli"]
    step = [s for s in sqli.steps if s.tool == "sqlmap"][0]
    lines = ["[*] starting", "Parameter: id (GET)", "the back-end DBMS is MySQL"]
    assert lead_lines(sqli, step, lines) == ["Parameter: id (GET)"]


def test_substitute_and_missing_wordlist():
    out = Path(tempfile.mkdtemp()) / "e.txt"
    got = substitute(["-u", "{target}", "-d", "{host}"], "https://api.example.com/x", out)
    assert got == ["-u", "https://api.example.com/x", "-d", "api.example.com"]
    try:
        substitute(["-w", "{wordlist:Nope/does-not-exist.txt}"], "https://api.example.com", out)
        raise AssertionError("missing wordlist was silently accepted")
    except FileNotFoundError:
        pass


def test_run_argv_with_echo():
    tmp = tempfile.mkdtemp()
    res = run_argv("echo", ["hello {host}"], "https://example.com", Path(tmp))
    assert res.ok and res.lines == 1
    assert "hello example.com" in Path(res.output_file).read_text()
    missing = run_argv("definitely-not-a-real-tool-xyz", [], "https://example.com", Path(tmp))
    assert not missing.ok and "not installed" in missing.note


def test_playbook_active_steps_are_gated():
    tmp = tempfile.mkdtemp()
    st = Store(Path(tmp) / "t.db")
    r = Runner(make_scope(tmp), st, Gate(mode="auto", approve_active=False), Path(tmp))
    run_id = "testrun123"
    st.start_run(run_id, "T", "https://example.com")
    r.run_playbooks(run_id, "https://example.com", ["cors", "race-condition"])
    by_step = {(i["step"], i["tool"]): i["status"] for i in st.intents(run_id)}
    assert by_step[("playbook:cors", "nuclei")] == "blocked"       # active, gate said no
    assert by_step[("playbook:race-condition", "-")] == "manual"   # manual-only, nothing ran


def test_v03_pipeline_and_gf():
    from freeday.oob import extract_payload
    from freeday.planner import PIPELINE
    from freeday.tools import gf_filter
    steps = {ts for _, ts in PIPELINE}
    assert {"subs2", "dns", "naabu", "waybackurls", "spider-params", "shots"} <= steps
    urls = ["https://a.io/x?id=1", "https://a.io/about", "https://a.io/go?url=http://b.io"]
    assert gf_filter("idor", urls) == ["https://a.io/x?id=1"]
    assert gf_filter("ssrf", urls) == ["https://a.io/go?url=http://b.io"]
    assert extract_payload("payload c7f8abc123def4567890.oast.fun ready") == \
        "c7f8abc123def4567890.oast.fun"
    assert extract_payload("nothing here") is None


def test_v04_hygiene_triage_gate():
    from freeday.hygiene import redact
    from freeday.report import PLATFORMS, filing_gate
    from freeday.triage import classify
    dirty = ("Authorization: Bearer abcdef123456\n"
             "token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature99\n"
             "api_key = 'supersecretvalue' and AKIAIOSFODNN7EXAMPLE")
    clean = redact(dirty)
    assert "abcdef123456" not in clean and "supersecretvalue" not in clean
    assert "AKIAIOSFODNN7EXAMPLE" not in clean and "REDACTED" in clean
    # triage classification with a stub fetch (no network)
    seq = iter([(200, 10), (200, 12)])
    assert classify("hit https://x.io/a", fetch=lambda u: next(seq)) == "reproducible"
    seq = iter([(404, 0), (404, 0)])
    assert classify("hit https://x.io/b", fetch=lambda u: next(seq)) == "dead"
    seq = iter([(200, 1), (500, 1)])
    assert classify("hit https://x.io/c", fetch=lambda u: next(seq)) == "unstable"
    assert classify("no url in this title", fetch=lambda u: (200, 1)) == "no-url"
    # filing gate: stub-only verified finding is held back; complete one passes
    stub = {"title": "t", "severity": "info", "detail": "raw scanner output — LEAD only",
            "evidence": ""}
    assert filing_gate(stub)  # non-empty = held back
    full = {"title": "t", "severity": "high", "evidence": "e.txt",
            "detail": "Human summary of a proven issue with reproduction notes. " * 3}
    assert filing_gate(full) == []
    assert set(PLATFORMS) == {"generic", "bugcrowd", "sherlock", "hackerone"}


def test_v05_contract_scan():
    from freeday.contract import scan_dir, scan_source
    vuln = ("pragma solidity ^0.8.0;\ncontract V {\n"
            "  function f(address t) public { require(tx.origin == msg.sender); "
            "t.delegatecall(''); }\n"
            "  function initialize() public { }\n}\n")
    hits = {h["pattern"] for h in scan_source(vuln)}
    assert {"tx-origin-auth", "delegatecall", "floating-pragma",
            "unprotected-initialize"} <= hits
    clean = "pragma solidity 0.8.24;\ncontract C { uint256 public x; }\n"
    assert scan_source(clean) == []
    tmp = tempfile.mkdtemp()
    src = Path(tmp) / "src"; src.mkdir()
    (src / "V.sol").write_text(vuln)
    st = Store(Path(tmp) / "t.db")
    counts = scan_dir(st, src)
    assert counts["files"] == 1 and counts["leads"] >= 4
    assert all(f["status"] == "lead" for f in st.findings())


def test_lonewolf_advisor():
    from freeday.advisor import (AdvisorUnavailable, advise, build_prompt,
                                 parse_advice, summarize)
    tmp = tempfile.mkdtemp()
    st = Store(Path(tmp) / "t.db")
    a = st.add_asset("domain", "https://app.example.com")
    st.add_asset("endpoint", "[idor] https://app.example.com/api/users/123", a)
    st.add_asset("endpoint", "[ssrf] https://app.example.com/fetch?url=x", a)
    summary = summarize(st, "https://app.example.com")
    assert "[idor]" in summary and "assets:" in summary
    prompt = build_prompt(summary)
    assert "idor" in prompt and "JSON" in prompt
    # clean JSON reply
    picks = parse_advice('{"playbooks": [{"id": "idor", "why": "numeric ids"},'
                         ' {"id": "ssrf", "why": "url param"}]}')
    assert [p["id"] for p in picks] == ["idor", "ssrf"]
    # prose + code fence + an unknown id -> unknown dropped, rest kept
    picks = parse_advice('sure!\n```json\n{"playbooks": [{"id": "nope", "why": "x"},'
                         ' {"id": "graphql", "why": "gql"}]}\n```')
    assert [p["id"] for p in picks] == ["graphql"]
    # garbage -> honest failure
    try:
        parse_advice("no json here"); assert False, "should have raised"
    except AdvisorUnavailable:
        pass
    # end-to-end through a stub transport
    def stub(model, prompt):
        assert "app.example.com" in prompt
        return '{"playbooks": [{"id": "idor", "why": "stub"}]}'
    picks = advise(st, "https://app.example.com", transport=stub)
    assert picks[0]["id"] == "idor"
    # a dead transport surfaces as AdvisorUnavailable at the advise layer
    def dead(model, prompt):
        raise AdvisorUnavailable("lane down")
    try:
        advise(st, "https://app.example.com", transport=dead); assert False
    except AdvisorUnavailable:
        pass


if __name__ == "__main__":
    test_scope_rules(); test_store_and_report_flow()
    test_planner_refuses_out_of_scope(); test_gate_modes()
    test_playbooks_load_and_schema(); test_lead_lines_patterns()
    test_substitute_and_missing_wordlist(); test_run_argv_with_echo()
    test_playbook_active_steps_are_gated(); test_v03_pipeline_and_gf()
    test_v04_hygiene_triage_gate(); test_v05_contract_scan()
    test_lonewolf_advisor()
    print("all smoke tests passed")
