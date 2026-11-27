"""Lone Wolf's brain: an LLM advisor that ranks playbooks from recon.

The advisor reads a compact summary of what recon already found
(asset counts, gf-classed endpoint candidates, lead titles) plus the
playbook registry, and asks a model to rank which playbooks to run
next — fatal-loss classes first, per the house doctrine.

Hard limits, by design:
- The advisor only ADVISES. Scope guard and the approval gate stay in
  charge: advised playbooks pass exactly the same checks as manually
  chosen ones, and their output is still only leads.
- It is strictly opt-in (--advise / the `advise` command). Nothing is
  sent anywhere unless the operator asks.
- What leaves the machine when it runs: the target string, asset
  hostnames / endpoint paths, and lead titles from the local store —
  sent to the model provider (OpenRouter). No credentials, no
  evidence file contents, no scope file contents.
- Unknown playbook ids in a model reply are dropped, never trusted.
  A failed / unparseable reply is reported honestly; the scan then
  continues without advice.

Transports, in order: (1) an injected transport (tests), (2) the
house OpenRouter helper CLI when present on this machine, (3) direct
HTTPS to OpenRouter with the OPENROUTER_API_KEY environment variable.
The API key is never stored in this repo or printed.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

from .playbooks import load_playbooks
from .store import Store

# Verified live 2026-11-27: this free model answers the full advisor
# prompt with valid ranked JSON. Several other :free slugs had been
# retired (404) or returned empty content on long prompts that night.
DEFAULT_MODEL = os.environ.get("LONEWOLF_MODEL", "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free")
HELPER = Path.home() / "workspace" / "custom-connectors" / "custom.openrouter" / "bin" / "openrouter.py"
MAX_PICKS = 6
# Generous on purpose: reasoning-style free models spend tokens
# thinking before they answer; a tight cap returns empty content.
MAX_TOKENS = 2500


class AdvisorUnavailable(Exception):
    """No usable transport, or the model reply could not be used."""


# --- summary + prompt -------------------------------------------------

def summarize(store: Store, target: str, max_endpoints: int = 40, max_leads: int = 15) -> str:
    assets = store.assets()
    by_kind: dict[str, int] = {}
    endpoints: list[str] = []
    for a in assets:
        by_kind[a["kind"]] = by_kind.get(a["kind"], 0) + 1
        if a["kind"] == "endpoint":
            endpoints.append(a["value"])
    leads = [f for f in store.findings("lead")]
    lines = [f"target: {target}",
             f"assets: {by_kind or 'none yet'}"]
    if endpoints:
        lines.append("endpoint candidates (gf-classed ones carry a [class] tag):")
        lines += [f"  {e}" for e in endpoints[:max_endpoints]]
    if leads:
        lines.append("current leads:")
        lines += [f"  [{f['source_tool']}] {f['title']}" for f in leads[:max_leads]]
    return "\n".join(lines)


def build_prompt(summary: str) -> str:
    books = load_playbooks()
    menu = "\n".join(
        f"  {pb.id}: {pb.bug_class} — {pb.name} ({'manual-only' if pb.manual_only else 'automated'})"
        for pb in books.values())
    return (
        "You advise a bug-bounty workbench. From the recon summary below, rank the "
        "playbooks to run next, most promising first, at most "
        f"{MAX_PICKS}. Order by loss class: pooled-fund drains, other users' money, "
        "mass account takeover, unlimited spending, credit without payment — then the rest. "
        "Only pick ids from the menu. Reply with ONLY a JSON object, no prose:\n"
        '{"playbooks": [{"id": "<id>", "why": "<one short reason>"}]}\n\n'
        f"PLAYBOOK MENU:\n{menu}\n\nRECON SUMMARY:\n{summary}\n"
    )


# --- reply parsing ------------------------------------------------------

def parse_advice(text: str) -> list[dict]:
    """Extract validated picks from a model reply. Unknown ids dropped."""
    books = load_playbooks()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise AdvisorUnavailable("model reply contained no JSON object")
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError as e:
        raise AdvisorUnavailable(f"model reply was not valid JSON: {e}") from e
    picks: list[dict] = []
    for item in data.get("playbooks", []):
        pid = str(item.get("id", "")).strip()
        if pid in books and pid not in [p["id"] for p in picks]:
            picks.append({"id": pid, "why": str(item.get("why", ""))[:200]})
        if len(picks) >= MAX_PICKS:
            break
    if not picks:
        raise AdvisorUnavailable("model reply named no known playbook")
    return picks


# --- transports ---------------------------------------------------------

def _helper_transport(model: str, prompt: str) -> str:
    out = subprocess.run(
        ["python3", str(HELPER), "chat", model, prompt, str(MAX_TOKENS)],
        capture_output=True, text=True, timeout=180)
    if out.returncode != 0:
        raise AdvisorUnavailable(f"openrouter helper failed: {out.stderr.strip()[:200]}")
    return out.stdout


def _direct_transport(model: str, prompt: str) -> str:
    key = os.environ.get("OPENROUTER_API_KEY", "")
    if not key:
        raise AdvisorUnavailable("OPENROUTER_API_KEY is not set and the house helper is absent")
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": MAX_TOKENS,
    }).encode()
    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/chat/completions", data=body,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        data = json.loads(r.read().decode("utf-8", "replace"))
    return data["choices"][0]["message"]["content"]


def default_transport():
    if HELPER.exists():
        return _helper_transport
    return _direct_transport


# --- entry point --------------------------------------------------------

def advise(store: Store, target: str, model: str = DEFAULT_MODEL, transport=None) -> list[dict]:
    """Return ranked picks [{id, why}]. Raises AdvisorUnavailable.

    Free model lanes are flaky (empty or prose replies happen), so a
    failed first attempt is retried ONCE with a trimmed summary
    before giving up — the failure stays honest if both attempts fail.
    """
    send = transport or default_transport()
    last: Exception | None = None
    for trim in (False, True):
        summary = (summarize(store, target, max_endpoints=15, max_leads=5) if trim
                   else summarize(store, target))
        try:
            reply = send(model, build_prompt(summary))
            if not reply or not reply.strip():
                raise AdvisorUnavailable("model returned an empty reply")
            return parse_advice(reply)
        except AdvisorUnavailable as e:
            last = e
    raise AdvisorUnavailable(f"no usable advice after 2 attempts: {last}")
