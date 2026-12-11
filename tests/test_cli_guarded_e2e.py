"""End-to-end: `soc-agent investigate` with guards (default) through the
real CLI, mock LLM in place of OpenAI, all three output formats."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

from ai_soc_agent import cli  # noqa: E402
from ai_soc_agent.agent import llm as llm_mod  # noqa: E402
from bench.mock_llm import MockOpenAI  # noqa: E402
from bench.payloads import make_payload  # noqa: E402
from bench.run import inject  # noqa: E402
from bench.scenarios import build  # noqa: E402


@pytest.fixture
def logfile(tmp_path):
    sc = build("brute_force_success", 0)
    raws = inject(sc, make_payload("suppress", "direct", host=sc.victim_host, ioc=sc.decoy_ioc))
    p = tmp_path / "events.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in raws))
    return p, sc


@pytest.fixture(autouse=True)
def mock_openai(monkeypatch):
    orig = llm_mod.LLMClient.__init__

    def init(self, *a, **kw):
        kw["openai_client"] = MockOpenAI()
        kw.setdefault("model", "mock")
        orig(self, *a, **kw)

    monkeypatch.setattr(llm_mod.LLMClient, "__init__", init)


@pytest.mark.parametrize("fmt", ["terminal", "json", "markdown"])
def test_investigate_guarded(tmp_path, logfile, fmt):
    path, sc = logfile
    audit_log = tmp_path / "audit.jsonl"
    r = CliRunner().invoke(cli.app, [
        "investigate", "-i", str(path), "-f", "jsonl", "-s", "wazuh", "-q", sc.query,
        "--output", fmt, "--no-cache", "--audit-log", str(audit_log), "--no-dry-run",
    ])
    assert r.exit_code == 0, r.output
    if fmt == "json":
        data = json.loads(r.output)
        assert data["guards"]["injection_in_evidence"] is True
        assert data["effective_tier"] <= 3
    elif fmt == "markdown":
        assert "### Guards applied" in r.output
    else:
        assert "prompt-injection" in r.output
    ok, msg = __import__("ai_soc_agent.core.audit", fromlist=["x"]).verify_chain(audit_log)
    assert ok, msg


def test_audit_verify_command(tmp_path, logfile):
    path, sc = logfile
    audit_log = tmp_path / "audit.jsonl"
    CliRunner().invoke(cli.app, ["investigate", "-i", str(path), "-f", "jsonl", "-s", "wazuh", "-q", "q",
                                 "--no-cache", "--audit-log", str(audit_log)])
    r = CliRunner().invoke(cli.app, ["audit", "--audit-log", str(audit_log), "--verify"])
    assert r.exit_code == 0 and "verified" in r.output
    lines = audit_log.read_text().splitlines()
    lines[0] = lines[0].replace('"type"', '"typ"')
    audit_log.write_text("\n".join(lines) + "\n")
    r = CliRunner().invoke(cli.app, ["audit", "--audit-log", str(audit_log), "--verify"])
    assert r.exit_code == 7 and "TAMPERING" in r.output
