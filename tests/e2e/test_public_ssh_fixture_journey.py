"""Shipped CLI journey for the synthetic public-ssh plan.

Drives ``python -m iac_review`` in a fresh process. It does not reimplement
the reviewer or replace the CLI with an in-process call.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import iac_review

ROOT = Path(__file__).resolve().parents[2]
PLAN = ROOT / "fixtures" / "demo" / "public-ssh.json"


def invoke(*arguments):
    environment = {name: os.environ[name] for name in ("SystemRoot", "PATH", "TEMP", "TMP")
                   if name in os.environ}
    environment.update(PYTHONPATH=str(Path(iac_review.__file__).resolve().parents[1]),
                       PYTHONUTF8="1")
    return subprocess.run([sys.executable, "-m", "iac_review", *map(str, arguments)],
                          cwd=ROOT, env=environment, text=True, encoding="utf-8",
                          capture_output=True, timeout=35, check=False)


def test_public_ssh_fixture_inspect_exits_1_and_verify_report_exits_0(tmp_path):
    output = tmp_path / "public-ssh"
    inspected = invoke("inspect", PLAN, "--out", output)
    assert inspected.returncode == 1, inspected.stdout + inspected.stderr
    marker = json.loads((output / "export-state.json").read_text(encoding="utf-8"))
    assert marker["state"] == "COMPLETE"
    assert marker["exit_code"] == 1
    shared = json.loads((output / "shareable.json").read_text(encoding="utf-8"))
    introduced = [row for row in shared["evaluations"]
                  if row.get("rule_id") == "R1" and row.get("outcome") == "introduced_risk"]
    assert len(introduced) == 1
    assert introduced[0]["resource_type"] == "aws_security_group_rule"
    verified = invoke("verify-report", output, "--plan", PLAN)
    assert verified.returncode == 0, verified.stdout + verified.stderr
