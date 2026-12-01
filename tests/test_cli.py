"""Tests for the CLI report and check commands."""

from __future__ import annotations

import json
import subprocess

from certminder.cli import _cmd_report, main
from certminder.config import Config, NotifierConfig
from certminder.models import Target
from certminder.state import StateStore, TargetState


def _config(tmp_path, targets):
    return Config(
        targets=targets,
        notifiers=[NotifierConfig(type="console")],
        state_file=tmp_path / "state.json",
    )


def test_report_lists_active_problems(tmp_path, capsys):
    t = Target(host="bad.com", port=443)
    config = _config(tmp_path, [t])
    store = StateStore(config.state_file)
    store.set(
        t.name,
        TargetState(
            status="EXPIRED",
            active_alerts=[f"{t.name}|expired", f"{t.name}|chain_untrusted"],
        ),
    )
    store.save()

    code = _cmd_report(config, as_json=False)
    out = capsys.readouterr().out
    assert code == 1
    assert "bad.com:443" in out
    assert "expired" in out and "chain_untrusted" in out


def test_report_all_ok(tmp_path, capsys):
    t = Target(host="good.com", port=443)
    config = _config(tmp_path, [t])
    store = StateStore(config.state_file)
    store.set(t.name, TargetState(status="VALID"))
    store.save()

    code = _cmd_report(config, as_json=False)
    assert code == 0
    assert "OK" in capsys.readouterr().out


def test_report_json(tmp_path, capsys):
    t = Target(host="bad.com", port=443)
    config = _config(tmp_path, [t])
    store = StateStore(config.state_file)
    store.set(
        t.name, TargetState(status="EXPIRED", active_alerts=[f"{t.name}|expired"])
    )
    store.save()

    code = _cmd_report(config, as_json=True)
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["total_targets"] == 1
    assert data["with_problems"] == 1
    assert data["problems"][0]["problems"] == ["expired"]


def test_report_covers_the_last_cycle_including_discovered_targets(tmp_path, capsys):
    configured = Target(host="good.com", port=443)
    config = _config(tmp_path, [configured])
    store = StateStore(config.state_file)
    store.set(configured.name, TargetState(status="VALID", last_seen=200.0))
    # Found through `discover`, so not in config.targets.
    store.set(
        "shadow.good.com:443",
        TargetState(
            status="EXPIRED",
            active_alerts=["shadow.good.com:443|expired"],
            last_seen=200.0,
        ),
    )
    # No longer checked: left over from an older cycle.
    store.set(
        "old.com:443",
        TargetState(
            status="EXPIRED", active_alerts=["old.com:443|expired"], last_seen=100.0
        ),
    )
    store.save()

    code = _cmd_report(config, as_json=True)
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["total_targets"] == 2
    assert [row["target"] for row in data["problems"]] == ["shadow.good.com:443"]


def _fake_run(stdout, returncode):
    def runner(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=args, returncode=returncode, stdout=stdout, stderr=""
        )

    return runner


def test_check_host(monkeypatch, capsys):
    info = [{"days_to_expire": 42, "fingerprint_sha256": "AA:BB"}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 0))
    code = main(["check", "example.com"])
    out = capsys.readouterr().out
    assert code == 0
    assert "example.com:443: ok (42 day(s) left)" in out


def test_check_file(monkeypatch, capsys):
    info = [{"days_to_expire": 10, "fingerprint_sha256": "AA:BB"}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 0))
    code = main(["check", "--file", "/etc/certs/leaf.pem"])
    out = capsys.readouterr().out
    assert code == 0
    assert "/etc/certs/leaf.pem: ok (10 day(s) left)" in out


def test_check_requires_exactly_one_of_host_or_file(capsys):
    assert main(["check"]) == 2
    assert "exactly one" in capsys.readouterr().err

    assert main(["check", "example.com", "--file", "/etc/certs/leaf.pem"]) == 2
    assert "exactly one" in capsys.readouterr().err


def test_check_file_forwards_password_env(monkeypatch):
    seen = {}

    def runner(cmd, **kwargs):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")

    monkeypatch.setattr(subprocess, "run", runner)
    assert main(["check", "--file", "/etc/certs/a.p12", "--password-env", "P"]) == 0
    assert seen["cmd"][seen["cmd"].index("--password-env") + 1] == "P"


def test_check_rejects_password_env_for_a_host(capsys):
    assert main(["check", "example.com", "--password-env", "P"]) == 2
    assert "--file only" in capsys.readouterr().err


def test_once_rejects_an_invalid_notifier_cleanly(tmp_path, capsys, monkeypatch):
    def unexpected(*a, **k):
        raise AssertionError("no cycle should run with a bad notifier")

    monkeypatch.setattr(subprocess, "run", unexpected)
    config = tmp_path / "certminder.yml"
    config.write_text(
        "targets:\n"
        "  - host: example.com\n"
        "notifiers:\n"
        "  - type: email\n"
        "    host: smtp.example.com\n"
        "    to: ops@example.com\n"
        "    from_addr: certminder@example.com\n"
        "    use_tls: false\n"
        "    username: bot\n"
        "    password: secret\n"
        f"state_file: {tmp_path / 'state.json'}\n"
    )
    assert main(["once", "-c", str(config)]) == 2
    assert "clear text" in capsys.readouterr().err
