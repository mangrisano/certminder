"""Tests for the certinspect engine adapter (subprocess mocked)."""

from __future__ import annotations

import json
import subprocess

import pytest

from certminder.engine import build_command, check_target, subprocess_timeout
from certminder.models import Target


def test_build_command_includes_flags():
    target = Target(host="example.com", port=8443, verify=True, starttls="smtp")
    cmd = build_command("certinspect", target)
    assert cmd[:2] == ["certinspect", "example.com"]
    assert "--json" in cmd
    assert cmd[cmd.index("--schema") + 1] == "1"
    assert "--verify" in cmd
    assert "--starttls" in cmd and "smtp" in cmd
    assert "8443" in cmd


def test_build_command_disables_verification_with_no_verify():
    # certinspect verifies by default: omitting --verify alone would not stop it.
    cmd = build_command("certinspect", Target(host="example.com", verify=False))
    assert "--no-verify" in cmd
    assert "--verify" not in cmd


def test_build_command_pins_legacy_json_schema():
    # certinspect >= 2.0 defaults to schema 2; certminder must request schema 1.
    cmd = build_command("certinspect", Target(host="example.com"))
    assert cmd[cmd.index("--json") + 1 : cmd.index("--json") + 3] == ["--schema", "1"]


def test_build_command_includes_not_after_max():
    target = Target(host="example.com", not_after_max=47)
    cmd = build_command("certinspect", target)
    assert "--not-after-max" in cmd and "47" in cmd


def test_build_command_includes_cab_forum():
    target = Target(host="example.com", cab_forum=True)
    cmd = build_command("certinspect", target)
    assert "--cab-forum" in cmd
    assert "--not-after-max" not in cmd


def test_build_command_cab_forum_takes_precedence():
    # Config validation forbids setting both, but the builder favours the
    # date-aware flag defensively if they ever coexist.
    target = Target(host="example.com", cab_forum=True, not_after_max=100)
    cmd = build_command("certinspect", target)
    assert "--cab-forum" in cmd and "--not-after-max" not in cmd


def test_build_command_includes_new_policy_flags():
    target = Target(
        host="example.com",
        require_sct=True,
        require_must_staple=True,
        require_revocation_check=True,
        min_tls_version="TLSv1.2",
    )
    cmd = build_command("certinspect", target)
    assert "--require-sct" in cmd
    assert "--require-must-staple" in cmd
    assert "--require-revocation-check" in cmd
    assert "--min-tls-version" in cmd and "TLSv1.2" in cmd


def test_build_command_omits_new_policy_flags_by_default():
    cmd = build_command("certinspect", Target(host="example.com"))
    assert "--require-sct" not in cmd
    assert "--require-must-staple" not in cmd
    assert "--require-revocation-check" not in cmd
    assert "--min-tls-version" not in cmd
    assert "--check-legacy-tls" not in cmd
    assert "--ipv4" not in cmd and "--ipv6" not in cmd


def test_build_command_includes_legacy_tls_check():
    cmd = build_command(
        "certinspect", Target(host="example.com", check_legacy_tls=True)
    )
    assert "--check-legacy-tls" in cmd


@pytest.mark.parametrize("version", [4, 6])
def test_build_command_includes_ip_version(version):
    cmd = build_command("certinspect", Target(host="example.com", ip_version=version))
    assert f"--ipv{version}" in cmd


def test_build_command_file_target_passes_password_env():
    target = Target(file="/etc/certs/bundle.p12", password_env="P12_PASSWORD")
    cmd = build_command("certinspect", target)
    assert cmd[cmd.index("--password-env") + 1] == "P12_PASSWORD"


def test_build_command_host_target_omits_password_env():
    cmd = build_command("certinspect", Target(host="example.com", password_env="P"))
    assert "--password-env" not in cmd


def test_build_command_includes_profile():
    cmd = build_command("certinspect", Target(host="example.com", profile="standard"))
    assert "--profile" in cmd and "standard" in cmd


def test_build_command_omits_profile_by_default():
    cmd = build_command("certinspect", Target(host="example.com"))
    assert "--profile" not in cmd


def test_build_command_includes_network_robustness_flags():
    target = Target(
        host="example.com", retries=2, connect_timeout=3.0, read_timeout=8.0
    )
    cmd = build_command("certinspect", target)
    assert cmd[cmd.index("--retries") + 1] == "2"
    assert cmd[cmd.index("--connect-timeout") + 1] == "3.0"
    assert cmd[cmd.index("--read-timeout") + 1] == "8.0"


def test_build_command_omits_network_robustness_flags_by_default():
    cmd = build_command("certinspect", Target(host="example.com"))
    assert "--retries" not in cmd
    assert "--connect-timeout" not in cmd
    assert "--read-timeout" not in cmd


def test_build_command_file_target_uses_file_flag():
    cmd = build_command("certinspect", Target(file="/etc/certs/leaf.pem"))
    assert cmd[:2] == ["certinspect", "--file"]
    assert "/etc/certs/leaf.pem" in cmd
    assert "example.com" not in cmd


def test_build_command_file_target_omits_host_only_flags():
    # Config validation rejects this combination on a real config file; built
    # directly here to prove the builder itself drops the host-only flags
    # rather than handing certinspect a --file it would reject with exit 2.
    target = Target(
        file="/etc/certs/leaf.pem",
        verify=True,
        cafile="/etc/ssl/internal-ca.pem",
        port=8443,
        starttls="smtp",
        min_tls_version="TLSv1.2",
        require_revocation_check=True,
        check_legacy_tls=True,
        ip_version=6,
    )
    cmd = build_command("certinspect", target)
    assert "--port" not in cmd
    assert "--starttls" not in cmd
    assert "--min-tls-version" not in cmd
    assert "--require-revocation-check" not in cmd
    assert "--check-legacy-tls" not in cmd
    assert "--ipv6" not in cmd
    # Still-applicable flags are kept.
    assert "--verify" in cmd
    assert "--cafile" in cmd and "/etc/ssl/internal-ca.pem" in cmd


def _fake_run(stdout, returncode):
    def runner(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=args, returncode=returncode, stdout=stdout, stderr=""
        )

    return runner


def test_check_valid(monkeypatch):
    info = [{"days_to_expire": 90, "fingerprint_sha256": "AA:BB"}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 0))
    result = check_target(Target(host="example.com"))
    assert result.status == "VALID"
    assert result.reachable is True
    assert result.fingerprint == "AA:BB"
    assert result.days_to_expire == 90


def test_check_expiring(monkeypatch):
    info = [{"days_to_expire": 10, "fingerprint_sha256": "AA:BB"}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 3))
    result = check_target(Target(host="example.com"))
    assert result.status == "EXPIRING"


def test_check_expired(monkeypatch):
    info = [{"days_to_expire": -5, "fingerprint_sha256": "AA:BB"}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 4))
    result = check_target(Target(host="example.com"))
    assert result.status == "EXPIRED"


def test_check_not_yet_valid(monkeypatch):
    info = [{"days_to_expire": 200, "status": "NOT YET VALID"}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 4))
    result = check_target(Target(host="example.com"))
    assert result.status == "NOT_YET_VALID"
    assert result.reachable is True


def test_check_revoked(monkeypatch):
    info = [{"days_to_expire": 50, "revocation_status": "REVOKED"}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 6))
    result = check_target(Target(host="example.com"))
    assert result.status == "REVOKED"


def test_check_chain_untrusted(monkeypatch):
    info = [{"days_to_expire": 50, "chain_trusted": False}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 6))
    result = check_target(Target(host="example.com"))
    assert result.status == "CHAIN_UNTRUSTED"


def test_check_expired_under_untrusted_chain(monkeypatch):
    # An expired leaf also fails chain verification (exit 6); the expiry is the
    # real root cause and must not be masked as CHAIN_UNTRUSTED.
    info = [{"days_to_expire": -236, "status": "EXPIRED", "chain_trusted": False}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 6))
    result = check_target(Target(host="example.com"))
    assert result.status == "EXPIRED"


def test_check_not_yet_valid_under_untrusted_chain(monkeypatch):
    info = [{"days_to_expire": 200, "status": "NOT YET VALID", "chain_trusted": False}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 6))
    result = check_target(Target(host="example.com"))
    assert result.status == "NOT_YET_VALID"


def test_check_revoked_takes_precedence_over_expiry(monkeypatch):
    info = [{"days_to_expire": -10, "revocation_status": "REVOKED"}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 6))
    result = check_target(Target(host="example.com"))
    assert result.status == "REVOKED"


def test_check_policy_violation(monkeypatch):
    info = [
        {
            "days_to_expire": 300,
            "policy_violations": [
                "total validity 501 days exceeds the 200-day maximum"
            ],
        }
    ]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 9))
    result = check_target(Target(host="example.com", cab_forum=True))
    assert result.status == "POLICY_VIOLATION"
    assert result.reachable is True
    assert result.raw["policy_violations"]


def test_check_unreachable(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _fake_run("", 1))
    result = check_target(Target(host="nope.invalid"))
    assert result.status == "UNREACHABLE"
    assert result.reachable is False


def test_missing_binary(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", boom)
    result = check_target(Target(host="example.com"), bin_path="nope")
    assert result.exit_code == 127
    assert "not found" in (result.error or "")


def test_subprocess_timeout_covers_both_handshakes_and_revocation():
    # verify on: 2 handshakes x (5 + 5) + 180 revocation + 30 slack
    assert subprocess_timeout(Target(host="example.com")) == 230.0


def test_subprocess_timeout_scales_with_retries_and_split_timeouts():
    target = Target(host="example.com", connect_timeout=3, read_timeout=10, retries=2)
    assert subprocess_timeout(target) == 2 * 3 * 13 + 180 + 30


def test_subprocess_timeout_without_verification():
    assert subprocess_timeout(Target(host="example.com", verify=False)) == 40.0


def test_subprocess_timeout_file_target():
    assert subprocess_timeout(Target(file="/tmp/leaf.pem")) == 35.0


def test_subprocess_timeout_adds_the_legacy_tls_probes():
    target = Target(host="example.com", check_legacy_tls=True)
    # 230 (verified default) + 2 probes x (5 + 5)
    assert subprocess_timeout(target) == 250.0


def test_check_passes_the_budget_to_subprocess(monkeypatch):
    seen = {}

    def runner(*args, **kwargs):
        seen["timeout"] = kwargs["timeout"]
        return subprocess.CompletedProcess(args, 0, stdout="[]", stderr="")

    monkeypatch.setattr(subprocess, "run", runner)
    target = Target(host="example.com")
    check_target(target)
    assert seen["timeout"] == subprocess_timeout(target)


def test_unrunnable_binary_is_an_error_result(monkeypatch):
    def boom(*a, **k):
        raise PermissionError("permission denied")

    monkeypatch.setattr(subprocess, "run", boom)
    result = check_target(Target(host="example.com"))
    assert result.status == "ERROR"
    assert result.reachable is False
    assert "permission denied" in (result.error or "")


def test_check_ignores_a_non_object_json_entry(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(["oops"]), 0))
    result = check_target(Target(host="example.com"))
    assert result.status == "VALID"
    assert result.raw == {}


def test_check_file_target(monkeypatch):
    info = [{"days_to_expire": 90, "fingerprint_sha256": "AA:BB"}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 0))
    result = check_target(Target(file="/etc/certs/leaf.pem"))
    assert result.status == "VALID"
    assert result.target.name == "/etc/certs/leaf.pem"


@pytest.mark.parametrize("protocol", ["postgres", "ldap", "mysql"])
def test_build_command_supports_new_starttls_protocols(protocol):
    cmd = build_command("certinspect", Target(host="db.internal", starttls=protocol))
    assert cmd[cmd.index("--starttls") + 1] == protocol


def test_build_command_includes_alpn_and_crl_files():
    target = Target(
        host="example.com",
        alpn=("h2", "http/1.1"),
        crl_files=("/etc/pki/ca.crl", "/etc/pki/inter.crl"),
    )
    cmd = build_command("certinspect", target)
    assert cmd[cmd.index("--alpn") + 1] == "h2,http/1.1"
    crl_indices = [i for i, arg in enumerate(cmd) if arg == "--crl-file"]
    assert [cmd[i + 1] for i in crl_indices] == [
        "/etc/pki/ca.crl",
        "/etc/pki/inter.crl",
    ]


def test_build_command_file_target_omits_alpn_but_keeps_crl_files():
    target = Target(
        file="/etc/certs/leaf.pem",
        alpn=("h2",),
        crl_files=("/etc/pki/ca.crl",),
    )
    cmd = build_command("certinspect", target)
    assert "--alpn" not in cmd
    assert cmd[cmd.index("--crl-file") + 1] == "/etc/pki/ca.crl"


def test_check_extracts_alpn_and_chain_min_expiry_days(monkeypatch):
    info = [
        {
            "days_to_expire": 90,
            "chain_min_expiry_days": 180,
            "alpn": "h2",
            "fingerprint_sha256": "AA:BB",
        }
    ]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 0))
    result = check_target(Target(host="example.com", alpn=("h2", "http/1.1")))
    assert result.alpn == "h2"
    assert result.chain_min_expiry_days == 180


def test_check_ignores_non_int_chain_min_expiry_days(monkeypatch):
    info = [{"days_to_expire": 90, "chain_min_expiry_days": True, "alpn": 123}]
    monkeypatch.setattr(subprocess, "run", _fake_run(json.dumps(info), 0))
    result = check_target(Target(host="example.com"))
    assert result.chain_min_expiry_days is None
    assert result.alpn is None


def test_build_command_includes_pin_sha256():
    cmd = build_command(
        "certinspect", Target(host="example.com", pin_sha256="AA:BB:CC")
    )
    assert cmd[cmd.index("--pin") + 1] == "AA:BB:CC"
