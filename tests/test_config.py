"""Tests for configuration parsing and validation."""

from __future__ import annotations

import os

import pytest

from certminder.config import ConfigError, load_config, parse_duration


@pytest.mark.parametrize(
    "text,seconds",
    [("30s", 30), ("5m", 300), ("6h", 21600), ("1d", 86400), (45, 45)],
)
def test_parse_duration(text, seconds):
    assert parse_duration(text) == seconds


def test_parse_duration_invalid():
    with pytest.raises(ConfigError):
        parse_duration("soon")


def _write(tmp_path, text):
    path = tmp_path / "certminder.yml"
    path.write_text(text)
    return path


def test_load_minimal_config(tmp_path):
    path = _write(
        tmp_path,
        """
        interval: 2h
        defaults:
          days: 20
        targets:
          - host: example.com
          - host: api.example.com
            port: 8443
            label: API
        """,
    )
    config = load_config(path)
    assert config.interval == 7200
    assert len(config.targets) == 2
    assert config.targets[0].days == 20  # inherited from defaults
    assert config.targets[1].port == 8443
    assert config.targets[1].name == "api.example.com:8443 (API)"
    # default notifier is console
    assert config.notifiers[0].type == "console"


def test_target_override_beats_default(tmp_path):
    path = _write(
        tmp_path,
        """
        defaults:
          days: 30
        targets:
          - host: example.com
            days: 7
        """,
    )
    config = load_config(path)
    assert config.targets[0].days == 7


def test_missing_targets_is_error(tmp_path):
    path = _write(tmp_path, "interval: 1h\n")
    with pytest.raises(ConfigError):
        load_config(path)


@pytest.mark.parametrize(
    "setting,message",
    [
        ("interval: 0s", "'interval' must be positive"),
        ("interval: -5", "'interval' must be positive"),
        ("concurrency: 0", "'concurrency' must be at least 1"),
        ("concurrency: many", "'concurrency' must be an integer"),
    ],
)
def test_invalid_interval_or_concurrency_is_error(tmp_path, setting, message):
    path = _write(tmp_path, f"{setting}\ntargets:\n  - host: example.com\n")
    with pytest.raises(ConfigError, match=message):
        load_config(path)


def test_unknown_target_key_is_error(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            bogus: 1
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_cab_forum_target_key(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            cab_forum: true
          - host: api.example.com
            not_after_max: 47
        """,
    )
    config = load_config(path)
    assert config.targets[0].cab_forum is True
    assert config.targets[1].not_after_max == 47


def test_new_policy_target_keys(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            require_sct: true
            require_must_staple: true
            require_revocation_check: true
            min_tls_version: TLSv1.2
        """,
    )
    config = load_config(path)
    target = config.targets[0]
    assert target.require_sct is True
    assert target.require_must_staple is True
    assert target.require_revocation_check is True
    assert target.min_tls_version == "TLSv1.2"


def test_cab_forum_and_not_after_max_conflict(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            cab_forum: true
            not_after_max: 47
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


@pytest.mark.parametrize(
    "setting",
    ["cafile: /etc/ca.pem", "capath: /etc/certs", "require_revocation_check: true"],
)
def test_verify_false_rejects_settings_that_need_verification(tmp_path, setting):
    path = _write(
        tmp_path,
        f"""
        targets:
          - host: example.com
            verify: false
            {setting}
        """,
    )
    with pytest.raises(ConfigError, match="verify: false"):
        load_config(path)


def test_verify_false_alone_is_accepted(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: internal.example
            verify: false
        """,
    )
    assert load_config(path).targets[0].verify is False


def test_profile_target_key(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            profile: standard
        """,
    )
    config = load_config(path)
    assert config.targets[0].profile == "standard"


def test_invalid_profile_is_error(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            profile: paranoid
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_startup_report_defaults_true_and_can_be_disabled(tmp_path):
    default = load_config(_write(tmp_path, "targets:\n  - host: example.com\n"))
    assert default.startup_report is True

    off = _write(
        tmp_path,
        """
        startup_report: false
        targets:
          - host: example.com
        """,
    )
    assert load_config(off).startup_report is False


def test_renotify_after_and_heartbeat_options(tmp_path):
    cfg = load_config(
        _write(
            tmp_path,
            """
            renotify_after: 12h
            heartbeat: false
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.renotify_after == 12 * 3600
    assert cfg.heartbeat is False

    default = load_config(_write(tmp_path, "targets:\n  - host: example.com\n"))
    assert default.renotify_after is None
    assert default.heartbeat is True


def test_expect_target_key(tmp_path):
    cfg = load_config(
        _write(
            tmp_path,
            """
            targets:
              - host: example.com
                expect: [chain_untrusted, hostname_mismatch]
            """,
        )
    )
    assert cfg.targets[0].expect == ("chain_untrusted", "hostname_mismatch")


def test_invalid_expect_kind_is_error(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            expect: [bogus_problem]
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_missing_file_is_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.yml")


def test_groups_apply_shared_settings(tmp_path):
    path = _write(
        tmp_path,
        """
        defaults:
          days: 30
        groups:
          - name: Internal PKI
            cafile: /etc/certminder/internal-ca.pem
            verify: true
            targets:
              - host: iap.internal.lan
              - host: trustapp.internal.lan
                cafile: /etc/certminder/other-ca.pem
        """,
    )
    config = load_config(path)
    by_host = {t.host: t for t in config.targets}
    # Group setting is inherited...
    assert by_host["iap.internal.lan"].cafile == "/etc/certminder/internal-ca.pem"
    assert by_host["iap.internal.lan"].days == 30  # global default still applies
    # ...but a per-target value overrides the group.
    assert by_host["trustapp.internal.lan"].cafile == "/etc/certminder/other-ca.pem"


def test_groups_and_top_level_targets_coexist(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: public.example.com
        groups:
          - name: Internal
            cafile: /etc/certminder/internal-ca.pem
            targets:
              - host: private.internal.lan
        """,
    )
    config = load_config(path)
    by_host = {t.host: t for t in config.targets}
    assert by_host["public.example.com"].cafile is None
    assert by_host["private.internal.lan"].cafile == "/etc/certminder/internal-ca.pem"


def test_group_without_targets_is_error(tmp_path):
    path = _write(
        tmp_path,
        """
        groups:
          - name: Empty
            cafile: /etc/certminder/internal-ca.pem
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_only_groups_no_top_level_targets_is_valid(tmp_path):
    path = _write(
        tmp_path,
        """
        groups:
          - name: Internal
            targets:
              - host: private.internal.lan
        """,
    )
    config = load_config(path)
    assert len(config.targets) == 1


def test_failure_threshold_parses(tmp_path):
    path = _write(
        tmp_path,
        """
        failure_threshold: 3
        targets:
          - host: example.com
        """,
    )
    assert load_config(path).failure_threshold == 3


def test_failure_threshold_defaults_to_one(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
        """,
    )
    assert load_config(path).failure_threshold == 1


def test_network_robustness_keys_accepted(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            retries: 2
            connect_timeout: 3
            read_timeout: 8
        """,
    )
    t = load_config(path).targets[0]
    assert t.retries == 2
    assert t.connect_timeout == 3
    assert t.read_timeout == 8


def test_braced_var_reads_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("SMTP_PASS", "s3cret")
    cfg = load_config(
        _write(
            tmp_path,
            """
            notifiers:
              - type: email
                password: ${SMTP_PASS}
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.notifiers[0].options["password"] == "s3cret"


def test_bare_var_reads_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("SMTP_PASS", "s3cret")
    cfg = load_config(
        _write(
            tmp_path,
            """
            notifiers:
              - type: email
                password: $SMTP_PASS
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.notifiers[0].options["password"] == "s3cret"


def test_alpn_and_crl_files_parse(tmp_path):
    cfg = load_config(
        _write(
            tmp_path,
            """
            targets:
              - host: example.com
                alpn: [h2, http/1.1]
                crl_files: [/etc/pki/root.crl, /etc/pki/inter.crl]
            """,
        )
    )
    t = cfg.targets[0]
    assert t.alpn == ("h2", "http/1.1")
    assert t.crl_files == ("/etc/pki/root.crl", "/etc/pki/inter.crl")


def test_alpn_rejected_on_file_target(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - file: /etc/certs/leaf.pem
            alpn: [h2]
        """,
    )
    with pytest.raises(ConfigError, match="alpn"):
        load_config(path)


def test_crl_files_rejected_with_verify_false(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            verify: false
            crl_files: [/etc/pki/root.crl]
        """,
    )
    with pytest.raises(ConfigError, match="crl_files"):
        load_config(path)


@pytest.mark.parametrize(
    "snippet",
    [
        "alpn: h2",
        "alpn: ['']",
        "crl_files: /etc/pki/a.crl",
        "crl_files: ['  ']",
    ],
)
def test_invalid_alpn_or_crl_files_rejected(tmp_path, snippet):
    path = _write(
        tmp_path,
        f"targets:\n  - host: example.com\n    {snippet}\n",
    )
    with pytest.raises(ConfigError, match="list of non-empty strings"):
        load_config(path)


def test_jitter_parses_and_rejects_negative(tmp_path):
    cfg = load_config(_write(tmp_path, "jitter: 5m\ntargets:\n  - host: example.com\n"))
    assert cfg.jitter == 300
    with pytest.raises(ConfigError, match="jitter"):
        load_config(_write(tmp_path, "jitter: -1\ntargets:\n  - host: example.com\n"))


def test_pin_sha256_and_log_format_and_silences(tmp_path):
    cfg = load_config(
        _write(
            tmp_path,
            """
            log_format: json
            silences:
              - target: "*.staging.example.com:*"
                until: "2026-12-31T23:59:59Z"
                kinds: [expired, unreachable]
                reason: planned cutover
            targets:
              - host: example.com
                pin_sha256: AA:BB:CC
            """,
        )
    )
    assert cfg.log_format == "json"
    assert cfg.targets[0].pin_sha256 == "AA:BB:CC"
    assert len(cfg.silences) == 1
    assert cfg.silences[0].kinds == ("expired", "unreachable")
    assert cfg.silences[0].reason == "planned cutover"


def test_silence_rejects_naive_timestamp_and_bad_log_format(tmp_path):
    with pytest.raises(ConfigError, match="timezone"):
        load_config(
            _write(
                tmp_path,
                """
                silences:
                  - target: "example.com:443"
                    until: "2026-12-31T23:59:59"
                targets:
                  - host: example.com
                """,
            )
        )
    with pytest.raises(ConfigError, match="log_format"):
        load_config(
            _write(tmp_path, "log_format: xml\ntargets:\n  - host: example.com\n")
        )


def test_missing_variable_is_error(tmp_path, monkeypatch):
    monkeypatch.delenv("NO_SUCH_SECRET", raising=False)
    path = _write(
        tmp_path,
        """
        notifiers:
          - type: slack
            webhook_url: ${NO_SUCH_SECRET}
        targets:
          - host: example.com
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_var_resolves_inside_nested_headers(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBHOOK_TOKEN", "abc123")
    cfg = load_config(
        _write(
            tmp_path,
            """
            notifiers:
              - type: webhook
                url: https://example.com/hook
                headers:
                  Authorization: "Bearer ${WEBHOOK_TOKEN}"
            targets:
              - host: example.com
            """,
        )
    )
    headers = cfg.notifiers[0].options["headers"]
    assert headers["Authorization"] == "Bearer abc123"


def test_var_resolves_inside_list_items(tmp_path, monkeypatch):
    monkeypatch.setenv("OPS_EMAIL", "ops@example.com")
    cfg = load_config(
        _write(
            tmp_path,
            """
            notifiers:
              - type: email
                host: smtp.example.com
                from_addr: alerts@example.com
                to: ["${OPS_EMAIL}"]
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.notifiers[0].options["to"] == ["ops@example.com"]


def test_double_dollar_is_literal_dollar(tmp_path, monkeypatch):
    cfg = load_config(
        _write(
            tmp_path,
            """
            notifiers:
              - type: email
                password: "pa$$word"
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.notifiers[0].options["password"] == "pa$word"


def test_var_resolves_in_target_fields(tmp_path, monkeypatch):
    monkeypatch.setenv("TARGET_HOST", "internal.example.com")
    cfg = load_config(
        _write(
            tmp_path,
            """
            targets:
              - host: ${TARGET_HOST}
                label: prod-${TARGET_HOST}
            """,
        )
    )
    assert cfg.targets[0].host == "internal.example.com"
    assert cfg.targets[0].label == "prod-internal.example.com"


def test_var_resolves_in_top_level_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("STATE_DIR", str(tmp_path / "state"))
    cfg = load_config(
        _write(
            tmp_path,
            """
            state_file: ${STATE_DIR}/state.json
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.state_file == (tmp_path / "state" / "state.json")


def test_secrets_file_path_resolves_against_real_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETS_NAME", "secrets.env")
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    (tmp_path / "secrets.env").write_text("SMTP_PASSWORD=explicit-secret\n")
    cfg = load_config(
        _write(
            tmp_path,
            """
            secrets_file: ${SECRETS_NAME}
            notifiers:
              - type: email
                password: ${SMTP_PASSWORD}
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.notifiers[0].options["password"] == "explicit-secret"


def test_env_file_next_to_config_supplies_variable(tmp_path, monkeypatch):
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    (tmp_path / ".env").write_text(
        "SLACK_WEBHOOK_URL=https://hooks.example/from-file\n"
    )
    cfg = load_config(
        _write(
            tmp_path,
            """
            notifiers:
              - type: slack
                webhook_url: ${SLACK_WEBHOOK_URL}
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.notifiers[0].options["webhook_url"] == "https://hooks.example/from-file"


def test_real_environment_overrides_env_file(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text(
        "SLACK_WEBHOOK_URL=https://hooks.example/from-file\n"
    )
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.example/from-environment")
    cfg = load_config(
        _write(
            tmp_path,
            """
            notifiers:
              - type: slack
                webhook_url: ${SLACK_WEBHOOK_URL}
            targets:
              - host: example.com
            """,
        )
    )
    assert (
        cfg.notifiers[0].options["webhook_url"]
        == "https://hooks.example/from-environment"
    )


def test_env_file_preserves_case_and_strips_quotes(tmp_path, monkeypatch):
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    (tmp_path / ".env").write_text('SMTP_PASSWORD="pa%word"\n')
    cfg = load_config(
        _write(
            tmp_path,
            """
            notifiers:
              - type: email
                password: ${SMTP_PASSWORD}
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.notifiers[0].options["password"] == "pa%word"


def test_env_file_skips_blank_lines_and_comments(tmp_path, monkeypatch):
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    (tmp_path / ".env").write_text("# a comment\n\nSMTP_PASSWORD=s3cret\n")
    cfg = load_config(
        _write(
            tmp_path,
            """
            notifiers:
              - type: email
                password: ${SMTP_PASSWORD}
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.notifiers[0].options["password"] == "s3cret"


def test_explicit_secrets_file_relative_to_config(tmp_path, monkeypatch):
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    (tmp_path / "secrets.env").write_text("SMTP_PASSWORD=explicit-secret\n")
    cfg = load_config(
        _write(
            tmp_path,
            """
            secrets_file: secrets.env
            notifiers:
              - type: email
                password: ${SMTP_PASSWORD}
            targets:
              - host: example.com
            """,
        )
    )
    assert cfg.notifiers[0].options["password"] == "explicit-secret"


def test_missing_explicit_secrets_file_is_error(tmp_path):
    path = _write(
        tmp_path,
        """
        secrets_file: nope.env
        targets:
          - host: example.com
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_env_file_without_equals_is_error(tmp_path):
    (tmp_path / ".env").write_text("oops-no-equals\n")
    path = _write(
        tmp_path,
        """
        notifiers:
          - type: email
            password: ${SMTP_PASSWORD}
        targets:
          - host: example.com
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_file_target_key(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - file: /etc/certs/leaf.pem
            label: Vendored leaf
        """,
    )
    config = load_config(path)
    assert config.targets[0].file == "/etc/certs/leaf.pem"
    assert config.targets[0].host is None
    assert config.targets[0].name == "/etc/certs/leaf.pem (Vendored leaf)"


def test_target_needs_host_or_file(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - label: neither host nor file
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_target_rejects_host_and_file_together(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            file: /etc/certs/leaf.pem
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


@pytest.mark.parametrize(
    "key,value",
    [("port", 8443), ("starttls", "smtp"), ("min_tls_version", "TLSv1.2")],
)
def test_file_target_rejects_host_only_keys(tmp_path, key, value):
    path = _write(
        tmp_path,
        f"""
        targets:
          - file: /etc/certs/leaf.pem
            {key}: {value!r}
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_file_target_rejects_require_revocation_check(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - file: /etc/certs/leaf.pem
            require_revocation_check: true
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_file_target_ignores_inherited_host_only_default(tmp_path):
    # A global 'defaults: {port: ...}' is meant for host targets; a file
    # target inheriting it is not a conflict (regression: it used to be).
    path = _write(
        tmp_path,
        """
        defaults:
          port: 443
        targets:
          - host: example.com
          - file: /etc/certs/leaf.pem
        """,
    )
    config = load_config(path)
    by_name = {t.name: t for t in config.targets}
    assert by_name["/etc/certs/leaf.pem"].file == "/etc/certs/leaf.pem"


def test_discover_source_parses(tmp_path):
    path = _write(
        tmp_path,
        """
        discover:
          - domain: example.com
            discover_timeout: 10
            verify: false
        targets:
          - host: static.example.com
        """,
    )
    config = load_config(path)
    assert len(config.discover_sources) == 1
    source = config.discover_sources[0]
    assert source.domain == "example.com"
    assert source.discover_timeout == 10.0
    assert source.target_defaults == {"verify": False}


def test_discover_source_inherits_global_defaults(tmp_path):
    path = _write(
        tmp_path,
        """
        defaults:
          days: 45
        discover:
          - domain: example.com
        targets:
          - host: static.example.com
        """,
    )
    config = load_config(path)
    assert config.discover_sources[0].target_defaults["days"] == 45


def test_discover_without_targets_is_valid(tmp_path):
    path = _write(
        tmp_path,
        """
        discover:
          - domain: example.com
        """,
    )
    config = load_config(path)
    assert config.targets == []
    assert len(config.discover_sources) == 1


def test_discover_missing_domain_is_error(tmp_path):
    path = _write(
        tmp_path,
        """
        discover:
          - discover_timeout: 10
        targets:
          - host: static.example.com
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_discover_unknown_key_is_error(tmp_path):
    path = _write(
        tmp_path,
        """
        discover:
          - domain: example.com
            bogus: 1
        targets:
          - host: static.example.com
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_discover_rejects_host_or_file_key(tmp_path):
    path = _write(
        tmp_path,
        """
        discover:
          - domain: example.com
            host: not-allowed.example.com
        targets:
          - host: static.example.com
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_no_targets_and_no_discover_is_error(tmp_path):
    path = _write(tmp_path, "interval: 1h\n")
    with pytest.raises(ConfigError):
        load_config(path)


def test_notifier_error_does_not_echo_resolved_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("SMTP_PASS", "s3cr3t-value")
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
        notifiers:
          - host: smtp.example.com
            password: ${SMTP_PASS}
        """,
    )
    with pytest.raises(ConfigError) as excinfo:
        load_config(path)
    message = str(excinfo.value)
    assert "s3cr3t-value" not in message
    assert "notifier #1 is missing 'type'" in message
    assert "password" in message


@pytest.mark.parametrize(
    "setting,message",
    [
        ("port: 0", "'port' must be an integer from 1 to 65535"),
        ("port: 70000", "'port' must be an integer from 1 to 65535"),
        ("timeout: 0", "'timeout' must be a positive number"),
        ("connect_timeout: -1", "'connect_timeout' must be a positive number"),
        ("read_timeout: .inf", "'read_timeout' must be a positive number"),
        ("retries: -1", "'retries' must be an integer >= 0"),
        ("days: soon", "'days' must be an integer"),
        (
            "critical_days: 40",
            "'critical_days' \\(40\\) must not exceed 'days' \\(30\\)",
        ),
        ("ip_version: 5", "'ip_version' must be 4 or 6"),
    ],
)
def test_values_certinspect_would_reject_fail_at_load(tmp_path, setting, message):
    path = _write(tmp_path, f"targets:\n  - host: example.com\n    {setting}\n")
    with pytest.raises(ConfigError, match=message):
        load_config(path)


def test_lowering_days_alone_lowers_the_critical_window(tmp_path):
    path = _write(tmp_path, "targets:\n  - host: example.com\n    days: 7\n")
    target = load_config(path).targets[0]
    assert (target.days, target.critical_days) == (7, 7)


def test_invalid_discover_timeout_is_error(tmp_path):
    path = _write(
        tmp_path, "discover:\n  - domain: example.com\n    discover_timeout: 0\n"
    )
    with pytest.raises(ConfigError, match="'discover_timeout' must be a positive"):
        load_config(path)


def test_legacy_tls_and_ip_version_target_keys(tmp_path):
    path = _write(
        tmp_path,
        """
        targets:
          - host: example.com
            check_legacy_tls: true
            ip_version: 6
        """,
    )
    target = load_config(path).targets[0]
    assert target.check_legacy_tls is True
    assert target.ip_version == 6


@pytest.mark.parametrize("key,value", [("check_legacy_tls", True), ("ip_version", 4)])
def test_file_target_rejects_new_host_only_keys(tmp_path, key, value):
    path = _write(
        tmp_path,
        f"targets:\n  - file: /etc/certs/leaf.pem\n    {key}: {str(value).lower()}\n",
    )
    with pytest.raises(ConfigError, match="apply to 'host' targets"):
        load_config(path)


def test_password_env_from_env_file_reaches_certinspect(tmp_path, monkeypatch):
    environ = {k: v for k, v in os.environ.items() if k != "P12_PASSWORD"}
    monkeypatch.setattr(os, "environ", environ)
    (tmp_path / ".env").write_text("P12_PASSWORD=s3cr3t\n")
    path = _write(
        tmp_path,
        """
        targets:
          - file: /etc/certs/bundle.p12
            password_env: P12_PASSWORD
        """,
    )
    target = load_config(path).targets[0]
    assert target.password_env == "P12_PASSWORD"
    assert environ["P12_PASSWORD"] == "s3cr3t"


def test_unset_password_env_is_error(tmp_path, monkeypatch):
    monkeypatch.delenv("P12_PASSWORD", raising=False)
    path = _write(
        tmp_path,
        "targets:\n  - file: /etc/certs/bundle.p12\n    password_env: P12_PASSWORD\n",
    )
    with pytest.raises(ConfigError, match="'P12_PASSWORD' for /etc/certs/bundle.p12"):
        load_config(path)


@pytest.mark.parametrize(
    "entry",
    [
        "targets:\n  - host: example.com\n    password_env: P\n",
        "discover:\n  - domain: example.com\n    password_env: P\n",
    ],
)
def test_password_env_is_rejected_for_hosts(tmp_path, entry):
    with pytest.raises(ConfigError, match="apply to 'file' targets"):
        load_config(_write(tmp_path, entry))


def test_password_env_must_be_a_variable_name(tmp_path):
    path = _write(
        tmp_path,
        "targets:\n  - file: /etc/certs/bundle.p12\n    password_env: not-a-name\n",
    )
    with pytest.raises(ConfigError, match="must be an environment variable name"):
        load_config(path)
