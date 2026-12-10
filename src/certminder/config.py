"""Load and validate the YAML configuration into typed objects."""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from certminder.env import EnvError, interpolate, interpolate_all, load_environment
from certminder.models import DiscoverSource, EventKind, Silence, Target

_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$", re.IGNORECASE)
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# Mirrors certinspect's --profile choices: a named bundle of the opt-in policy
# checks (a plain intensity ladder, not a compliance standard).
_VALID_PROFILES = {"lenient", "standard", "strict"}

# Problem kinds a target may acknowledge via ``expect`` (every alertable kind;
# fingerprint changes and recoveries cannot be suppressed this way).
_ACKNOWLEDGEABLE_PROBLEMS = {k.value for k in EventKind} - {
    EventKind.FINGERPRINT_CHANGED.value,
    EventKind.RECOVERED.value,
}

# Keys a target (or a discover source's shared defaults) may set. 'host' and
# 'file' identify what is being watched; a target needs exactly one, a
# discover source needs neither (its hosts come from CT logs).
_TARGET_KEYS = {
    "host",
    "file",
    "port",
    "verify",
    "days",
    "critical_days",
    "timeout",
    "connect_timeout",
    "read_timeout",
    "retries",
    "starttls",
    "alpn",
    "cafile",
    "capath",
    "crl_files",
    "pin_sha256",
    "not_after_max",
    "cab_forum",
    "require_sct",
    "require_must_staple",
    "require_revocation_check",
    "min_tls_version",
    "check_legacy_tls",
    "ip_version",
    "password_env",
    "profile",
    "expect",
    "label",
}

# Flags that need a live TLS handshake; meaningless (and rejected by
# certinspect itself) for a 'file' target.
_HOST_ONLY_KEYS = {
    "port",
    "starttls",
    "alpn",
    "min_tls_version",
    "require_revocation_check",
    "check_legacy_tls",
    "ip_version",
}

# Flags that only apply to a local certificate file (certinspect rejects them
# for host targets).
_FILE_ONLY_KEYS = {"password_env"}

# Keys that only make sense with chain verification on (certinspect rejects
# them with --no-verify).
_NEEDS_VERIFY_KEYS = {"cafile", "capath", "crl_files", "require_revocation_check"}


class ConfigError(ValueError):
    """Raised when the configuration file is missing or malformed."""


def parse_duration(value: str | int) -> int:
    """Convert a duration like '6h', '30m', '1d' (or an int) into seconds."""
    if isinstance(value, int):
        return value
    match = _DURATION_RE.match(str(value))
    if not match:
        raise ConfigError(
            f"invalid duration {value!r}; use a number with s/m/h/d (e.g. 6h)"
        )
    amount, unit = match.groups()
    return int(amount) * _UNIT_SECONDS[unit.lower()]


@dataclass
class NotifierConfig:
    """Raw notifier settings; interpreted by the notifiers package."""

    type: str
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class Config:
    """The fully parsed certminder configuration."""

    targets: list[Target]
    notifiers: list[NotifierConfig]
    discover_sources: list[DiscoverSource] = field(default_factory=list)
    silences: list[Silence] = field(default_factory=list)
    certinspect_bin: str = "certinspect"
    interval: int = 21600  # 6h
    jitter: int = 0
    state_file: Path = Path("~/.certminder/state.json")
    concurrency: int = 8
    prometheus_file: Path | None = None
    startup_report: bool = True
    renotify_after: int | None = None
    heartbeat: bool = True
    log_format: str = "text"
    failure_threshold: int = 1


def _build_target(raw: dict[str, Any], defaults: dict[str, Any]) -> Target:
    merged = {**defaults, **raw}
    if ("host" in merged) == ("file" in merged):
        raise ConfigError(f"target needs exactly one of 'host' or 'file': {raw!r}")
    unknown = set(merged) - _TARGET_KEYS
    if unknown:
        raise ConfigError(f"unknown target keys {sorted(unknown)} in {raw!r}")
    if "file" in merged:
        # Checked against the target's own entry, not the merged result: a
        # global 'defaults: {port: 443}' is meant for host targets and simply
        # doesn't apply here, it isn't a conflict worth failing on.
        host_only = _HOST_ONLY_KEYS & set(raw)
        if host_only:
            raise ConfigError(
                f"{sorted(host_only)} apply to 'host' targets, not 'file', in {raw!r}"
            )
        password_env = merged.get("password_env")
        if password_env is not None and not (
            isinstance(password_env, str) and _ENV_NAME_RE.fullmatch(password_env)
        ):
            raise ConfigError(
                f"'password_env' must be an environment variable name in {raw!r}"
            )
    else:
        _reject_file_only_keys(raw)
    _validate_values(merged, raw)
    _validate_policy_keys(merged, raw)
    return Target(**merged)


def _reject_file_only_keys(raw: dict[str, Any]) -> None:
    file_only = _FILE_ONLY_KEYS & set(raw)
    if file_only:
        raise ConfigError(
            f"{sorted(file_only)} apply to 'file' targets, not hosts, in {raw!r}"
        )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_positive_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def _validate_values(merged: dict[str, Any], raw: dict[str, Any]) -> None:
    """Reject values certinspect would refuse with exit 2 on every cycle.

    Mutates ``merged["critical_days"]`` when only ``days`` was lowered below
    the default critical window, so ``days: 7`` alone still works.
    """
    port = merged.get("port")
    if port is not None and not (_is_int(port) and 1 <= port <= 65535):
        raise ConfigError(f"'port' must be an integer from 1 to 65535 in {raw!r}")
    for key in ("timeout", "connect_timeout", "read_timeout"):
        value = merged.get(key)
        if value is not None and not _is_positive_number(value):
            raise ConfigError(
                f"{key!r} must be a positive number of seconds in {raw!r}"
            )
    retries = merged.get("retries")
    if retries is not None and not (_is_int(retries) and retries >= 0):
        raise ConfigError(f"'retries' must be an integer >= 0 in {raw!r}")
    for key in ("days", "critical_days", "not_after_max"):
        value = merged.get(key)
        if value is not None and not _is_int(value):
            raise ConfigError(f"{key!r} must be an integer in {raw!r}")
    days = merged.get("days", Target.days)
    if "critical_days" not in merged and days < Target.critical_days:
        merged["critical_days"] = days
    critical_days = merged.get("critical_days", Target.critical_days)
    if critical_days > days:
        raise ConfigError(
            f"'critical_days' ({critical_days}) must not exceed 'days' ({days}) "
            f"in {raw!r}"
        )
    ip_version = merged.get("ip_version")
    if ip_version is not None and (not _is_int(ip_version) or ip_version not in (4, 6)):
        raise ConfigError(f"'ip_version' must be 4 or 6 in {raw!r}")
    for list_key in ("alpn", "crl_files"):
        raw_items = merged.get(list_key)
        if raw_items is not None:
            if not isinstance(raw_items, list) or not all(
                isinstance(item, str) and item.strip() for item in raw_items
            ):
                raise ConfigError(
                    f"{list_key!r} must be a list of non-empty strings in {raw!r}"
                )
            merged[list_key] = tuple(item.strip() for item in raw_items)
    pin = merged.get("pin_sha256")
    if pin is not None:
        if not isinstance(pin, str) or not pin.strip():
            raise ConfigError(f"'pin_sha256' must be a non-empty string in {raw!r}")
        merged["pin_sha256"] = pin.strip()


def _validate_policy_keys(merged: dict[str, Any], raw: dict[str, Any]) -> None:
    """Validate the policy/expect keys shared by targets and discover sources.

    Mutates ``merged["expect"]`` into a tuple in place, matching what
    :class:`~certminder.models.Target` (and :class:`DiscoverSource`, which
    stores it back into ``target_defaults``) expect.
    """
    if merged.get("cab_forum") and merged.get("not_after_max") is not None:
        raise ConfigError(
            f"'cab_forum' and 'not_after_max' are mutually exclusive in {raw!r}"
        )
    if merged.get("verify") is False:
        needs_verify = sorted(
            key
            for key in _NEEDS_VERIFY_KEYS
            if merged.get(key) not in (None, False, (), [])
        )
        if needs_verify:
            raise ConfigError(
                f"{needs_verify} cannot be combined with 'verify: false' in {raw!r}"
            )
    profile = merged.get("profile")
    if profile is not None and profile not in _VALID_PROFILES:
        raise ConfigError(
            f"invalid profile {profile!r} in {raw!r}; "
            f"use one of {sorted(_VALID_PROFILES)}"
        )
    raw_expect = merged.get("expect")
    if raw_expect is not None:
        if not isinstance(raw_expect, list):
            raise ConfigError(f"'expect' must be a list of problem kinds in {raw!r}")
        unknown_kinds = set(raw_expect) - _ACKNOWLEDGEABLE_PROBLEMS
        if unknown_kinds:
            raise ConfigError(
                f"unknown 'expect' problem kind(s) {sorted(unknown_kinds)} in "
                f"{raw!r}; use one of {sorted(_ACKNOWLEDGEABLE_PROBLEMS)}"
            )
        merged["expect"] = tuple(raw_expect)


def _build_discover_source(
    raw: dict[str, Any], defaults: dict[str, Any]
) -> DiscoverSource:
    """Build a :class:`DiscoverSource` from a ``discover:`` entry.

    ``defaults`` (the config's top-level ``defaults:``) seeds the per-target
    settings applied to every host discovered under this domain, same as for a
    static target; any key on the entry itself overrides it.
    """
    if "domain" not in raw:
        raise ConfigError(f"discover entry is missing required 'domain': {raw!r}")
    merged = {**defaults, **raw}
    domain = merged.pop("domain")
    discover_timeout = merged.pop("discover_timeout", 30.0)
    unknown = set(merged) - (_TARGET_KEYS - {"host", "file"})
    if unknown:
        raise ConfigError(f"unknown discover keys {sorted(unknown)} in {raw!r}")
    if not _is_positive_number(discover_timeout):
        raise ConfigError(
            f"'discover_timeout' must be a positive number of seconds in {raw!r}"
        )
    _reject_file_only_keys(raw)
    # Discovered hosts never read a file: drop a password_env inherited from defaults.
    merged.pop("password_env", None)
    _validate_values(merged, raw)
    _validate_policy_keys(merged, raw)
    return DiscoverSource(
        domain=domain,
        discover_timeout=float(discover_timeout),
        target_defaults=merged,
    )


def _build_group_targets(
    raw_groups: list[Any], defaults: dict[str, Any]
) -> list[Target]:
    """Build the targets contributed by the config's ``groups:`` entries.

    Group-level keys (other than ``name``/``targets``) are shared defaults for
    the group's targets: global defaults < group settings < per-target.
    """
    targets: list[Target] = []
    for index, group in enumerate(raw_groups, start=1):
        if not isinstance(group, dict):
            raise ConfigError(f"group #{index} must be a mapping")
        group_targets = group.get("targets")
        if not group_targets:
            raise ConfigError(f"group {group.get('name', index)!r} has no targets")
        group_defaults = {
            **defaults,
            **{k: v for k, v in group.items() if k not in ("name", "targets")},
        }
        targets += [_build_target(t, group_defaults) for t in group_targets]
    return targets


def _build_discover_sources(
    raw_discover: list[Any], defaults: dict[str, Any]
) -> list[DiscoverSource]:
    """Build the config's ``discover:`` entries into :class:`DiscoverSource`."""
    sources = []
    for index, entry in enumerate(raw_discover, start=1):
        if not isinstance(entry, dict):
            raise ConfigError(f"discover entry #{index} must be a mapping")
        sources.append(_build_discover_source(entry, defaults))
    return sources


def _parse_silence_until(value: Any, index: int) -> float:
    """Parse a timezone-aware ISO-8601 timestamp (or YAML datetime) to epoch."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.strip())
        except ValueError as exc:
            raise ConfigError(
                f"silence #{index} has invalid 'until' timestamp {value!r}; "
                "use ISO-8601 with timezone (e.g. '2026-12-10T00:00:00Z')"
            ) from exc
    else:
        raise ConfigError(
            f"silence #{index} 'until' must be an ISO-8601 timestamp with timezone"
        )
    if dt.tzinfo is None:
        raise ConfigError(
            f"silence #{index} 'until' must include a timezone (e.g. 'Z' or '+00:00')"
        )
    return dt.timestamp()


def _build_silences(raw_silences: list[Any]) -> list[Silence]:
    """Validate and parse top-level ``silences:`` maintenance windows."""
    silences: list[Silence] = []
    for index, entry in enumerate(raw_silences, start=1):
        if not isinstance(entry, dict):
            raise ConfigError(f"silence #{index} must be a mapping")
        target = entry.get("target")
        if not isinstance(target, str) or not target.strip():
            raise ConfigError(f"silence #{index} requires a non-empty 'target'")
        if "until" not in entry:
            raise ConfigError(f"silence #{index} is missing required 'until'")
        until = _parse_silence_until(entry["until"], index)
        raw_kinds = entry.get("kinds")
        kinds: tuple[str, ...] = ()
        if raw_kinds is not None:
            if not isinstance(raw_kinds, list):
                raise ConfigError(f"silence #{index} 'kinds' must be a list")
            unknown_kinds = set(raw_kinds) - _ACKNOWLEDGEABLE_PROBLEMS
            if unknown_kinds:
                raise ConfigError(
                    f"silence #{index} has unknown kinds {sorted(unknown_kinds)}; "
                    f"use one of {sorted(_ACKNOWLEDGEABLE_PROBLEMS)}"
                )
            kinds = tuple(raw_kinds)
        reason = str(entry.get("reason", ""))
        silences.append(
            Silence(target=target.strip(), until=until, kinds=kinds, reason=reason)
        )
    return silences


def _build_notifiers(raw_notifiers: list[dict[str, Any]]) -> list[NotifierConfig]:
    """Build the config's ``notifiers:`` entries, defaulting to a console sink."""
    notifiers = []
    for index, entry in enumerate(raw_notifiers or [{"type": "console"}], start=1):
        if not isinstance(entry, dict) or "type" not in entry:
            # Only key names: the values may be secrets already resolved from ${VAR}.
            keys = ", ".join(sorted(entry)) if isinstance(entry, dict) else "none"
            raise ConfigError(f"notifier #{index} is missing 'type' (keys: {keys})")
        options = {k: v for k, v in entry.items() if k != "type"}
        notifiers.append(NotifierConfig(type=entry["type"], options=options))
    return notifiers


def _export_password_vars(targets: list[Target], env: dict[str, str]) -> None:
    """Check each ``password_env`` is set and visible to certinspect.

    certinspect reads the PKCS#12 passphrase from its own environment, which it
    inherits from ``os.environ``; a variable defined only in the ``.env``
    secrets file is copied there, never onto the command line.
    """
    for target in targets:
        name = target.password_env
        if name is None or target.file is None:
            continue
        if name not in env:
            raise ConfigError(
                f"password_env variable {name!r} for {target.name} is not set"
            )
        os.environ.setdefault(name, env[name])


def load_config(path: str | Path) -> Config:
    """Read, parse and validate the configuration at ``path``."""
    path = Path(path).expanduser()
    if not path.is_file():
        raise ConfigError(f"config file not found: {path}")

    try:
        data = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as exc:  # pragma: no cover - passthrough
        raise ConfigError(f"could not parse YAML: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError("top-level configuration must be a mapping")

    # secrets_file itself is resolved against the real environment only: the
    # .env file it points at doesn't exist yet to resolve it against.
    raw_secrets_file = data.get("secrets_file")
    try:
        secrets_file = (
            interpolate(raw_secrets_file, dict(os.environ))
            if isinstance(raw_secrets_file, str)
            else raw_secrets_file
        )
        env = load_environment(path, secrets_file)
        data = interpolate_all(data, env)
    except EnvError as exc:
        raise ConfigError(str(exc)) from exc

    defaults = data.get("defaults") or {}
    targets = [_build_target(t, defaults) for t in data.get("targets") or []]
    targets += _build_group_targets(data.get("groups") or [], defaults)
    discover_sources = _build_discover_sources(data.get("discover") or [], defaults)

    if not targets and not discover_sources:
        raise ConfigError("at least one target or discover entry is required")
    _export_password_vars(targets, env)

    notifiers = _build_notifiers(data.get("notifiers"))
    silences = _build_silences(data.get("silences") or [])

    interval = parse_duration(data.get("interval", "6h"))
    if interval <= 0:
        raise ConfigError(f"'interval' must be positive, got {interval}s")
    jitter = parse_duration(data.get("jitter", 0))
    if jitter < 0:
        raise ConfigError(f"'jitter' must be >= 0, got {jitter}s")
    log_format = data.get("log_format", "text")
    if log_format not in ("text", "json"):
        raise ConfigError(f"'log_format' must be 'text' or 'json', got {log_format!r}")
    try:
        concurrency = int(data.get("concurrency", 8))
    except (TypeError, ValueError) as exc:
        raise ConfigError(
            f"'concurrency' must be an integer, got {data['concurrency']!r}"
        ) from exc
    if concurrency < 1:
        raise ConfigError(f"'concurrency' must be at least 1, got {concurrency}")

    return Config(
        targets=targets,
        notifiers=notifiers,
        discover_sources=discover_sources,
        silences=silences,
        certinspect_bin=data.get("certinspect_bin", "certinspect"),
        interval=interval,
        jitter=jitter,
        state_file=Path(
            data.get("state_file", "~/.certminder/state.json")
        ).expanduser(),
        concurrency=concurrency,
        prometheus_file=(
            Path(data["prometheus_file"]).expanduser()
            if data.get("prometheus_file")
            else None
        ),
        startup_report=bool(data.get("startup_report", True)),
        renotify_after=(
            parse_duration(data["renotify_after"])
            if data.get("renotify_after")
            else None
        ),
        heartbeat=bool(data.get("heartbeat", True)),
        log_format=log_format,
        failure_threshold=max(1, int(data.get("failure_threshold", 1))),
    )
