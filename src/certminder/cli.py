"""Command-line entry point for certminder.

Subcommands:
    once         run a single inspection cycle and exit (ideal for cron)
    run          run continuously, sleeping ``interval`` between cycles (daemon)
    report       print the current problems from the last cycle's saved state
    validate     check the configuration and notifiers without running a cycle
    test-notify  send a synthetic test event to configured notifiers
    check        inspect a single host or local file ad hoc, ignoring the
                 config's targets
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from certminder import __version__
from certminder.config import Config, ConfigError, load_config
from certminder.engine import check_target
from certminder.models import Event, EventKind, Severity, Status, Target, alert_kind
from certminder.notifiers import Notifier, unwrap_notifier
from certminder.scheduler import build_notifiers, run_loop, run_once
from certminder.state import StateStore

_STARTER_CONFIG = """\
# Minimal certminder configuration.
# Run `certminder validate -c certminder.yml` to verify,
# `certminder once -c certminder.yml` for a single cycle, or
# `certminder run -c certminder.yml` to run as a daemon.
interval: 6h
state_file: ~/.certminder/state.json

defaults:
  verify: true
  days: 30
  critical_days: 15
  retries: 2

notifiers:
  - type: console

targets:
  - host: example.com
"""


def _resolve_config_path(explicit: str | None) -> str | None:
    """Resolve ``-c`` > ``CERTMINDER_CONFIG`` > ``./certminder.yml``."""
    if explicit:
        return explicit
    from_env = os.environ.get("CERTMINDER_CONFIG")
    if from_env:
        return from_env
    default = Path("certminder.yml")
    if default.is_file():
        return str(default)
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="certminder",
        description="Continuously monitor TLS certificates and alert on changes.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_once = sub.add_parser("once", help="run a single inspection cycle and exit")
    p_once.add_argument(
        "-c",
        "--config",
        help="path to certminder.yml (defaults to $CERTMINDER_CONFIG or ./certminder.yml)",
    )
    p_once.add_argument(
        "--json",
        action="store_true",
        help="print a JSON summary of the cycle to stdout",
    )

    p_run = sub.add_parser("run", help="run continuously as a daemon")
    p_run.add_argument(
        "-c",
        "--config",
        help="path to certminder.yml (defaults to $CERTMINDER_CONFIG or ./certminder.yml)",
    )
    p_run.add_argument(
        "--log-format",
        choices=("text", "json"),
        help="override daemon log format (text or json)",
    )

    p_report = sub.add_parser(
        "report", help="print the current problems from the last cycle's state"
    )
    p_report.add_argument(
        "-c",
        "--config",
        help="path to certminder.yml (defaults to $CERTMINDER_CONFIG or ./certminder.yml)",
    )
    p_report.add_argument(
        "--json", action="store_true", help="print a JSON report instead of text"
    )

    p_validate = sub.add_parser(
        "validate",
        help="validate the configuration and notifiers without running checks",
    )
    p_validate.add_argument(
        "-c",
        "--config",
        help="path to certminder.yml (defaults to $CERTMINDER_CONFIG or ./certminder.yml)",
    )

    p_test_notify = sub.add_parser(
        "test-notify",
        help="send a test notification to configured notifier(s)",
    )
    p_test_notify.add_argument(
        "-c",
        "--config",
        help="path to certminder.yml (defaults to $CERTMINDER_CONFIG or ./certminder.yml)",
    )
    p_test_notify.add_argument(
        "--notifier",
        help="only test notifiers of this type (e.g. slack, email, webhook, console)",
    )

    p_init = sub.add_parser(
        "init",
        help="write a minimal starter certminder.yml",
    )
    p_init.add_argument(
        "path",
        nargs="?",
        default="certminder.yml",
        help="destination file path (default: certminder.yml)",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="overwrite the destination file if it already exists",
    )

    p_check = sub.add_parser(
        "check", help="inspect one host or local certificate file ad hoc"
    )
    p_check.add_argument("host", nargs="?", help="omit when using --file")
    p_check.add_argument("--file", help="inspect a local certificate instead of a host")
    p_check.add_argument(
        "--password-env",
        metavar="VAR",
        help="environment variable holding the passphrase of a PKCS#12 --file",
    )
    p_check.add_argument("--port", type=int, default=443)
    p_check.add_argument("--no-verify", action="store_true")
    p_check.add_argument("--starttls")
    p_check.add_argument(
        "--alpn",
        help="comma-separated ALPN protocols to advertise (e.g. h2,http/1.1)",
    )
    p_check.add_argument(
        "--crl-file",
        action="append",
        dest="crl_files",
        metavar="PATH",
        help="local PEM/DER CRL file for offline revocation check (repeatable)",
    )
    p_check.add_argument(
        "--pin",
        dest="pin_sha256",
        metavar="SHA256",
        help="expected certificate SHA-256 fingerprint",
    )
    p_check.add_argument(
        "--json",
        action="store_true",
        help="print the check result as JSON",
    )
    p_check.add_argument("--bin", default="certinspect", help="certinspect path")

    return parser


def _cmd_check(args: argparse.Namespace) -> int:
    if bool(args.host) == bool(args.file):
        print("certminder: check needs exactly one of HOST or --file", file=sys.stderr)
        return 2
    if args.password_env and not args.file:
        print("certminder: --password-env applies to --file only", file=sys.stderr)
        return 2
    if args.alpn and args.file:
        print("certminder: --alpn applies to HOST targets only", file=sys.stderr)
        return 2
    if args.crl_files and args.no_verify:
        print(
            "certminder: --crl-file cannot be combined with --no-verify",
            file=sys.stderr,
        )
        return 2
    alpn: tuple[str, ...] = ()
    if args.alpn:
        parts = [p.strip() for p in args.alpn.split(",")]
        if not parts or any(not p for p in parts):
            print(
                "certminder: --alpn must be a comma-separated list of non-empty "
                "protocol names",
                file=sys.stderr,
            )
            return 2
        alpn = tuple(parts)
    crl_files = tuple(args.crl_files or ())
    if args.file:
        target = Target(
            file=args.file,
            verify=not args.no_verify,
            password_env=args.password_env,
            crl_files=crl_files,
            pin_sha256=args.pin_sha256,
        )
    else:
        target = Target(
            host=args.host,
            port=args.port,
            verify=not args.no_verify,
            starttls=args.starttls,
            alpn=alpn,
            crl_files=crl_files,
            pin_sha256=args.pin_sha256,
        )
    result = check_target(target, args.bin)
    if args.json:
        payload = {
            "target": target.name,
            "host": target.display_host,
            "port": target.port if target.host is not None else None,
            "status": result.status,
            "reachable": result.reachable,
            "days_to_expire": result.days_to_expire,
            "chain_min_expiry_days": result.chain_min_expiry_days,
            "fingerprint": result.fingerprint,
            "alpn": result.alpn,
            "exit_code": result.exit_code,
            "error": result.error,
        }
        print(json.dumps(payload, indent=2))
        return 0 if result.status == Status.VALID else 1
    icon = "ok" if result.status == Status.VALID else result.status
    detail = (
        f"{result.days_to_expire} day(s) left"
        if result.days_to_expire is not None
        else (result.error or "")
    )
    if result.alpn:
        detail = f"{detail}, alpn={result.alpn}" if detail else f"alpn={result.alpn}"
    print(f"{target.name}: {icon} ({detail})")
    return 0 if result.status == Status.VALID else 1


def _cmd_init(path_str: str, force: bool) -> int:
    """Write a minimal starter configuration file."""
    dest = Path(path_str).expanduser()
    if dest.exists() and not force:
        print(
            f"certminder: {dest} already exists (pass --force to overwrite)",
            file=sys.stderr,
        )
        return 2
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(_STARTER_CONFIG)
    print(f"Wrote starter configuration to {dest}")
    return 0


def _cmd_validate(config: Config, notifiers: list[Notifier]) -> int:
    """Confirm config and notifier definitions are valid without I/O."""
    print(
        f"Configuration valid: {len(config.targets)} target(s), "
        f"{len(config.discover_sources)} discover source(s), "
        f"{len(notifiers)} notifier(s)."
    )
    return 0


def _cmd_test_notify(
    config: Config,
    notifiers: list[Notifier],
    only_type: str | None = None,
) -> int:
    """Send a synthetic test event to each selected notifier."""
    pairs = list(zip(config.notifiers, notifiers))
    if only_type is not None:
        pairs = [(cfg, n) for cfg, n in pairs if cfg.type == only_type]
        if not pairs:
            print(
                f"certminder: no configured notifier of type {only_type!r}",
                file=sys.stderr,
            )
            return 2
    test_event = Event(
        target_name="certminder:test",
        kind=EventKind.RECOVERED,
        severity=Severity.INFO,
        message="certminder: [TEST] notification channel check",
        details={"test": True},
    )
    all_ok = True
    for index, (cfg, notifier) in enumerate(pairs, start=1):
        # Unwrap severity/kind filters so the operator verifies actual delivery
        # even when the sink is scoped to critical alerts in production.
        sink = unwrap_notifier(notifier)
        ok = sink.send([test_event]) is not False
        status = "ok" if ok else "FAILED"
        print(f"notifier #{index} ({cfg.type}): {status}")
        if not ok:
            all_ok = False
    return 0 if all_ok else 1


def _cmd_report(config: Config, as_json: bool) -> int:
    """Print the currently-active problems from the persisted state.

    Reads the last cycle's saved state (instant, no network), so it reflects
    what the daemon last saw — including targets found through ``discover``.
    Exit code 1 when any target has a problem, else 0.
    """
    store = StateStore(config.state_file)
    states = store.last_cycle()
    if states is None:
        # State written before last_seen existed: fall back to the config.
        states = {target.name: store.get(target.name) for target in config.targets}
    rows: list[dict[str, Any]] = []
    for name in sorted(states):
        state = states[name]
        if state.active_alerts:
            rows.append(
                {
                    "target": name,
                    "status": state.status,
                    "problems": sorted(alert_kind(key) for key in state.active_alerts),
                }
            )
    total = len(states)

    if as_json:
        report = {
            "total_targets": total,
            "with_problems": len(rows),
            "problems": rows,
        }
        print(json.dumps(report, indent=2))
        return 1 if rows else 0

    if not config.state_file.is_file():
        print(
            "certminder: no saved state yet — run a cycle first (`certminder once`).",
            file=sys.stderr,
        )
        return 0
    if not rows:
        print(f"All {total} target(s) OK.")
        return 0
    print(f"{len(rows)} of {total} target(s) with active problems:")
    for row in rows:
        print(f"  - {row['target']}: {', '.join(row['problems'])}")
    return 1


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "check":
        return _cmd_check(args)

    if args.command == "init":
        return _cmd_init(args.path, args.force)

    config_path = _resolve_config_path(args.config)
    if config_path is None:
        print(
            "certminder: no config file found; pass -c/--config, set "
            "CERTMINDER_CONFIG, or run `certminder init`",
            file=sys.stderr,
        )
        return 2

    try:
        config: Config = load_config(config_path)
    except ConfigError as exc:
        print(f"certminder: {exc}", file=sys.stderr)
        return 2

    if args.command == "run" and args.log_format:
        config.log_format = args.log_format

    if args.command == "report":
        return _cmd_report(config, args.json)

    # Build the notifiers now so a bad notifier setting is a config error, not
    # a traceback in the middle of the first cycle.
    try:
        notifiers = build_notifiers(config)
    except (TypeError, ValueError) as exc:
        print(f"certminder: invalid notifier: {exc}", file=sys.stderr)
        return 2

    if args.command == "validate":
        return _cmd_validate(config, notifiers)

    if args.command == "test-notify":
        return _cmd_test_notify(config, notifiers, args.notifier)

    if args.command == "once":
        report = run_once(config, notifiers)
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        return 1 if report.events else 0

    if args.command == "run":
        try:
            run_loop(config, notifiers, config_path=config_path)
        except KeyboardInterrupt:  # pragma: no cover
            print("certminder: stopped", file=sys.stderr)
        return 0

    return 2  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
