"""Tie everything together: inspect every target, evaluate, notify, persist."""

from __future__ import annotations

import json
import random
import signal
import sys
import threading
import time
import traceback
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from certminder.config import Config, ConfigError, load_config
from certminder.discovery import DiscoveryError, discover_hostnames
from certminder.engine import check_target
from certminder.evaluator import evaluate
from certminder.metrics import write_prometheus
from certminder.models import CheckResult, DiscoverSource, Event, Status, Target
from certminder.notifiers import Notifier, build_notifier
from certminder.state import StateStore, TargetState, state_lock

#: Inspect one target: ``(target, certinspect_bin) -> CheckResult``.
Check = Callable[[Target, str], CheckResult]
#: List a domain's hostnames: ``(domain, timeout, certinspect_bin) -> names``.
Discover = Callable[[str, float, str], list[str]]

# How long the state of a target that is no longer checked (removed from the
# config, or a discovered host that stopped showing up) is kept. A week rides
# out a discovery source being down for a few cycles without forgetting which
# alerts were already sent.
STATE_RETENTION_SECONDS = 7 * 24 * 3600


@dataclass
class CycleReport:
    """The outcome of a single inspection cycle."""

    results: list[CheckResult] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    #: False when at least one notifier failed to deliver the events; their
    #: targets keep their previous state so the events are sent again.
    delivered: bool = True

    def to_dict(self) -> dict:
        """A JSON-serialisable summary of the cycle (for ``once --json``)."""
        return {
            "targets": [
                {
                    "target": r.target.name,
                    "host": r.target.display_host,
                    "port": r.target.port if r.target.host is not None else None,
                    "status": r.status,
                    "reachable": r.reachable,
                    "days_to_expire": r.days_to_expire,
                    "chain_min_expiry_days": r.chain_min_expiry_days,
                    "fingerprint": r.fingerprint,
                    "alpn": r.alpn,
                    "exit_code": r.exit_code,
                    "error": r.error,
                }
                for r in self.results
            ],
            "events": [
                {
                    "target": e.target_name,
                    "kind": e.kind.value,
                    "severity": e.severity.value,
                    "message": e.message,
                    "details": e.details,
                }
                for e in self.events
            ],
        }


def build_notifiers(config: Config) -> list[Notifier]:
    """Instantiate the notifiers declared in the configuration."""
    return [build_notifier(n.type, n.options) for n in config.notifiers]


def _resolve_one_source(
    source: DiscoverSource, bin_path: str, discover: Discover
) -> tuple[DiscoverSource, list[str], str | None]:
    try:
        return (
            source,
            discover(source.domain, source.discover_timeout, bin_path),
            None,
        )
    except DiscoveryError as err:
        return source, [], str(err)


def resolve_discovered_targets(
    config: Config, discover: Discover = discover_hostnames
) -> list[Target]:
    """Expand ``config.discover_sources`` into host targets for this cycle.

    Queried fresh every cycle (not cached from config-load time) so a domain's
    newly-issued or expired certificates are picked up automatically. A source
    whose query fails is skipped with a warning to stderr rather than aborting
    the whole cycle — the same soft-fail approach as an unreachable target.
    """
    if not config.discover_sources:
        return []
    workers = max(1, config.concurrency)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        outcomes = list(
            pool.map(
                lambda s: _resolve_one_source(s, config.certinspect_bin, discover),
                config.discover_sources,
            )
        )
    targets: list[Target] = []
    for source, hostnames, err in outcomes:
        if err is not None:
            print(f"certminder: {err}", file=sys.stderr)
            continue
        targets += [Target(host=host, **source.target_defaults) for host in hostnames]
    return targets


def _all_targets(
    config: Config, discover: Discover = discover_hostnames
) -> list[Target]:
    """Static targets plus this cycle's discovered ones, deduped by name.

    A discovered host that coincidentally matches a static target's name (same
    host:port) is skipped, so it is inspected once and doesn't double-count
    towards events or metrics.
    """
    targets = list(config.targets)
    known_names = {t.name for t in targets}
    for target in resolve_discovered_targets(config, discover):
        if target.name not in known_names:
            targets.append(target)
            known_names.add(target.name)
    return targets


def run_once(
    config: Config,
    notifiers: list[Notifier] | None = None,
    *,
    report_all: bool = False,
    check: Check = check_target,
    discover: Discover = discover_hostnames,
    clock: Callable[[], float] = time.time,
) -> CycleReport:
    """Run a single inspection cycle and return its results and events.

    With ``report_all`` set, every currently-active problem is reported as if
    first seen (the stored state is ignored for event generation, but still
    updated), so a fresh start can surface the complete current picture instead
    of staying silent until something changes. ``check``, ``discover`` and
    ``clock`` default to the real certinspect calls and wall clock.
    """
    notifiers = notifiers if notifiers is not None else build_notifiers(config)
    started = time.monotonic()
    targets = _all_targets(config, discover)

    with ThreadPoolExecutor(max_workers=config.concurrency) as pool:
        results = list(
            pool.map(
                lambda t: check(t, config.certinspect_bin),
                targets,
            )
        )

    with state_lock(config.state_file):
        store = StateStore(config.state_file)
        all_events: list[Event] = []
        stored: dict[str, TargetState] = {}
        now = clock()
        for result in results:
            name = result.target.name
            stored[name] = store.get(name)
            previous = TargetState() if report_all else stored[name]
            # On a startup digest we re-show everything, so confirm immediately;
            # flap dampening only applies to ongoing change-driven cycles.
            threshold = 1 if report_all else config.failure_threshold
            events, new_state = evaluate(
                result,
                previous,
                now=now,
                renotify_after=config.renotify_after,
                failure_threshold=threshold,
                silences=config.silences,
            )
            store.set(name, replace(new_state, last_seen=now))
            all_events.extend(events)

        # Deliver before persisting: if a sink fails, the targets that produced
        # events keep their previous state, so the same events come up again
        # next cycle (at-least-once) instead of being marked as notified and
        # lost.
        delivered = _deliver(notifiers, all_events) if all_events else True
        if not delivered:
            for name in {event.target_name for event in all_events}:
                if name in stored:
                    store.set(name, replace(stored[name], last_seen=now))
        store.prune(now - STATE_RETENTION_SECONDS)
        store.save()

    duration = time.monotonic() - started
    if config.prometheus_file is not None:
        write_prometheus(
            results,
            config.prometheus_file,
            now=now,
            duration=duration,
            delivered=delivered,
        )

    return CycleReport(results=results, events=all_events, delivered=delivered)


def _deliver(notifiers: list[Notifier], events: list[Event]) -> bool:
    """Send ``events`` to every notifier; return True when all delivered them.

    A notifier that raises (a bug, not a delivery failure it reports itself)
    is logged and skipped so the remaining sinks still get the events.
    """
    delivered = True
    for notifier in notifiers:
        try:
            if notifier.send(events) is False:
                delivered = False
        except Exception as exc:
            print(
                f"certminder: {type(notifier).__name__} failed: {exc!r}",
                file=sys.stderr,
            )
            delivered = False
    return delivered


def _safe_run_once(cycle: Callable[[], CycleReport]) -> CycleReport | None:
    """Run one cycle, logging (not raising) any error so the daemon survives."""
    try:
        return cycle()
    except Exception:
        print("certminder: cycle failed, retrying next interval", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
        return None


def _log_heartbeat(report: CycleReport, *, log_format: str = "text") -> None:
    """Print a one-line cycle summary so a quiet daemon is visibly alive."""
    total = len(report.results)
    healthy = sum(1 for r in report.results if r.status == Status.VALID)
    problems = total - healthy
    if log_format == "json":
        print(
            json.dumps(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event": "heartbeat",
                    "targets": total,
                    "ok": healthy,
                    "with_problems": problems,
                    "events": len(report.events),
                    "delivered": report.delivered,
                }
            )
        )
        return
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(
        f"{stamp} [hb] cycle complete: {total} target(s), "
        f"{healthy} ok, {problems} with problems"
    )


def _sleep_duration(config: Config) -> float:
    """Compute the sleep between daemon cycles, adding optional jitter."""
    extra = random.uniform(0.0, config.jitter) if config.jitter > 0 else 0.0
    return config.interval + extra


def _try_reload(
    config_path: str | Path,
    current_config: Config,
    current_notifiers: list[Notifier],
) -> tuple[Config, list[Notifier]]:
    """Reload configuration and notifiers; retain current ones on any error."""
    try:
        new_config = load_config(config_path)
        new_notifiers = build_notifiers(new_config)
    except (ConfigError, TypeError, ValueError) as exc:
        if current_config.log_format == "json":
            print(
                json.dumps(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event": "reload_failed",
                        "error": str(exc),
                    }
                ),
                file=sys.stderr,
            )
        else:
            print(
                f"certminder: reload failed, keeping previous configuration: {exc}",
                file=sys.stderr,
            )
        return current_config, current_notifiers
    if new_config.log_format == "json":
        print(
            json.dumps(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "event": "reloaded",
                    "config_path": str(config_path),
                    "targets": len(new_config.targets),
                    "discover_sources": len(new_config.discover_sources),
                }
            ),
            file=sys.stderr,
        )
    else:
        print(
            f"certminder: reloaded configuration from {config_path} "
            f"({len(new_config.targets)} target(s), "
            f"{len(new_config.discover_sources)} discover source(s))",
            file=sys.stderr,
        )
    return new_config, new_notifiers


def run_loop(
    config: Config,
    notifiers: list[Notifier] | None = None,
    *,
    config_path: str | Path | None = None,
) -> None:  # pragma: no cover - long-running loop
    """Run inspection cycles forever, sleeping ``interval`` between them.

    The first cycle honours ``startup_report``: when enabled it reports every
    currently-active problem, so a (re)start surfaces the current state instead
    of waiting for the next change. When ``heartbeat`` is on, a one-line summary
    is printed after each cycle so a quiet daemon is visibly alive. When
    ``config_path`` is provided on POSIX systems, ``SIGHUP`` reloads the
    configuration and wakes the sleep immediately.
    """
    notifiers = notifiers if notifiers is not None else build_notifiers(config)
    reload_requested = threading.Event()

    if config_path is not None and hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, lambda _signum, _frame: reload_requested.set())

    report_all = config.startup_report
    while True:
        if reload_requested.is_set() and config_path is not None:
            reload_requested.clear()
            config, notifiers = _try_reload(config_path, config, notifiers)
        report = _safe_run_once(
            lambda: run_once(config, notifiers, report_all=report_all)
        )
        if report is not None:
            # A failed startup cycle, or a startup digest that could not be
            # delivered, keeps the digest pending for the next cycle.
            report_all = report_all and not report.delivered
            if config.heartbeat:
                _log_heartbeat(report, log_format=config.log_format)
        reload_requested.wait(timeout=_sleep_duration(config))
