"""Performance benchmarks for certminder's pure evaluation hot path.

Run in CI by the Performance workflow via pytest-benchmark. The ``bench_*``
filename keeps them out of default test collection. They exercise the
network-free problem detector on a synthetic result that trips several axes at
once (validity, chain, revocation, hostname, policy, weak crypto).
"""

from certminder.config import Config
from certminder.evaluator import detect_problems
from certminder.models import CheckResult, Target
from certminder.scheduler import run_once


def _make_result(host: str = "example.com") -> CheckResult:
    target = Target(host=host, label="bench")
    return CheckResult(
        target=target,
        reachable=True,
        status="EXPIRING",
        exit_code=3,
        days_to_expire=10,
        chain_min_expiry_days=90,
        fingerprint="AA:BB:CC:DD",
        revocation="REVOKED",
        chain_trusted=False,
        hostname_match=False,
        raw={
            "status": "EXPIRING",
            "chain_diagnosis": {
                "code": "INCOMPLETE_CHAIN",
                "detail": "missing intermediate",
            },
            "policy_violations": ["validity exceeds maximum", "weak key size"],
            "weak": ["1024-bit RSA key", "SHA-1 signature"],
            "chain_warnings": ["intermediate expiring soon"],
        },
    )


def test_detect_problems(benchmark):
    result = _make_result()
    events = benchmark(detect_problems, result)
    assert events


def test_detect_problems_batch(benchmark):
    results = [_make_result() for _ in range(100)]
    benchmark(lambda: [detect_problems(r) for r in results])


def test_fleet_cycle_100_targets(benchmark, tmp_path):
    targets = [Target(host=f"host-{i}.example.com") for i in range(100)]
    cfg = Config(
        targets=targets,
        notifiers=[],
        state_file=tmp_path / "state-100.json",
        prometheus_file=tmp_path / "metrics-100.prom",
        concurrency=8,
    )

    def fake_check(target: Target, _bin: str) -> CheckResult:
        return CheckResult(
            target=target,
            reachable=True,
            status="VALID",
            exit_code=0,
            days_to_expire=60,
            chain_min_expiry_days=180,
            fingerprint="AA:BB:CC:DD",
            raw={"status": "VALID"},
        )

    report = benchmark(
        lambda: run_once(cfg, notifiers=[], check=fake_check, clock=lambda: 1000.0)
    )
    assert len(report.results) == 100


def test_fleet_cycle_500_targets(benchmark, tmp_path):
    targets = [Target(host=f"host-{i}.example.com") for i in range(500)]
    cfg = Config(
        targets=targets,
        notifiers=[],
        state_file=tmp_path / "state-500.json",
        prometheus_file=tmp_path / "metrics-500.prom",
        concurrency=16,
    )

    def fake_check(target: Target, _bin: str) -> CheckResult:
        return CheckResult(
            target=target,
            reachable=True,
            status="VALID",
            exit_code=0,
            days_to_expire=60,
            chain_min_expiry_days=180,
            fingerprint="AA:BB:CC:DD",
            raw={"status": "VALID"},
        )

    report = benchmark(
        lambda: run_once(cfg, notifiers=[], check=fake_check, clock=lambda: 1000.0)
    )
    assert len(report.results) == 500
