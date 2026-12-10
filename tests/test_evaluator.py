"""Tests for the event evaluator and its deduplication logic."""

from __future__ import annotations

from certminder.evaluator import _RESOLVED_MESSAGE, evaluate
from certminder.models import EventKind, Severity
from certminder.state import TargetState
from conftest import make_result


def test_every_trackable_problem_has_a_resolution_message():
    transient = {EventKind.RECOVERED, EventKind.FINGERPRINT_CHANGED}
    missing = {k.value for k in EventKind if k not in transient} - set(
        _RESOLVED_MESSAGE
    )
    assert missing == set()


def test_valid_first_sighting_emits_nothing(target):
    result = make_result(target, "VALID", raw={"status": "VALID"})
    events, state = evaluate(result, TargetState())
    assert events == []
    assert state.fingerprint == "AA:BB"
    assert state.status == "VALID"
    assert state.active_alerts == []


def test_expiring_emits_warning_once(target):
    result = make_result(
        target, "EXPIRING", days_to_expire=12, raw={"status": "EXPIRING"}
    )
    events, state = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert len(events) == 1
    assert events[0].kind is EventKind.EXPIRING
    assert events[0].severity is Severity.WARNING

    # Second cycle, same problem: deduplicated.
    events2, _ = evaluate(result, state)
    assert events2 == []


def test_failure_threshold_dampens_single_cycle_blip(target):
    result = make_result(
        target, "EXPIRING", days_to_expire=12, raw={"status": "EXPIRING"}
    )
    events, state = evaluate(
        result, TargetState(fingerprint="AA:BB"), failure_threshold=2
    )
    assert events == []
    assert state.active_alerts == []
    assert state.pending.get(f"{target.name}|expiring") == 1


def test_failure_threshold_alerts_after_consecutive_cycles(target):
    result = make_result(
        target, "EXPIRING", days_to_expire=12, raw={"status": "EXPIRING"}
    )
    _, state = evaluate(result, TargetState(fingerprint="AA:BB"), failure_threshold=2)
    events, state2 = evaluate(result, state, failure_threshold=2)
    assert len(events) == 1
    assert events[0].kind is EventKind.EXPIRING
    assert state2.active_alerts == [f"{target.name}|expiring"]
    assert state2.pending == {}


def test_failure_threshold_resets_when_problem_disappears(target):
    bad = make_result(target, "EXPIRING", days_to_expire=12, raw={"status": "EXPIRING"})
    good = make_result(target, "VALID", raw={"status": "VALID"})
    _, state = evaluate(bad, TargetState(fingerprint="AA:BB"), failure_threshold=2)
    assert state.pending  # counted once, not yet alerted
    events, state2 = evaluate(good, state, failure_threshold=2)
    assert events == []
    assert state2.active_alerts == []
    assert state2.pending == {}


def test_failure_threshold_dampens_unreachable(target):
    result = make_result(target, "UNREACHABLE", error="timeout")
    events, state = evaluate(
        result, TargetState(fingerprint="AA:BB"), failure_threshold=2
    )
    assert events == []
    assert state.active_alerts == []
    assert state.pending.get(f"{target.name}|unreachable") == 1
    events2, _ = evaluate(result, state, failure_threshold=2)
    assert len(events2) == 1
    assert events2[0].kind is EventKind.UNREACHABLE


def test_critical_severity(target):
    result = make_result(
        target, "CRITICAL", days_to_expire=3, raw={"status": "CRITICAL"}
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert events[0].kind is EventKind.CRITICAL
    assert events[0].severity is Severity.CRITICAL


def test_not_yet_valid_emits_critical(target):
    result = make_result(
        target, "NOT_YET_VALID", days_to_expire=200, raw={"status": "NOT YET VALID"}
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert len(events) == 1
    assert events[0].kind is EventKind.NOT_YET_VALID
    assert events[0].severity is Severity.CRITICAL
    assert "not valid yet" in events[0].message


def test_policy_violation_emits_critical(target):
    result = make_result(
        target,
        "POLICY_VIOLATION",
        raw={
            "status": "VALID",
            "policy_violations": [
                "total validity 501 days exceeds the 200-day maximum"
            ],
        },
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert len(events) == 1
    assert events[0].kind is EventKind.POLICY_VIOLATION
    assert events[0].severity is Severity.CRITICAL
    assert "200-day maximum" in events[0].message


def test_chain_untrusted_emits_critical(target):
    result = make_result(
        target,
        "CHAIN_UNTRUSTED",
        chain_trusted=False,
        raw={"status": "VALID", "chain_error": "unable to get local issuer"},
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert len(events) == 1
    assert events[0].kind is EventKind.CHAIN_UNTRUSTED
    assert "unable to get local issuer" in events[0].message


def test_chain_untrusted_prefers_diagnosis(target):
    result = make_result(
        target,
        "CHAIN_UNTRUSTED",
        chain_trusted=False,
        raw={
            "status": "VALID",
            "chain_error": "unable to get local issuer",
            "chain_diagnosis": {
                "code": "CHAIN_MISMATCH",
                "detail": "the sent intermediates do not sign the leaf",
            },
        },
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert events[0].kind is EventKind.CHAIN_UNTRUSTED
    assert "CHAIN_MISMATCH" in events[0].message
    assert "do not sign the leaf" in events[0].message


def test_revoked_is_critical(target):
    result = make_result(
        target, "REVOKED", revocation="REVOKED", raw={"status": "VALID"}
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert events[0].kind is EventKind.REVOKED
    assert events[0].severity is Severity.CRITICAL


def test_hostname_mismatch_is_critical(target):
    result = make_result(
        target, "HOSTNAME_MISMATCH", hostname_match=False, raw={"status": "VALID"}
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert events[0].kind is EventKind.HOSTNAME_MISMATCH
    assert events[0].severity is Severity.CRITICAL


def test_weak_crypto_emits_warning(target):
    result = make_result(
        target, "VALID", raw={"status": "VALID", "weak": ["Weak key (1024 bit)"]}
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert len(events) == 1
    assert events[0].kind is EventKind.WEAK_CRYPTO
    assert events[0].severity is Severity.WARNING
    assert "1024 bit" in events[0].message


def test_chain_expiring_emits_warning(target):
    result = make_result(
        target,
        "VALID",
        raw={
            "status": "VALID",
            "chain_warnings": ["chain certificate 'Example CA' expires in 5 days"],
        },
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert len(events) == 1
    assert events[0].kind is EventKind.CHAIN_EXPIRING
    assert events[0].severity is Severity.WARNING


def test_multiple_problems_each_emit_a_separate_event(target):
    # Expired AND untrusted chain AND hostname mismatch: three distinct alerts.
    result = make_result(
        target,
        "EXPIRED",
        days_to_expire=-236,
        chain_trusted=False,
        hostname_match=False,
        raw={"status": "EXPIRED"},
    )
    events, state = evaluate(result, TargetState(fingerprint="AA:BB"))
    kinds = {e.kind for e in events}
    assert kinds == {
        EventKind.EXPIRED,
        EventKind.CHAIN_UNTRUSTED,
        EventKind.HOSTNAME_MISMATCH,
    }
    assert all(e.severity is Severity.CRITICAL for e in events)
    # All three are tracked, so an identical next cycle stays silent.
    events2, _ = evaluate(result, state)
    assert events2 == []


def test_one_problem_resolves_while_another_persists(target):
    both = make_result(
        target,
        "EXPIRED",
        days_to_expire=-236,
        chain_trusted=False,
        raw={"status": "EXPIRED"},
    )
    _, state = evaluate(both, TargetState(fingerprint="AA:BB"))

    # Chain fixed but still expired: one RECOVERED for the chain, expired stays.
    still_expired = make_result(
        target, "EXPIRED", days_to_expire=-236, raw={"status": "EXPIRED"}
    )
    events, state2 = evaluate(still_expired, state)
    assert len(events) == 1
    assert events[0].kind is EventKind.RECOVERED
    assert events[0].severity is Severity.INFO
    assert "chain is trusted again" in events[0].message
    assert any(k.endswith("|expired") for k in state2.active_alerts)


def test_new_problem_reshows_the_full_active_set(target):
    # Start with only an untrusted chain.
    chain_only = make_result(
        target, "CHAIN_UNTRUSTED", chain_trusted=False, raw={"status": "VALID"}
    )
    _, state = evaluate(chain_only, TargetState(fingerprint="AA:BB"))

    # A hostname mismatch now appears too: the log must show BOTH, so the newly
    # detected problem does not hide the chain problem already present.
    both = make_result(
        target,
        "CHAIN_UNTRUSTED",
        chain_trusted=False,
        hostname_match=False,
        raw={"status": "VALID"},
    )
    events, _ = evaluate(both, state)
    kinds = {e.kind for e in events}
    assert kinds == {EventKind.CHAIN_UNTRUSTED, EventKind.HOSTNAME_MISMATCH}


def test_fingerprint_change_emits_event(target):
    result = make_result(target, "VALID", fingerprint="CC:DD", raw={"status": "VALID"})
    events, state = evaluate(result, TargetState(fingerprint="AA:BB"))
    kinds = {e.kind for e in events}
    assert EventKind.FINGERPRINT_CHANGED in kinds
    assert state.fingerprint == "CC:DD"


def test_recovery_emits_info(target):
    prior = TargetState(
        fingerprint="AA:BB",
        status="EXPIRING",
        active_alerts=["example.com:443|expiring"],
    )
    result = make_result(target, "VALID", raw={"status": "VALID"})
    events, state = evaluate(result, prior)
    assert any(e.kind is EventKind.RECOVERED for e in events)
    assert state.active_alerts == []


def test_unreachable_emits_once_and_keeps_fingerprint(target):
    result = make_result(
        target, "UNREACHABLE", exit_code=1, error="timeout", fingerprint=None
    )
    prior = TargetState(fingerprint="AA:BB")
    events, state = evaluate(result, prior)
    assert len(events) == 1
    assert events[0].kind is EventKind.UNREACHABLE
    assert state.fingerprint == "AA:BB"  # preserved

    # Still unreachable next cycle: no repeat.
    events2, _ = evaluate(result, state)
    assert events2 == []


def test_renotify_after_reemits_persistent_problem(target):
    result = make_result(
        target, "EXPIRED", days_to_expire=-5, raw={"status": "EXPIRED"}
    )
    events, state = evaluate(
        result, TargetState(fingerprint="AA:BB"), now=0.0, renotify_after=3600
    )
    assert len(events) == 1  # first alert

    # Halfway through the window: still silent.
    events2, state2 = evaluate(result, state, now=1800.0, renotify_after=3600)
    assert events2 == []

    # Window elapsed: the still-active problem is re-emitted.
    events3, _ = evaluate(result, state2, now=3600.0, renotify_after=3600)
    assert len(events3) == 1
    assert events3[0].kind is EventKind.EXPIRED


def test_no_renotify_when_disabled(target):
    result = make_result(
        target, "EXPIRED", days_to_expire=-5, raw={"status": "EXPIRED"}
    )
    _, state = evaluate(result, TargetState(fingerprint="AA:BB"), now=0.0)
    # Without renotify_after the problem stays silent no matter how long passes.
    events, _ = evaluate(result, state, now=1_000_000.0)
    assert events == []


def test_renotify_applies_to_unreachable(target):
    result = make_result(
        target, "UNREACHABLE", exit_code=1, error="timeout", fingerprint=None
    )
    _, state = evaluate(
        result, TargetState(fingerprint="AA:BB"), now=0.0, renotify_after=3600
    )
    events, _ = evaluate(result, state, now=3600.0, renotify_after=3600)
    assert len(events) == 1
    assert events[0].kind is EventKind.UNREACHABLE


def test_expect_suppresses_acknowledged_problem_only():
    from certminder.models import Target

    t = Target(host="example.com", port=443, expect=("chain_untrusted",))
    # The chain problem is acknowledged; a hostname mismatch is not, so only the
    # hostname mismatch is alerted.
    result = make_result(
        t,
        "CHAIN_UNTRUSTED",
        chain_trusted=False,
        hostname_match=False,
        raw={"status": "VALID"},
    )
    events, state = evaluate(result, TargetState(fingerprint="AA:BB"))
    kinds = {e.kind for e in events}
    assert EventKind.CHAIN_UNTRUSTED not in kinds
    assert EventKind.HOSTNAME_MISMATCH in kinds
    assert not any(k.endswith("|chain_untrusted") for k in state.active_alerts)


def test_expect_all_present_problems_stays_silent():
    from certminder.models import Target

    t = Target(host="example.com", port=443, expect=("expired", "chain_untrusted"))
    result = make_result(
        t,
        "EXPIRED",
        days_to_expire=-5,
        chain_trusted=False,
        raw={"status": "EXPIRED"},
    )
    events, _ = evaluate(result, TargetState(fingerprint="AA:BB"))
    assert events == []


def test_pin_mismatch_alerts_and_recovers():
    from certminder.models import Target

    t = Target(host="example.com", port=443, pin_sha256="AA:BB")
    bad = make_result(t, "PIN_MISMATCH", fingerprint="CC:DD", raw={"status": "VALID"})
    events, state = evaluate(bad, TargetState())
    assert [e.kind for e in events] == [EventKind.PIN_MISMATCH]
    assert events[0].details["expected"] == "AA:BB"

    good = make_result(t, "VALID", fingerprint="AA:BB", raw={"status": "VALID"})
    events, state = evaluate(good, state)
    assert any(
        e.kind == EventKind.RECOVERED and e.details.get("resolved") == "pin_mismatch"
        for e in events
    )


def test_time_bounded_silence_suppresses_until_expiry():
    from certminder.models import Silence, Target

    t = Target(host="api.staging.example.com", port=443)
    bad = make_result(t, "EXPIRED", days_to_expire=-1, raw={"status": "EXPIRED"})
    silence = Silence(
        target="*.staging.example.com:*",
        until=2000.0,
        kinds=("expired",),
        reason="planned renewal",
    )
    # Before expiry: silenced.
    events, state = evaluate(bad, TargetState(), now=1500.0, silences=[silence])
    assert events == []
    # At/after expiry: alerts fire normally.
    events, _ = evaluate(bad, state, now=2000.0, silences=[silence])
    assert [e.kind for e in events] == [EventKind.EXPIRED]


def test_clock_rollback_clamps_notified_at():
    from certminder.models import Target

    t = Target(host="example.com", port=443)
    bad = make_result(t, "EXPIRED", days_to_expire=-1, raw={"status": "EXPIRED"})
    _, state = evaluate(bad, TargetState(), now=5000.0, renotify_after=600)
    # Wall clock jumps backwards to 1000.0: stored timestamp is clamped to 1000.0
    # so renotify fires 600s later at 1600.0 instead of waiting until 5600.0.
    events, state = evaluate(bad, state, now=1000.0, renotify_after=600)
    assert events == []
    assert state.notified_at[f"{t.name}|expired"] == 1000.0
    events, _ = evaluate(bad, state, now=1600.0, renotify_after=600)
    assert [e.kind for e in events] == [EventKind.EXPIRED]
