"""Assessment orchestration: stages, persistence, cancellation and lifecycle."""
from __future__ import annotations

import json
import threading
import time
import traceback

from . import ai_agent, correlation, cve_intel, evidence, risk, verification
from .context import Emitter, ScanContext, get_profile
from .detection import MODULES
from .detection import tls_config
from .http_client import SafeFetcher
from .models import Finding
from .recon import run_recon
from .safety import BudgetExceeded, SafetyController, ScanCancelled
from .scope import ScopePolicy
from .store import Store
from .surface import run_surface


class EngineManager:
    """Starts assessments on background threads and exposes cancellation."""

    def __init__(self, store: Store):
        self.store = store
        self._lock = threading.Lock()
        self._cancels: dict[str, threading.Event] = {}

    def start(self, assessment_id: str) -> bool:
        cancel = threading.Event()
        with self._lock:
            if assessment_id in self._cancels:
                return False
            self._cancels[assessment_id] = cancel
        thread = threading.Thread(
            target=self._execute, args=(assessment_id, cancel),
            name=f"sentinel-{assessment_id[:8]}", daemon=True,
        )
        thread.start()
        return True

    def cancel(self, assessment_id: str) -> bool:
        with self._lock:
            cancel = self._cancels.get(assessment_id)
        if not cancel:
            return False
        cancel.set()
        self.store.add_event(assessment_id, "control",
                             "Cancellation requested by operator", "warning")
        return True

    def is_running(self, assessment_id: str) -> bool:
        with self._lock:
            return assessment_id in self._cancels

    def _execute(self, assessment_id: str, cancel: threading.Event) -> None:
        try:
            run_assessment(self.store, assessment_id, cancel)
        finally:
            with self._lock:
                self._cancels.pop(assessment_id, None)


def run_assessment(store: Store, assessment_id: str,
                   cancel: threading.Event | None = None) -> None:
    started = time.monotonic()
    record = store.get_assessment(assessment_id)
    if not record:
        return

    cancel = cancel or threading.Event()
    try:
        policy = ScopePolicy.from_dict(record["scope"])
    except Exception as exc:  # noqa: BLE001
        store.update_assessment(assessment_id, status="failed", phase="failed",
                                error=f"Invalid stored scope: {exc}")
        return

    profile = get_profile(record["profile"])
    emitter = Emitter(store, assessment_id)
    safety = SafetyController(
        policy, cancel_event=cancel,
        audit=lambda action, detail, level: store.add_audit(
            assessment_id, record["authorized_by"], action, detail, level),
    )
    fetcher = SafeFetcher(policy, safety)
    ctx = ScanContext(
        policy=policy, profile=profile, fetcher=fetcher, safety=safety,
        store=store, assessment_id=assessment_id, emitter=emitter,
        base_url=record["target_url"], scope_meta={"allowed_hosts": list(policy.allowed_hosts)},
    )

    findings: list[Finding] = []
    chains: list[dict] = []
    ai: dict = {}
    outcomes: list[dict] = []
    prepared = False

    store.update_assessment(assessment_id, status="running", phase="starting", progress=2)
    emitter.log(
        f"Assessment started for {record['target_url']} — profile `{profile.name}`, "
        f"budget {policy.max_requests} requests at {policy.requests_per_second}/s, "
        f"authorized by {record['authorized_by']}",
        "success",
    )
    try:
        if cancel.is_set():
            raise ScanCancelled("Assessment cancelled before start.")

        run_recon(ctx)
        intel = cve_intel.intel_status()
        if intel["stale"]:
            emitter.log(
                f"CVE intelligence database is stale (updated {intel['updated'] or 'unknown'}, "
                f"{intel['age_days']} days old; policy {intel['staleness_policy_days']} days). "
                "Version matches may lag published advisories.",
                "warning",
            )
        surface = run_surface(ctx)
        store.replace_surface(assessment_id, surface["graph"]["nodes"],
                             surface["graph"]["edges"])

        ctx.stage("detection", "Stage 3/7 — Running detection modules", 32)
        for module in MODULES:
            ctx.check_cancel()
            try:
                produced = module.run(ctx)
            except (ScanCancelled, BudgetExceeded):
                raise
            except Exception as exc:  # noqa: BLE001 - one module must not stop the scan
                emitter.log(
                    f"Detection module `{module.NAME}` failed: "
                    f"{type(exc).__name__}: {exc}", "error",
                )
                continue
            ctx.mark_module(module.NAME)
            ctx.add_many(produced)
            emitter.log(f"Module `{module.NAME}` produced {len(produced)} finding(s)", "info")

        findings = risk.prepare(ctx.indicators)
        for finding in findings:
            evidence.normalize_finding(finding, stage="detection")
        prepared = True
        store.replace_findings(assessment_id, findings)
        emitter.log(f"Detection complete: {len(findings)} de-duplicated finding(s)",
                    "success")

        ctx.stage("verification", "Stage 4/7 — Independent verification and safe re-testing", 55)
        findings, outcomes = verification.run(ctx, findings)
        store.replace_findings(assessment_id, findings)

        ctx.stage("correlation", "Stage 5/7 — Correlating findings into chains", 68)
        chains = correlation.run(ctx, findings)
        emitter.log(f"Correlation complete: {len(chains)} candidate chain(s)",
                    "info")

        ctx.stage("risk", "Stage 6/7 — Building findings and risk report", 80)
        findings = risk.sort_findings(findings)
        summary = risk.build_summary(
            ctx=ctx, findings=findings, chains=chains,
            validation_outcomes=outcomes, safety_stats=safety.stats(),
            elapsed_seconds=time.monotonic() - started,
        )

        ctx.stage("ai", "Stage 7/7 — AI explanation of verified results", 92)
        ai = ai_agent.analyze(ctx, findings, chains)
        ai["evaluation"] = ai_agent.evaluate(findings)
        ai["validation_outcomes"] = outcomes
        emitter.log(f"Analysis mode: {ai.get('mode')}", "info")

        store.replace_findings(assessment_id, findings)
        store.update_assessment(
            assessment_id, status="completed", phase="completed", progress=100,
            summary_json=json.dumps(summary), ai_json=json.dumps(ai), error=None,
        )
        emitter.log(
            f"Assessment completed in {summary['coverage']['elapsed_seconds']}s with "
            f"{len(findings)} finding(s) and {safety.request_count} request(s)",
            "success",
            {"findings": len(findings), "chains": len(chains)},
        )

    except ScanCancelled as exc:
        if prepared:
            store.replace_findings(assessment_id, findings)
        summary = risk.build_summary(
            ctx=ctx, findings=findings, chains=chains,
            validation_outcomes=outcomes, safety_stats=safety.stats(),
            elapsed_seconds=time.monotonic() - started, incomplete=True,
            error=None,
        )
        summary["cancelled"] = True
        store.update_assessment(
            assessment_id, status="cancelled", phase="cancelled",
            summary_json=json.dumps(summary), ai_json=json.dumps(ai),
            error=str(exc),
        )
        emitter.log("Assessment cancelled; partial results were kept.", "warning")

    except BudgetExceeded as exc:
        if prepared:
            store.replace_findings(assessment_id, findings)
        summary = risk.build_summary(
            ctx=ctx, findings=findings, chains=chains,
            validation_outcomes=outcomes, safety_stats=safety.stats(),
            elapsed_seconds=time.monotonic() - started, incomplete=True,
            error=str(exc),
        )
        store.update_assessment(
            assessment_id, status="partial", phase="partial",
            summary_json=json.dumps(summary), ai_json=json.dumps(ai), error=str(exc),
        )
        emitter.log(f"Request budget exhausted: {exc}", "warning")

    except Exception as exc:  # noqa: BLE001 - always persist diagnostics
        traceback.print_exc()
        message = f"{type(exc).__name__}: {exc}"
        if ctx.root is not None and "TLS certificate verification failed" in message:
            try:
                findings = risk.prepare(findings + tls_config.run(ctx))
                prepared = True
                store.replace_findings(assessment_id, findings)
            except Exception:  # noqa: BLE001
                pass
        elif prepared:
            store.replace_findings(assessment_id, findings)
        summary = risk.build_summary(
            ctx=ctx, findings=findings, chains=chains,
            validation_outcomes=outcomes, safety_stats=safety.stats(),
            elapsed_seconds=time.monotonic() - started, incomplete=True,
            error=message,
        )
        store.update_assessment(
            assessment_id, status="failed", phase="failed",
            summary_json=json.dumps(summary), ai_json=json.dumps(ai), error=message,
        )
        emitter.log(f"Assessment failed: {message}", "error")
