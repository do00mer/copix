"""Scan context shared by all stages and detection modules."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .http_client import FetchResponse, SafeFetcher
from .models import Finding
from .safety import SafetyController, ScanCancelled
from .scope import ScopePolicy, ScopeViolation, UnsafeTarget


@dataclass(frozen=True)
class ScanProfile:
    name: str
    max_pages: int
    max_depth: int
    active_probes: bool
    max_probe_params: int
    max_exposure_paths: int
    max_api_endpoints: int
    max_js_routes: int


PROFILES: dict[str, ScanProfile] = {
    "passive": ScanProfile(
        name="passive", max_pages=1, max_depth=1, active_probes=False,
        max_probe_params=0, max_exposure_paths=0, max_api_endpoints=0, max_js_routes=10,
    ),
    "standard": ScanProfile(
        name="standard", max_pages=25, max_depth=2, active_probes=True,
        max_probe_params=6, max_exposure_paths=12, max_api_endpoints=15, max_js_routes=40,
    ),
    "deep": ScanProfile(
        name="deep", max_pages=60, max_depth=3, active_probes=True,
        max_probe_params=12, max_exposure_paths=20, max_api_endpoints=30, max_js_routes=80,
    ),
}


def get_profile(name: str) -> ScanProfile:
    return PROFILES.get(name, PROFILES["standard"])


class Emitter:
    def __init__(self, store: Any, assessment_id: str):
        self.store = store
        self.assessment_id = assessment_id
        self.stage_name = "init"
        self.progress = 0

    def stage(self, name: str, message: str, progress: int) -> None:
        self.stage_name = name
        self.progress = max(0, min(100, progress))
        self.store.update_assessment(
            self.assessment_id, phase=name, progress=self.progress
        )
        self.log(message, stage=name)

    def log(self, message: str, level: str = "info", data: dict | None = None,
            stage: str | None = None) -> None:
        self.store.add_event(
            self.assessment_id, stage or self.stage_name, message, level, data
        )


class ScanContext:
    def __init__(self, *, policy: ScopePolicy, profile: ScanProfile,
                 fetcher: SafeFetcher, safety: SafetyController, store: Any,
                 assessment_id: str, emitter: Emitter, base_url: str,
                 scope_meta: dict[str, Any] | None = None):
        self.policy = policy
        self.profile = profile
        self.fetcher = fetcher
        self.safety = safety
        self.store = store
        self.assessment_id = assessment_id
        self.emitter = emitter
        self.base_url = base_url
        self.scope_meta = scope_meta or {}
        self.cache: dict[str, FetchResponse] = {}
        self.root: FetchResponse | None = None
        self.recon: dict[str, Any] = {}
        self.surface: dict[str, Any] = {}
        self.indicators: list[Finding] = []
        self.notes: list[str] = []
        self.modules_run: list[str] = []
        self.modules_skipped: list[dict] = []
        self.warnings: list[str] = []

    # -- logging ---------------------------------------------------------
    def stage(self, name: str, message: str, progress: int) -> None:
        self.emitter.stage(name, message, progress)

    def log(self, message: str, level: str = "info", data: dict | None = None) -> None:
        self.emitter.log(message, level, data=data)
        if level in {"warning", "error"}:
            self.warnings.append(message)

    # -- fetching --------------------------------------------------------
    def get(self, url: str, headers: dict[str, str] | None = None,
            cache: bool = True, follow_redirects: int = 0) -> FetchResponse:
        if cache and not headers and url in self.cache:
            return self.cache[url]
        response = self.fetcher.get(url, headers=headers,
                                    follow_redirects=follow_redirects)
        if self.root is None and url == self.base_url:
            self.root = response
        if cache and not headers and not response.error:
            self.cache[url] = response
        return response

    def probe(self, url: str, headers: dict[str, str] | None = None,
              follow_redirects: int = 0) -> FetchResponse:
        return self.fetcher.get(url, headers=headers,
                                follow_redirects=follow_redirects)

    # -- findings --------------------------------------------------------
    def add(self, indicator: Finding) -> None:
        self.indicators.append(indicator)

    def add_many(self, indicators: list[Finding]) -> None:
        self.indicators.extend(indicators)

    def skip_module(self, name: str, reason: str) -> None:
        self.modules_skipped.append({"module": name, "reason": reason})
        self.log(f"Module {name} skipped: {reason}", "info")

    def mark_module(self, name: str) -> None:
        self.modules_run.append(name)

    def check_cancel(self) -> None:
        self.safety.check_cancel()

    def scope_urls(self) -> list[str]:
        return list(self.scope_meta.get("allowed_hosts", []))


__all__ = [
    "ScanProfile", "PROFILES", "get_profile", "Emitter", "ScanContext",
    "ScanCancelled", "ScopeViolation", "UnsafeTarget",
]
