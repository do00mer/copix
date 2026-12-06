"""Builder helpers shared by the test modules (importable as tests.helpers)."""
from __future__ import annotations

from urllib.parse import urlsplit

from sentinel.context import Emitter, ScanContext, get_profile
from sentinel.engine import run_assessment
from sentinel.http_client import SafeFetcher
from sentinel.safety import SafetyController
from sentinel.scope import ScopePolicy
from sentinel.store import Store


class NullStore:
    def __init__(self) -> None:
        self.events: list[dict] = []

    def add_event(self, assessment_id, stage, message, level="info", data=None):
        self.events.append({"assessment_id": assessment_id, "stage": stage,
                            "message": message, "level": level, "data": data or {}})
        return len(self.events)

    def update_assessment(self, assessment_id, **fields):
        return None


def scope_payload(base_url: str, **overrides) -> dict:
    parts = urlsplit(base_url)
    payload = {
        "allowed_hosts": [parts.hostname],
        "allowed_schemes": [parts.scheme],
        "allowed_ports": [parts.port],
        "allowed_paths": ["/"],
        "denied_paths": [],
        "allowed_ip_ranges": [],
        "allow_private_networks": True,
        "requests_per_second": 40.0,
        "max_requests": 500,
        "timeout_seconds": 5.0,
    }
    payload.update(overrides)
    return payload


def build_policy(base_url: str, **overrides) -> ScopePolicy:
    return ScopePolicy.from_dict(scope_payload(base_url, **overrides))


def build_fetcher(base_url: str, **overrides) -> tuple[SafeFetcher, SafetyController, ScopePolicy]:
    policy = build_policy(base_url, **overrides)
    safety = SafetyController(policy)
    return SafeFetcher(policy, safety), safety, policy


def build_context(base_url: str, profile: str = "standard", **overrides) -> ScanContext:
    policy = build_policy(base_url, **overrides)
    safety = SafetyController(policy)
    fetcher = SafeFetcher(policy, safety)
    null_store = NullStore()
    return ScanContext(
        policy=policy, profile=get_profile(profile), fetcher=fetcher,
        safety=safety, store=null_store, assessment_id="ASM-TEST",
        emitter=Emitter(null_store, "ASM-TEST"), base_url=base_url,
        scope_meta={"allowed_hosts": list(policy.allowed_hosts)},
    )


def create_record(store: Store, base_url: str, profile: str = "standard",
                  assessment_id: str = "ASM-TEST-000001", **overrides) -> str:
    parts = urlsplit(base_url)
    store.create_assessment(
        assessment_id=assessment_id, target_url=base_url, host=parts.hostname or "",
        profile=profile, authorized_by="QA Team", program_name="Sentinel Lab",
        policy_url="", scope=scope_payload(base_url, **overrides),
    )
    return assessment_id


def run_lab_assessment(store: Store, base_url: str, profile: str = "standard",
                       **overrides) -> str:
    assessment_id = create_record(store, base_url, profile, **overrides)
    run_assessment(store, assessment_id)
    return assessment_id
