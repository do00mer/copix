"""Detection module registry. Each module is independent and evidence-bound."""
from __future__ import annotations

from . import (
    api_security,
    auth,
    cms,
    cookies,
    cors,
    exposure,
    headers_config,
    injection,
    listing,
    tls_config,
)

MODULES = [
    headers_config,
    cookies,
    tls_config,
    listing,
    cms,
    auth,
    cors,
    api_security,
    exposure,
    injection,
]

__all__ = ["MODULES"]
