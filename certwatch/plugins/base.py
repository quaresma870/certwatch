"""Base class for certwatch plugins."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Any

from certwatch.core.engagement import Engagement
from certwatch.core.models import Finding, ModuleResult


class BasePlugin(ABC):
    name: str = "base"
    category: str = "recon"

    def __init__(self, engagement: Engagement):
        self.engagement = engagement

    def run(self, target: str, **kwargs: Any) -> ModuleResult:
        start = time.monotonic()
        try:
            findings = self.scan(target, **kwargs)
            result = ModuleResult(module=self.name, findings=findings)
        except Exception as exc:
            result = ModuleResult(module=self.name, error=str(exc))
        result.duration_ms = (time.monotonic() - start) * 1000
        return result

    @abstractmethod
    def scan(self, target: str, **kwargs: Any) -> list[Finding]:
        """Implement the actual scan."""
