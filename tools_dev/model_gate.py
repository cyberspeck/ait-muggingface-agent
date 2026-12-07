"""Spending gate for the dev tools: opt-in, per-run cap ($0.29) and circuit breaker.

From the team repo's pipeline/models.py (event day); only the parts the dev tools use."""
from __future__ import annotations

import math
import threading



MAX_RUN_BUDGET_USD = 0.29


def run_budget(value=None):
    """The team's per-run ceiling cannot be raised by an old environment file."""
    budget = MAX_RUN_BUDGET_USD if value is None else float(value)
    if not math.isfinite(budget) or not 0 < budget <= MAX_RUN_BUDGET_USD:
        raise ValueError("run budget must be positive and at most $0.29 (team's sub-$0.30 limit)")
    return budget


class ModelCallsDisabled(RuntimeError):
    """Paid Arena calls require a deliberate opt-in, independently of key presence."""


class ArenaModelGate:
    """Central live-runner gate: opt-in, shared spend cap and circuit breaker.

    The runner reserves against its shared ledger before calling this adapter and
    accounts usage afterwards. Construction never makes a network request.
    """

    def __init__(self, client, ledger, *, allow_calls=False, decision_client=None):
        self.client, self.ledger, self.allow_calls = client, ledger, allow_calls
        self.decision_client = decision_client
        self.failures = 0
        self.lock = threading.Lock()

    def ensure_enabled(self):
        if not self.allow_calls:
            raise ModelCallsDisabled("OpenRouter disabled; explicit --allow-model-calls opt-in required")
        with self.lock:
            if self.failures >= 2:
                raise ModelCallsDisabled("OpenRouter circuit breaker open after two consecutive failures")

    def chat(self, body):
        if body.get("model") != "google/gemma-4-31b-it":
            raise ValueError("the Arena chat adapter permits only the fixed Gemma model")
        return self._request(self.client, "/chat/completions", body)

    def decide(self, body):
        if body.get("model") != "typesafe/jev-1.14":
            raise ValueError("the Arena decision adapter permits only Jev 1.14")
        return self._request(self.decision_client, "/decisions", body)

    def _request(self, client, path, body):
        self.ensure_enabled()
        if client is None:
            raise ModelCallsDisabled("model transport is not configured")
        with self.ledger.lock:
            limit = run_budget(self.ledger.budget)
            if (not math.isfinite(self.ledger.spent) or not math.isfinite(self.ledger.reserved)
                    or self.ledger.spent < 0 or self.ledger.reserved < 0
                    or self.ledger.spent + self.ledger.reserved > limit):
                raise ModelCallsDisabled("local model spend cap reached")
        try:
            # Do not silently replay a model request that may already have been billed.
            # The HTTP client still honours explicit pre-execution rate-limit responses.
            result = client.post(path, body, retry=False)
        except Exception:
            with self.lock:
                self.failures += 1
            raise
        with self.lock:
            self.failures = 0
        return result


