"""Builds the explanation of a result: rule-based always, improved by an LLM when possible."""

import json
import logging
from bisect import bisect_right
from collections import Counter
from contextlib import suppress
from hashlib import sha256
from typing import Annotated, Any, Literal, Protocol

from pydantic import Field

from ..result import Result, Strict
from . import facts, reply, rules
from .providers import Provider, ProviderError

log = logging.getLogger(__name__)

MAX_LLM_FINDINGS = 25
MAX_RESPONSE_BYTES = 2_000_000
ENVELOPE_BYTES = 1_000  # the id, state and times that the API adds

type Source = Literal["llm", "rule_based"]


class FindingExplanation(Strict):
    type: str
    key: str
    source: Source
    plain_english: str
    troubleshooting_steps: list[str]


class Explanation(Strict):
    source: Source
    provider: Literal["anthropic", "openai", "gemini"] | None
    cached: bool
    summary: str
    per_finding: Annotated[list[FindingExplanation], Field(max_length=200)]


class Cache(Protocol):
    def get(self, key: str) -> dict[str, Any] | None: ...

    def put(self, key: str, provider: Provider, content: dict[str, Any]) -> None: ...


def rule_based(result: Result) -> Explanation:
    explained = []
    for finding in result.findings:
        text, steps = rules.explain(finding)
        explained.append(
            FindingExplanation(
                type=finding.type,
                key=finding.key,
                source="rule_based",
                plain_english=text,
                troubleshooting_steps=steps,
            )
        )
    return Explanation(
        source="rule_based",
        provider=None,
        cached=False,
        summary=rules.summarise(result),
        per_finding=explained,
    )


def cache_key(provider: Provider, message: str) -> str:
    parts = [provider.name, provider.model, reply.PROMPT_VERSION, message]
    return sha256(json.dumps(parts).encode()).hexdigest()


def _ask(
    provider: Provider, cache: Cache, message: str, count: int, known: dict[str, str]
) -> tuple[reply.Reply, bool]:
    key = cache_key(provider, message)
    stored = cache.get(key)
    if stored is not None:
        with suppress(reply.RejectedReply):  # stored before a check became stricter
            return reply.accept(json.dumps(stored), count, known), True
    answer = reply.accept(provider.complete(reply.SYSTEM, message, reply.SCHEMA), count, known)
    cache.put(key, provider, answer.model_dump())  # still pseudonymised
    return answer, False


def explain(result: Result, provider: Provider | None, cache: Cache) -> Explanation:
    """Never fails because of the provider: every finding keeps its rule-based text."""
    fallback = rule_based(result)
    top = result.findings[:MAX_LLM_FINDINGS]
    if provider is None or not top:
        return fallback
    described, tokens = facts.build(top)
    message = reply.user_message(described, result.truncation.total_findings)
    try:
        answer, cached = _ask(provider, cache, message, len(top), tokens.values)
    except (ProviderError, reply.RejectedReply) as exc:
        log.warning("explanation falls back to rules: %s", exc)
        return fallback
    per_finding = list(fallback.per_finding)
    for item in answer.findings:
        finding = top[item.id - 1]
        per_finding[item.id - 1] = FindingExplanation(
            type=finding.type,
            key=finding.key,
            source="llm",
            plain_english=reply.restore(item.plain_english, tokens.values),
            troubleshooting_steps=[
                reply.restore(step, tokens.values) for step in item.troubleshooting_steps
            ],
        )
    return Explanation(
        source="llm",
        provider=provider.name,
        cached=cached,
        summary=reply.restore(answer.summary, tokens.values),
        per_finding=per_finding,
    )


def _too_large(result: Result, explanation: Explanation) -> bool:
    """Measured the way the API sends it."""
    content = result.model_dump(mode="json") | {"explanation": explanation.model_dump(mode="json")}
    text = json.dumps(content, ensure_ascii=False, separators=(",", ":"))
    return len(text.encode()) + ENVELOPE_BYTES > MAX_RESPONSE_BYTES


def _keep(result: Result, count: int) -> Result:
    """Only the first findings. Totals stay, but the timeline counts returned findings (7.4)."""
    findings = result.findings[:count]
    starts = [bucket.start_ts for bucket in result.timeline_buckets]
    events = Counter(max(0, bisect_right(starts, f.first_ts) - 1) for f in findings)
    return result.model_copy(
        update={
            "findings": findings,
            "truncation": result.truncation.model_copy(update={"findings_truncated": True}),
            "timeline_buckets": [
                bucket.model_copy(update={"anomaly_events": events[position]})
                for position, bucket in enumerate(result.timeline_buckets)
            ],
        }
    )


def fit(result: Result, explanation: Explanation) -> tuple[Result, Explanation]:
    """Keep the response within SPEC 7.3: first drop LLM text, then the last findings."""
    if not _too_large(result, explanation):
        return result, explanation
    explanation = rule_based(result)
    while _too_large(result, explanation) and result.findings:
        result = _keep(result, len(result.findings) * 9 // 10)
        explanation = rule_based(result)
    return result, explanation
