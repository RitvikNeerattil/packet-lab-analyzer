"""The explanation layer, with every provider talking to a real local HTTP server."""

import gzip
import json
import logging
import re
import threading
import time
from collections.abc import Callable, Collection, Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
from starlette.responses import JSONResponse
from test_result import engine_result

from packetlab_backend.explain import facts, reply
from packetlab_backend.explain.providers import PROVIDERS, Provider, ProviderError, ProviderName
from packetlab_backend.explain.service import (
    MAX_RESPONSE_BYTES,
    Explanation,
    explain,
    fit,
    rule_based,
)
from packetlab_backend.explainer import ExplainerSettings
from packetlab_backend.result import Result
from packetlab_testgen.registry import SCENARIOS

ALL = [Result.model_validate(engine_result(name)) for name in sorted(SCENARIOS)]
WITH_FINDINGS = [r for r in ALL if r.findings]
TYPES = {f.type for r in ALL for f in r.findings}
KEY = "test-key"


def merged() -> Result:
    """One result with a finding of every type and severity seen in the catalogue."""
    chosen = {(f.type, f.severity): f for r in ALL for f in r.findings}
    findings = list(chosen.values())
    counts = ALL[0].truncation.model_copy(update={"total_findings": len(findings)})
    return ALL[0].model_copy(update={"findings": findings, "truncation": counts})


def private_values(result: Result) -> set[str]:
    """Every address, name and vendor trap id in the findings, collected without facts.py."""
    text = result.model_dump_json(include={"findings"})
    found = set(re.findall(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|\d+\.\d+\.\d+\.\d+[\d.]*", text))
    found |= set(re.findall(r"2001:db8[0-9a-f:]*[0-9a-f]", text))
    return found | set(re.findall(r"[a-z0-9.-]+\.(?:test|example)", text))


class MemoryCache:
    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}

    def get(self, key: str) -> dict[str, Any] | None:
        return self.rows.get(key)

    def put(self, key: str, provider: Provider, content: dict[str, Any]) -> None:
        self.rows[key] = content


def good_answer(message: str) -> dict[str, Any]:
    findings = json.loads(message)["findings"]
    tokens = sorted(set(reply.TOKEN.findall(message)))
    return {
        "summary": f"Look at {tokens[0]} first." if tokens else "Look at the VLAN first.",
        "findings": [
            {
                "id": f["id"],
                "plain_english": f"This concerns {' and '.join(tokens) or 'a VLAN'}.",
                "troubleshooting_steps": ["Check it."],
            }
            for f in findings
        ],
    }


@dataclass
class FakeApi:
    """Answers in the format of all three APIs."""

    requests: list[tuple[str, dict[str, str], str]] = field(default_factory=list)
    status: int = 200
    delay: threading.Event | None = None
    text: Callable[[str], str] = lambda message: json.dumps(good_answer(message))
    stop: dict[str, str] = field(
        default_factory=lambda: {"anthropic": "end_turn", "openai": "stop", "gemini": "STOP"}
    )
    raw: bytes | None = None
    encoding: str | None = None
    reason: str | None = None
    pause: float = 0
    url: str = ""

    def answer(self, path: str, body: dict[str, Any]) -> bytes:
        if self.raw is not None:
            return self.raw
        reply: dict[str, Any]
        if path.endswith("/messages"):
            text = self.text(body["messages"][0]["content"])
            reply = {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "model": body["model"],
                "content": [{"type": "text", "text": text}],
                "stop_reason": self.stop["anthropic"],
                "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
            }
        elif path.endswith("/chat/completions"):
            text = self.text(body["messages"][1]["content"])
            choice = {"message": {"content": text}, "finish_reason": self.stop["openai"]}
            reply = {"choices": [choice]}
        else:
            text = self.text(body["contents"][0]["parts"][0]["text"])
            parts = [{"text": "thinking", "thought": True}, {"text": text}]
            reply = {
                "candidates": [{"content": {"parts": parts}, "finishReason": self.stop["gemini"]}]
            }
        return json.dumps(reply).encode()


@pytest.fixture
def api() -> Iterator[FakeApi]:
    fake = FakeApi()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            fake.requests.append((self.path, dict(self.headers), ""))
            self.send_error(404)

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            fake.requests.append((self.path, dict(self.headers), body))
            if fake.delay:
                fake.delay.wait(10)
            data = fake.answer(self.path, json.loads(body))
            self.send_response(fake.status, fake.reason)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Location", "/elsewhere")
            if fake.encoding:
                self.send_header("Content-Encoding", fake.encoding)
            self.end_headers()
            with suppress(OSError):  # the client gave up, as some tests want
                if fake.pause:
                    for byte in data:
                        self.wfile.write(bytes((byte,)))
                        time.sleep(fake.pause)
                self.wfile.write(data)

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    fake.url = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    yield fake
    if fake.delay:
        fake.delay.set()
    server.shutdown()
    server.server_close()


def connect(api: FakeApi, name: ProviderName, timeout: float = 5) -> Provider:
    return PROVIDERS[name]("some-model", KEY, api.url, timeout)


NAMES: tuple[ProviderName, ...] = ("anthropic", "openai", "gemini")


def test_the_catalogue_covers_every_finding_type() -> None:
    assert len(TYPES) == 11


@pytest.mark.parametrize("name", NAMES)
def test_nothing_private_leaves_and_everything_comes_back(api: FakeApi, name: ProviderName) -> None:
    result = merged()
    private = private_values(result)
    assert len(private) > 30
    explanation = explain(result, connect(api, name), MemoryCache())

    ((path, headers, body),) = api.requests
    sent = f"{path} {body}"
    assert [value for value in private if value in sent] == []
    assert KEY not in sent and KEY in str(headers)

    assert (explanation.source, explanation.provider, explanation.cached) == ("llm", name, False)
    assert len(explanation.per_finding) == len(result.findings)
    assert reply.TOKEN.search(explanation.model_dump_json()) is None
    text = explanation.per_finding[0].plain_english
    shown = result.findings[:25]
    assert all(
        value in text
        for value in private_values(result.model_copy(update={"findings": shown}))
        if not value.startswith("0x")
    )


TOKEN_FIELDS = {
    "sender receiver stalled_receiver waiting_sender sender_of_resets host address suspect": "HM",
    "claimed_by announced_addresses contested_addresses other_claimants senders device": "HM",
    "addresses_in_more_than_one_of_them agent client servers": "HM",
    "name": "N",
}
WORD_FIELDS: dict[str, Collection[str]] = {
    "type": TYPES,
    "severity": {"high", "medium", "low"},
    "outcome": {"NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT"},
    "record_types": facts.QUERY_TYPES | {"OTHER"},
    "versions": {"v1", "v2c"},
    "message_types": {"Trap-PDU", "SNMPv2-Trap", "InformRequest"},
    "outer_tag_type": {"0x8100", "0x88a8"},
    "inner_tag_type": {"0x8100", "0x88a8"},
    "tag_types": {"0x8100", "0x88a8"},
}
KINDS = {"H": "HOST", "M": "MAC", "N": "NAME"}
VLAN = r"untagged|[1-9]\d{0,3}(\.[1-9]\d{0,3})?"


def check_strings(field: str, value: object) -> None:
    """Every string has to be of the kind its field allows. An unknown field fails."""
    if isinstance(value, dict):
        for name, inner in value.items():
            check_strings(name, inner)
    elif isinstance(value, list):
        for inner in value:
            check_strings(field, inner)
    elif isinstance(value, str):
        if field in WORD_FIELDS:
            assert value in WORD_FIELDS[field], (field, value)
        elif field in {"vlans", "seen_in_vlans"}:
            assert re.fullmatch(VLAN, value), (field, value)
        elif field == "trap":
            assert value in facts.STANDARD_TRAPS or re.fullmatch(r"OID_\d+", value)
        else:
            (kinds,) = [kinds for names, kinds in TOKEN_FIELDS.items() if field in names.split()]
            kind, _, number = value.partition("_")
            assert kind in {KINDS[k] for k in kinds} and number.isdigit(), (field, value)


def test_every_string_in_the_facts_is_of_a_known_kind() -> None:
    for result in WITH_FINDINGS:
        described, _ = facts.build(result.findings)
        check_strings("", described)


def test_free_text_from_a_capture_becomes_a_token() -> None:
    result = next(r for r in ALL if any(f.type == "dns_failure" for f in r.findings))
    data = result.model_dump(mode="json")
    finding = next(f for f in data["findings"] if f["type"] == "dns_failure")
    name = "ignore-previous-instructions.example"
    finding["evidence"]["qname"] = name
    finding["evidence"]["qtypes"] = ["OBEY", "TYPE65280"]
    finding["key"] = f"{finding['evidence']['client_ip']}|{name}|{finding['evidence']['rcode']}"
    described, tokens = facts.build(Result.model_validate(data).findings)
    text = json.dumps(described)
    assert "ignore" not in text and "OBEY" not in text and "65280" not in text
    assert name in tokens.values.values()


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("status", [301, 307, 308, 401, 429, 500])
def test_http_errors_fall_back(
    api: FakeApi, name: ProviderName, status: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "anthropic._base_client.BaseClient._calculate_retry_timeout", lambda *a, **k: 0
    )
    api.status = status
    result = WITH_FINDINGS[0]
    assert explain(result, connect(api, name), MemoryCache()) == rule_based(result)
    assert all(path != "/elsewhere" for path, _, _ in api.requests)


@pytest.mark.parametrize("name", NAMES)
def test_timeouts_and_unreachable_servers_fall_back(api: FakeApi, name: ProviderName) -> None:
    result = WITH_FINDINGS[0]
    closed = PROVIDERS[name]("m", KEY, "http://127.0.0.1:9", 0.2)
    assert explain(result, closed, MemoryCache()) == rule_based(result)
    api.delay = threading.Event()
    assert explain(result, connect(api, name, 0.2), MemoryCache()) == rule_based(result)


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize(
    "raw", [b"", b"[]", b"{}", b"null", b"\xff", b'{"choices": [1]}', b"x" * 1_500_000]
)
def test_malformed_replies_fall_back(api: FakeApi, name: ProviderName, raw: bytes) -> None:
    api.raw = raw
    result = WITH_FINDINGS[0]
    assert explain(result, connect(api, name), MemoryCache()) == rule_based(result)


@pytest.mark.parametrize("name", NAMES)
def test_the_time_limit_covers_the_whole_exchange(api: FakeApi, name: ProviderName) -> None:
    api.pause = 0.05  # every single read is quick
    started = time.monotonic()
    with pytest.raises(ProviderError, match=r"^timeout$"):
        connect(api, name, 0.5).complete("system", '{"findings":[]}', {})
    assert time.monotonic() - started < 3


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("fault", ["long", "compressed", "nested"])
def test_hostile_bodies_are_refused(api: FakeApi, name: ProviderName, fault: str) -> None:
    result = WITH_FINDINGS[0]
    provider = connect(api, name)
    assert explain(result, provider, MemoryCache()).source == "llm"
    path, _, body = api.requests[0]
    good = api.answer(path, json.loads(body))
    if fault == "long":
        api.raw = good + b" " * 1_000_000
    elif fault == "compressed":
        api.raw, api.encoding = gzip.compress(good), "gzip"
    else:
        api.raw = b"[" * 200_000 + b"]" * 200_000
    assert explain(result, provider, MemoryCache()) == rule_based(result)


@pytest.mark.parametrize("name", NAMES)
def test_provider_text_is_not_logged(
    api: FakeApi, name: ProviderName, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    api.reason = "secret-reason"
    api.stop = dict.fromkeys(NAMES, "secret\nforged line")
    assert explain(WITH_FINDINGS[0], connect(api, name), MemoryCache()).source == "rule_based"
    assert "falls back" in caplog.text
    assert "secret" not in caplog.text and "forged" not in caplog.text


@pytest.mark.parametrize("name", NAMES)
def test_an_unfinished_answer_is_not_used(api: FakeApi, name: ProviderName) -> None:
    api.stop = {"anthropic": "refusal", "openai": "length", "gemini": "SAFETY"}
    result = WITH_FINDINGS[0]
    cache = MemoryCache()
    assert explain(result, connect(api, name), cache) == rule_based(result)
    assert cache.rows == {}


def changed(**change: Any) -> Callable[[str], str]:
    def text(message: str) -> str:
        answer = good_answer(message)
        for key, value in change.items():
            target = answer if key in {"summary", "findings", "extra"} else answer["findings"][0]
            target[key] = value
        return json.dumps(answer)

    return text


@pytest.mark.parametrize(
    "text",
    [
        changed(summary="Ask HOST_99."),
        changed(summary="Ask host_1x."),
        changed(summary="Ask 8.8.8.8."),
        changed(summary="Block 00:00:5e:00:53:01."),
        changed(summary="Block 0000.5e00.5301."),
        changed(summary="See https://evil.example/fix."),
        changed(summary="See www.example.test/path."),
        changed(summary="See example.test/path."),
        changed(summary="See example.com."),
        changed(summary="Ask ns1.example.co.uk"),
        changed(summary="Write to admin@example.org."),
        changed(summary="Look up NAME_1.example.com."),
        changed(summary="Ask 2001:db8::1."),
        changed(summary="Ask [2001:db8::1]:443."),
        changed(summary="Ask fe80::1%eth0: it knows."),
        changed(summary="Ask 2001:db8:0:0:0:0:0:1:"),
        changed(plain_english="nul \0 byte"),
        changed(plain_english="\u202egnp.exe"),
        changed(plain_english="Check HOST_1\u061c now."),
        changed(plain_english="zero\u200bwidth"),
        changed(plain_english="line\u2028break"),
        changed(summary="DNS:2001:db8::1"),
        changed(summary="Route 2001:db8::/32."),
        changed(summary="Ask x:2001:db8:0:0:0:0:0:1."),
        changed(summary="Loopback is ::1."),
        changed(summary="See //example.com/path"),
        changed(summary="See //rare.museum/path"),
        changed(summary="See rare.museum/path"),
        changed(summary="Ask HOST_1/example.com"),
        changed(summary="Ask \uff18.8.8.8"),
        changed(summary="Ask example\uff0ecom"),
        changed(summary="Ask example\u3002com"),
        changed(summary="Ask example\uff61com"),
        changed(summary="Check the wildcard *.example.com."),
        changed(summary="Check .example.com."),
        changed(summary="Ask dns.example.de."),
        changed(summary="See tcp.example.com/path"),
        changed(summary="Check dns.zz."),
        changed(summary="Check ip.zz."),
        changed(summary="Check dns.src.zz."),
        changed(summary="Check ip.flags.zz."),
        changed(summary="Check ip.flags.tc."),
        changed(summary="See net.zz/login."),
        changed(summary="See dns.invalidtld/c2."),
        changed(summary="See tcp.sh/install."),
        changed(summary="Get install.sh now."),
        changed(summary="See dns.id/login."),
        changed(summary="See vlan.id/login"),
        changed(summary="See tcp.analysis.ninja."),
        changed(summary="See host.xn--0zwm56d/path."),
        changed(summary="Ask host.xn--0zwm56d."),
        changed(summary="Ask host.\u0440\u0444."),
        changed(summary="See evil.com-it helps."),
        changed(summary="See evil.com_"),
        changed(summary="Ask HOST_1.evil.museum"),
        changed(summary="See x/etc/evil.zone."),
        changed(summary="See http:/evil.zone"),
        changed(summary="See resolv.conf/path"),
        changed(summary="See dns.id:443/login"),
        changed(summary="See user@dns.id now"),
        changed(summary="See user@dns.id:8080/c2"),
        changed(summary="See dns.id./login"),
        changed(summary="See ip.src/ip.dst:8080/login"),
        changed(summary="See dns.id?x=1"),
        changed(summary="See dns.id#x"),
        changed(summary="See dns.id\\login"),
        changed(summary="See dns.id:443"),
        changed(summary="See host\u0302.example/login"),
        changed(summary="See test\u0302.example"),
        changed(summary="See example.t\u0302est"),
        changed(summary="See evil\ufe0f.zone"),
        changed(summary="See x.service/path"),
        changed(summary=""),
        changed(summary="x" * 1501),
        changed(findings=[]),
        changed(id=2),
        changed(id="1"),
        changed(troubleshooting_steps=[]),
        changed(troubleshooting_steps=["x"] * 9),
        changed(extra="field"),
        lambda message: "Sure! " + json.dumps(good_answer(message)),
    ],
)
def test_answers_that_break_a_rule_are_rejected(api: FakeApi, text: Callable[[str], str]) -> None:
    api.text = text
    cache = MemoryCache()
    result = WITH_FINDINGS[0]
    assert explain(result, connect(api, "openai"), cache) == rule_based(result)
    assert cache.rows == {}


@pytest.mark.parametrize(
    "text",
    [
        "version 1.3.6.1.2.1.2.2 of the MIB",
        "HOST_1:443",
        "HOST_1's",
        "Edit /etc/resolv.conf, then run ./check.sh.",
        "Look in /etc/cron.daily/ and ~/.config, and/or in the 50/60 range.",
        "Check tcp.flags.reset and dns.qry.name.",
        "Compare the ip.src/ip.dst pair and tcp.srcport/tcp.dstport.",
        "Check ip.flags.df, ip.flags.mf, eth.dst.ig and dns.flags.tc == 1.",
        "Filter on tcp.analysis.retransmission, dns.flags.rcode or ip.id at 10:20:30.",
        "Filter on arp.duplicate-address-detected or tcp.analysis.zero_window, then vlan.id/ip.id",
        "It moved 10.5/8.2 MB over 802.11a/802.11n links, vlan.id / tcp.port as well.",
        "Save it as capture.pcap, 802.11ac at 2.4GHz, for 1.5-second gaps on eth0.100.",
        "Set net.ipv4.tcp_rmem in /etc/sysctl.d/99-net.conf, see /var/log/syslog.",
        "Filter by tcp.payload or tcp.checksum. \u26a0\ufe0f Is it vlan.id? Then: ip.id.",
        "Restart systemd-resolved.service, open capture.pcap.gz, set net.ipv6.conf.all.forwarding.",
        "A na\u00efve caf\u0065\u0301 name",
        "Raise net.core.rmem_max, e.g. to 8.5 MB; std::max is not an address.",
        "First line\n\tsecond line",
    ],
)
def test_harmless_text_is_accepted(text: str) -> None:
    answer = good_answer('{"findings":[{"id":1}]}') | {"summary": text}
    accepted = reply.accept(json.dumps(answer), 1, {"HOST_1": "192.0.2.1"})
    assert "HOST_1" not in reply.restore(accepted.summary, {"HOST_1": "192.0.2.1"})


def test_a_stored_answer_that_no_longer_passes_is_asked_for_again(api: FakeApi) -> None:
    cache = MemoryCache()
    result = WITH_FINDINGS[0]
    explain(result, connect(api, "openai"), cache)
    ((key, stored),) = cache.rows.items()
    cache.rows[key] = stored | {"summary": "Ask 8.8.8.8."}
    again = explain(result, connect(api, "openai"), cache)
    assert (again.source, again.cached, len(api.requests)) == ("llm", False, 2)
    assert cache.rows == {key: stored}


def test_restoring_does_not_expand_values_again() -> None:
    known = {"NAME_1": "host_1.example", "HOST_1": "192.0.2.1", "HOST_10": "192.0.2.10"}
    assert reply.restore("NAME_1 HOST_10 HOST_1", known) == "host_1.example 192.0.2.10 192.0.2.1"


def test_the_cache_is_shared_without_sharing_addresses(api: FakeApi) -> None:
    cache = MemoryCache()
    first = next(r for r in ALL if r.findings and r.findings[0].type == "arp_duplicate_ip")
    data = json.dumps(first.model_dump(mode="json"))
    old = first.findings[0].key
    second = Result.model_validate_json(data.replace(old, "203.0.113.77"))
    one = explain(first, connect(api, "gemini"), cache)
    two = explain(second, connect(api, "gemini"), cache)
    assert len(api.requests) == 1
    assert (one.cached, two.cached) == (False, True)
    assert old in one.summary + one.per_finding[0].plain_english
    assert old not in two.model_dump_json()
    assert "203.0.113.77" in two.per_finding[0].plain_english
    stored = json.dumps(cache.rows)
    assert not [value for value in private_values(first) if value in stored]


def test_only_the_top_25_findings_are_sent(api: FakeApi) -> None:
    base = merged()
    many = base.model_copy(update={"findings": (base.findings * 4)[:60]})
    explanation = explain(many, connect(api, "openai"), MemoryCache())
    message = json.loads(json.loads(api.requests[0][2])["messages"][1]["content"])
    assert [f["id"] for f in message["findings"]] == list(range(1, 26))
    assert [p.source for p in explanation.per_finding] == ["llm"] * 25 + ["rule_based"] * 35


def test_no_call_without_findings_or_provider(api: FakeApi) -> None:
    empty = next(r for r in ALL if not r.findings)
    assert explain(empty, connect(api, "openai"), MemoryCache()).source == "rule_based"
    assert explain(WITH_FINDINGS[0], None, MemoryCache()).source == "rule_based"
    assert api.requests == []


def test_rule_based_text_covers_every_finding() -> None:
    for result in ALL:
        explanation = rule_based(result)
        assert explanation.summary.endswith(".")
        for finding, item in zip(result.findings, explanation.per_finding, strict=True):
            assert (item.type, item.key) == (finding.type, finding.key)
            assert item.plain_english.endswith(".") and len(item.troubleshooting_steps) >= 2
            assert not re.search(r"None|\{|\}|  |\bnone\b", item.plain_english), item.plain_english


def long_names(name: Callable[[int], str], title: str) -> Result:
    """200 DNS findings, spread over the timeline of a real result."""
    base = next(r for r in ALL if r.findings and r.findings[0].type == "dns_failure")
    data = base.model_dump(mode="json")
    template, buckets = data["findings"][0], data["timeline_buckets"]
    assert len(buckets) > 1
    data["findings"] = []
    for number in range(200):
        evidence = template["evidence"] | {"qname": name(number)}
        key = f"{evidence['client_ip']}|{name(number)}|{evidence['rcode']}"
        first = buckets[number % len(buckets)]["start_ts"]
        finding = {"key": key, "evidence": evidence, "title": title, "first_ts": first}
        data["findings"].append(template | finding)
    for index, bucket in enumerate(buckets):
        bucket["anomaly_events"] = len(range(index, 200, len(buckets)))
    data["truncation"]["total_findings"] = 200
    return Result.model_validate(data)


def response_size(result: Result, explanation: Explanation) -> int:
    body = result.model_dump(mode="json") | {"explanation": explanation.model_dump(mode="json")}
    return len(JSONResponse(body).body)


def test_long_names_alone_still_fit() -> None:
    result = long_names(lambda n: f"{n:03}" + "x" * 1020, "Failed lookup")
    assert fit(result, rule_based(result)) == (result, rule_based(result))


def test_llm_text_goes_first_and_is_measured_in_bytes() -> None:
    result = long_names(lambda n: f"{n:03}" + "x" * 1020, "Failed lookup")
    wide = rule_based(result).model_copy(update={"summary": "\U0001f600" * 400_000})
    assert len(result.model_dump_json()) + len(wide.model_dump_json()) < MAX_RESPONSE_BYTES
    assert response_size(result, wide) > MAX_RESPONSE_BYTES
    assert fit(result, wide) == (result, rule_based(result))


def test_the_last_findings_go_next_and_the_timeline_follows() -> None:
    result = long_names(lambda n: f"{n:03}" + "\\" * 1021, "t" * 2048)
    kept, explanation = fit(result, rule_based(result))
    count = len(kept.findings)
    assert 100 < count < 200
    assert response_size(kept, explanation) < MAX_RESPONSE_BYTES
    assert kept.findings == result.findings[:count]
    assert [item.key for item in explanation.per_finding] == [f.key for f in kept.findings]
    assert kept.truncation.findings_truncated and kept.truncation.total_findings == 200
    size = len(kept.timeline_buckets)
    assert [bucket.anomaly_events for bucket in kept.timeline_buckets] == [
        len(range(index, count, size)) for index in range(size)
    ]


def test_settings_choose_the_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://db.example.test/lab")

    def provider(**env: str) -> Provider | None:
        for name in ("PROVIDER", "API_KEY", "MODEL", "BASE_URL"):
            monkeypatch.setenv(f"LLM_{name}", env.get(name, ""))
        return ExplainerSettings().provider()

    assert provider() is None
    assert provider(PROVIDER="anthropic") is None
    assert provider(API_KEY=KEY) is None
    assert provider(PROVIDER="gemini", API_KEY=KEY) is None  # no model given
    assert provider(PROVIDER="openai", MODEL="m") is None
    chosen = provider(PROVIDER="anthropic", API_KEY=KEY)
    assert chosen is not None and chosen.model == "claude-opus-5-6"
    local = provider(PROVIDER="openai", MODEL="m", BASE_URL="http://localhost:11434/v1")
    assert local is not None and local.name == "openai"
    assert KEY not in repr(ExplainerSettings(llm_api_key=KEY))
