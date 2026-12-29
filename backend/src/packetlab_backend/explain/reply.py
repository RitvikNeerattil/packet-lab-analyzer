"""The prompt, the shape of the answer, and the checks an answer has to pass."""

import json
import re
from collections.abc import Mapping, Sequence
from typing import Annotated, Any
from unicodedata import category, normalize

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from .facts import Facts

PROMPT_VERSION = "1"

SYSTEM = """\
You explain network problems to an IT technician who is not a protocol expert.

You receive findings that a program detected in a packet capture, as JSON. For each finding \
write what happened and why it matters in two to four plain sentences, then two to five \
concrete troubleshooting steps, most useful first. Also write a summary of the whole capture \
in at most four sentences that starts with the most serious problem and says when findings \
probably share a cause.

Rules:
- Use only the given facts. A finding shows a symptom, so name likely causes as possibilities.
- Tokens such as HOST_1, MAC_2, NAME_1 and OID_1 stand for real addresses, names and trap ids. \
Copy them exactly where you mean that device or name. Never invent a token, an address, a \
domain name or a link.
- Severity is already decided. Do not dispute it.
- Prefer commands that exist on common systems, and say what result to look for.
- Plain text only, without Markdown.
"""

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "plain_english": {"type": "string"},
                    "troubleshooting_steps": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["id", "plain_english", "troubleshooting_steps"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["summary", "findings"],
    "additionalProperties": False,
}

TOKEN = re.compile(r"(?i)(?<![a-z0-9_])(?:HOST|MAC|NAME|OID)_[0-9]\w*")
# Addresses and links can only be made up, because none were sent.
INVENTED = re.compile(
    r"""(?ix)
      // | (?<!\w)www\.
    | (?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)                      # IPv4
    | (?<!\w)[0-9a-f]{1,4}:: | ::[0-9a-f]{1,4}(?!\w)                  # short IPv6
    | (?<!\w)(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?!\w)                 # full IPv6
    | (?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}                               # MAC
    | (?<![\w.])[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}(?!\.?\w)
    """
)
# No name was sent either, so a dotted word is refused unless it is known to be something else.
# Listing what is allowed keeps every other ending out, including ones that do not exist yet.
# A last label with a digit or an underscore, as in "net.ipv4.tcp_rmem", cannot end a host name.
DOTTED = re.compile(r"(?<![\w-])[\w-]+(?:\.[\w-]+)+")
ENDS_A_NAME = re.compile(r"(?:xn--|[^\W\d_]{2,}(?![^\W-]))")
FILES = frozenset(
    ["cap", "cfg", "conf", "exe", "gz", "ini", "log", "pcap", "pcapng", "service", "txt"]
)
# What follows the host in a link: a port, a path, a query or a fragment.
LINK_TAIL = re.compile(r"\.?(?::\d|[/\\?#][^\s/])")
# Display filter fields and kernel settings that a host name could look like.
FIELDS = frozenset(
    (
        *("arp.duplicate-address-detected", "arp.duplicate-address-frame", "arp.isannouncement"),
        *("arp.isgratuitous", "arp.isprobe", "arp.opcode"),
        *("dns.a", "dns.aaaa", "dns.cname", "dns.flags", "dns.flags.aa", "dns.flags.ad"),
        *("dns.flags.authoritative", "dns.flags.cd", "dns.flags.opcode", "dns.flags.ra"),
        *("dns.flags.rcode", "dns.flags.rd", "dns.flags.recavail", "dns.flags.recdesired"),
        *("dns.flags.response", "dns.flags.tc", "dns.flags.truncated", "dns.id"),
        *("dns.qry.class", "dns.qry.name", "dns.qry.type", "dns.resp.name", "dns.resp.ttl"),
        *("dns.resp.type", "dns.time"),
        *("dhcp.option.dhcp", "dhcp.option.hostname"),
        *("eth.addr", "eth.dst", "eth.dst.ig", "eth.dst.lg", "eth.ig", "eth.lg", "eth.src"),
        *("eth.src.ig", "eth.src.lg", "eth.type"),
        *("frame.len", "frame.number", "frame.protocols", "frame.time"),
        *("icmp.code", "icmp.type", "icmpv6.code", "icmpv6.type"),
        *("ip.addr", "ip.dst", "ip.flags", "ip.flags.df", "ip.flags.mf", "ip.flags.rb"),
        *(
            "ip.checksum",
            "ip.host",
            "ip.id",
            "ip.len",
            "ip.proto",
            "ip.src",
            "ip.ttl",
            "ip.version",
        ),
        *("ipv6.addr", "ipv6.dst", "ipv6.hlim", "ipv6.nxt", "ipv6.src"),
        *("net.ipv4.conf.all.forwarding", "net.ipv6.conf.all.forwarding"),
        *("snmp.community", "snmp.version"),
        *("tcp.ack", "tcp.analysis", "tcp.analysis.flags", "tcp.analysis.retransmission"),
        *("tcp.connection.fin", "tcp.connection.rst", "tcp.connection.syn", "tcp.dstport"),
        *("tcp.flags", "tcp.flags.ack", "tcp.flags.fin", "tcp.flags.push", "tcp.flags.reset"),
        *("tcp.flags.syn", "tcp.len", "tcp.port", "tcp.seq", "tcp.srcport", "tcp.stream"),
        *("tcp.checksum", "tcp.payload", "tcp.window"),
        *("udp.checksum", "udp.dstport", "udp.length", "udp.port", "udp.srcport", "udp.stream"),
        *("vlan.etype", "vlan.id", "vlan.priority"),
    )
)
LOCAL_PATH = re.compile(
    r"(?<![\w/.:-])(?:/(?:etc|opt|proc|run|sys|tmp|usr|var)|\.|~)(?:/[\w.-]*\w)+(?![\w-])/?"
)
# The variation selectors only choose how an emoji is drawn.
FOLDED = str.maketrans({"\u3002": ".", "\uff61": ".", "\ufe0e": None, "\ufe0f": None})
# Control characters (PostgreSQL refuses NUL), invisible marks, some of which reorder the text
# around them, lone surrogates and unusual line breaks.
UNPRINTABLE = frozenset(["Cc", "Cf", "Cs", "Zl", "Zp"])

type Prose = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1500)]
type Step = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


class RejectedReply(ValueError):
    """The answer broke a rule. The message never quotes the answer."""


class ReplyItem(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    id: int
    plain_english: Prose
    troubleshooting_steps: Annotated[list[Step], Field(min_length=1, max_length=8)]


class Reply(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    summary: Prose
    findings: Annotated[list[ReplyItem], Field(max_length=25)]

    def texts(self) -> list[str]:
        out = [self.summary]
        for item in self.findings:
            out += [item.plain_english, *item.troubleshooting_steps]
        return out


def user_message(facts: Sequence[Facts], total_findings: int) -> str:
    """Canonical JSON, so equal findings give an equal prompt and cache key."""
    content = {"findings_in_capture": total_findings, "findings": list(facts)}
    return json.dumps(content, sort_keys=True, separators=(",", ":"))


def _unprintable(text: str) -> bool:
    return any(category(char) in UNPRINTABLE and char not in "\t\n\r" for char in text)


def _invented(text: str) -> bool:
    # Wide digits and the other dots that a browser accepts in names count as the plain ones.
    text = normalize("NFKC", text.translate(FOLDED))
    # A mark that did not merge with its letter would split a name in two.
    if INVENTED.search(text) or any(category(char).startswith("M") for char in text):
        return True
    text = LOCAL_PATH.sub(" ", text)
    for match in DOTTED.finditer(text):
        name = match[0].lower()
        ending = name.rpartition(".")[2].strip("_-")
        if not ENDS_A_NAME.match(ending):
            continue
        # "ip.src/ip.dst" is a pair of fields, but "ip.id/login" is a link.
        after = DOTTED.match(text, match.end() + 1)
        pair = text.startswith("/", match.end()) and after and after[0].lower() in FIELDS
        link = LINK_TAIL.match(text, match.end()) and not (pair and name in FIELDS)
        user = text[: match.start()].endswith("@")
        if link or user or (name not in FIELDS and ending not in FILES):
            return True
    return False


def accept(text: str, count: int, known: Mapping[str, str]) -> Reply:
    """Parse an answer to `count` findings, or raise RejectedReply."""
    try:
        reply = Reply.model_validate_json(text)
    except ValidationError:
        raise RejectedReply("schema") from None
    if sorted(item.id for item in reply.findings) != list(range(1, count + 1)):
        raise RejectedReply("finding ids")
    for part in reply.texts():
        if any(token not in known for token in TOKEN.findall(part)):
            raise RejectedReply("unknown token")
        if _unprintable(part):
            raise RejectedReply("control characters")
        if _invented(part):
            raise RejectedReply("invented address or link")
    return reply


def restore(text: str, known: Mapping[str, str]) -> str:
    """Put the real values back in one pass, so a value that looks like a token stays as it is."""
    return TOKEN.sub(lambda match: known[match[0]], text)
