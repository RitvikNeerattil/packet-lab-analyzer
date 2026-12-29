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
# "example.com" is a name but "resolv.conf" and "tcp.analysis.flags" are not. Only the last label
# can tell them apart, so this knows the common endings. Replies are shown as plain text, which
# leaves a missed name harmless to click. ".name" is left out because of the field dns.qry.name.
DOTTED = re.compile(r"(?i)(?<![\w-])((?:[\w-]+\.)+[a-z]{2,24})(?![\w-])(/?)")
ENDINGS = frozenset(
    (
        *("com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "dev", "app"),
        *("cloud", "online", "site", "top", "xyz", "test", "example", "invalid", "localhost"),
        *("local", "lan", "home", "internal", "corp", "arpa"),
    )
)
NOT_COUNTRIES = frozenset(["gz", "id", "js", "ko", "md", "py", "rc", "sh", "so"])
# First words of display filter fields and kernel settings, as in "ip.src/ip.dst".
FIELDS = frozenset(
    (
        *("arp", "dhcp", "dns", "eth", "frame", "icmp", "icmpv6", "ip", "ipv6", "net", "snmp"),
        *("tcp", "udp", "vlan"),
    )
)
# With these in between, two last letters are a field too: "ip.flags.df", "eth.dst.ig".
SUBFIELDS = frozenset(["dst", "flags", "src"])
IDEOGRAPHIC_DOTS = str.maketrans("\u3002\uff61", "..")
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
    text = normalize("NFKC", text.translate(IDEOGRAPHIC_DOTS))
    if INVENTED.search(text):
        return True
    for match in DOTTED.finditer(text):
        start, *middle, ending = match[1].lower().split(".")
        short_field = start in FIELDS and SUBFIELDS.issuperset(middle)
        country = len(ending) == 2 and ending not in NOT_COUNTRIES and not short_field
        # "name.word/" starts a link, unless it is part of a path such as /etc/cron.daily/
        part_of_path = text[: match.start()].endswith("/")
        link = match[2] and not part_of_path and start not in FIELDS
        if link or country or ending in ENDINGS:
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
