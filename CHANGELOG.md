# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). There is no
tagged release yet.

## Unreleased

### Added

- Analysis engine for pcap and pcapng: protocols, talkers, conversations, timeline, and 11
  types of finding (TCP retransmissions, zero windows and reset storms, duplicate IP
  addresses, gratuitous ARP, ARP spoofing, VLAN double tags, mismatches and reserved IDs,
  SNMP traps, DNS failures).
- Parser container without network and secrets, with a new sandboxed process per capture.
- API with hostile upload handling, job queue, live status, delete tokens, rate limits and
  automatic deletion.
- Explanations: rule-based text for every finding, optionally improved by Anthropic, any
  OpenAI-compatible server, or Gemini. Addresses and names are replaced before anything is
  sent, answers are checked, and accepted answers are cached.
- Web interface with timeline, protocol breakdown, findings, talkers and conversations. Dark
  mode, keyboard use, and screens from 360 pixels.
- Six synthetic demo captures.
- Docker Compose setup, and tests against the running containers in CI.
- Generator for synthetic captures, and an accuracy suite with 122 scenarios.
