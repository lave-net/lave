#!/usr/bin/env python3
"""Generate a local WRL candidate from OpenAI's published ChatGPT Voice list.

Only reads the two supplied files. Writes the candidate to stdout. Never
fetches a subscription, selects an exit, or publishes a router configuration.
"""
import argparse
import hashlib
import ipaddress
import json
import re
import sys
from datetime import datetime
from pathlib import Path

SOURCE = "https://openai.com/chatgpt-voice.json"
BEGIN = "# BEGIN Lave ChatGPT Voice"
END = "# END Lave ChatGPT Voice"
NAME = "lave_chatgpt_voice_v4"
HOSTS = "lave_chatgpt_voice_hosts"
ANCHOR = re.compile(
    r"[ \t]*rule[ \t]+udp:3478[ \t]*->[ \t]*direct"
    r"(?:[ \t]+@wan\(primary\))?[ \t]*(?:#.*)?"
)
MAX_BYTES = 512 * 1024
MAX_IPS = 4096
# Special-use space classified differently by older Python releases.
SPECIAL_USE = (ipaddress.IPv4Network("192.0.0.0/24"), ipaddress.IPv4Network("192.88.99.0/24"))


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def parse_list(payload):
    if len(payload) > MAX_BYTES:
        raise ValueError("oversized address list")
    data = json.loads(payload, object_pairs_hook=unique_keys)
    if not isinstance(data, dict) or not isinstance(data.get("creationTime"), str):
        raise ValueError("missing creationTime")
    created = datetime.fromisoformat(data["creationTime"].replace("Z", "+00:00"))
    if created.tzinfo is None:
        raise ValueError("missing creationTime timezone")
    items = data.get("prefixes")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_IPS:
        raise ValueError("empty or oversized prefixes")
    addresses = set()
    for item in items:
        if not isinstance(item, dict) or set(item) != {"ipv4Prefix"}:
            raise ValueError("unsupported address family or prefix object")
        value = item["ipv4Prefix"]
        if not isinstance(value, str) or not value.endswith("/32"):
            raise ValueError("expected IPv4 /32")
        addr = ipaddress.IPv4Address(value[:-3])
        if (
            not addr.is_global or addr.is_reserved or addr.is_multicast
            or any(addr in net for net in SPECIAL_USE) or addr in addresses
        ):
            raise ValueError("non-public or duplicate IPv4 address")
        addresses.add(addr)
    return created, sorted(addresses)


def generate(existing, payload, *, include_voice_domains=None):
    created, addresses = parse_list(payload)
    newline = "\r\n" if "\r\n" in existing else "\n"
    lines = existing.split(newline)
    if any("\r" in line or "\n" in line for line in lines):
        raise ValueError("inconsistent line endings")
    markers = [line for line in lines if line in (BEGIN, END)]
    if markers:
        if markers != [BEGIN, END]:
            raise ValueError("ambiguous managed block")
        first, last = lines.index(BEGIN), lines.index(END)
        previous = newline.join(lines[first + 1:last])
        if len(lines) <= last + 1 or not ANCHOR.fullmatch(lines[last + 1]):
            raise ValueError("managed block moved away from the direct STUN rule")
        checksum, _, previous_body = previous.partition(newline)
        if checksum != "# sha256 " + hashlib.sha256(previous_body.encode()).hexdigest():
            raise ValueError("managed block was edited, review before replacing")
        if include_voice_domains is None:
            include_voice_domains = any(
                line.startswith(f"set {HOSTS} = ") for line in previous_body.split(newline)
            )
        del lines[first:last + 1]
    if any(tag in line for line in lines for tag in (NAME, HOSTS, BEGIN, END)):
        raise ValueError("conflicting voice set or marker")
    anchors = [i for i, line in enumerate(lines) if ANCHOR.fullmatch(line)]
    if len(anchors) != 1:
        raise ValueError("expected one direct UDP 3478 rule")
    entries = [f"{a}/32" for a in addresses]
    # WRL glob(*) matches a nonempty domain only. Unrelated named sites
    # keep their original rules even on a shared address. Do not trigger DNS.
    body = [
        f"# {SOURCE} {created.isoformat()} ({len(entries)})",
        f"set {NAME} = [",
        *["  " + ", ".join(entries[i:i + 8]) for i in range(0, len(entries), 8)],
        "]",
    ]
    action = "@no-resolve -> OpenAI @wan(primary) @sticky"
    named = "suffix(chatgpt.com) || suffix(openai.com)"
    if include_voice_domains:
        # Fake-IP and SOCKS domain targets have no resolved IP. Do not
        # claim shared host.livekit.cloud or turn.livekit.cloud endpoints.
        body.extend([
            f"set {HOSTS} = [ suffix(chatgpt.com), suffix(openai.com), suffix(chatgpt.livekit.cloud) ]",
            f"rule udp:3478 && set({HOSTS}) {action}",
        ])
        named = f"set({HOSTS})"
    body.append(
        f"rule (udp:3478 || tcp:443) && ip({NAME}) && (!glob(*) || {named}) {action}"
    )
    digest = hashlib.sha256(newline.join(body).encode()).hexdigest()
    lines[anchors[0]:anchors[0]] = [BEGIN, "# sha256 " + digest, *body, END]
    return newline.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wrl", type=Path, help="existing local overlay with a direct UDP 3478 rule")
    parser.add_argument("addresses", type=Path, help=f"local unmodified JSON from {SOURCE}")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--include-voice-domains", action="store_true", default=None,
                      help="also route ChatGPT-specific UDP 3478 names without a DNS lookup")
    mode.add_argument("--ip-only", dest="include_voice_domains", action="store_false",
                      help="only use the published IP list (default for new rules)")
    args = parser.parse_args()
    try:
        with args.addresses.open("rb") as source:
            candidate = generate(args.wrl.read_bytes().decode(), source.read(MAX_BYTES + 1),
                                 include_voice_domains=args.include_voice_domains)
    except (ValueError, OSError, RecursionError) as error:
        parser.error(str(error))
    sys.stdout.buffer.write(candidate.encode())


if __name__ == "__main__":
    main()
