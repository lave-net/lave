"""Offline tests. No subscription, device, account or service is required."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "chatgpt_voice_wrl.py"
SPEC = importlib.util.spec_from_file_location("chatgpt_voice_wrl", SCRIPT)
voice = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(voice)

ANCHOR = "rule udp:3478 -> direct @wan(primary)  # general STUN"
PREFIX = "version 1\n# 用户规则\nrule ip(10.0.0.0/8) @no-resolve -> direct\n"
BASE = PREFIX + ANCHOR + "\nrule default -> Other\n"
STAMP = "2026-01-01T00:00:00Z"


def payload(*addresses):
    return json.dumps({
        "creationTime": STAMP,
        "prefixes": [{"ipv4Prefix": addr} for addr in addresses],
    }).encode()


class VoiceRules(unittest.TestCase):
    def test_deterministic_and_scoped(self):
        data = payload("8.8.8.8/32", "1.1.1.1/32")
        rendered = voice.generate(BASE, data)
        self.assertEqual(rendered, voice.generate(BASE, payload("1.1.1.1/32", "8.8.8.8/32")))
        self.assertEqual(rendered, voice.generate(rendered, data))
        start, managed = rendered.split(voice.BEGIN + "\n")
        block, rest = managed.split("\n" + voice.END + "\n")
        checksum, body = block.split("\n", 1)
        self.assertEqual(checksum, "# sha256 " + hashlib.sha256(body.encode()).hexdigest())
        self.assertEqual(start, PREFIX)
        self.assertEqual(start + rest, BASE)
        self.assertIn("  1.1.1.1/32, 8.8.8.8/32\n", body)
        self.assertEqual([s for s in body.splitlines() if s.startswith("rule ")], [
            "rule (udp:3478 || tcp:443) && ip(lave_chatgpt_voice_v4) && "
            "(!glob(*) || suffix(chatgpt.com) || suffix(openai.com)) "
            "@no-resolve -> OpenAI @wan(primary) @sticky"
        ])

    def test_explicit_domain_mode_survives_refresh_and_can_revert_to_ip_only(self):
        for newline in ["\n", "\r\n"]:
            base = BASE.replace("\n", newline)
            first, second = payload("8.8.8.8/32"), payload("1.1.1.1/32")
            original = voice.generate(base, first)
            extended = voice.generate(original, first, include_voice_domains=True)
            self.assertEqual(extended, voice.generate(base, first, include_voice_domains=True))
            self.assertEqual(extended, voice.generate(extended, first))
            self.assertIn("suffix(chatgpt.livekit.cloud)", extended)
            self.assertNotIn("suffix(livekit.cloud)", extended)
            self.assertNotIn("turn.livekit.cloud", extended)
            self.assertNotIn("host.livekit.cloud", extended)
            self.assertEqual(extended.count("@no-resolve -> OpenAI @wan(primary) @sticky"), 2)
            self.assertLess(extended.index(f"rule udp:3478 && set({voice.HOSTS})"), extended.index(ANCHOR))
            refreshed = voice.generate(extended, second)
            self.assertEqual(refreshed, voice.generate(base, second, include_voice_domains=True))
            self.assertEqual(voice.generate(refreshed, second, include_voice_domains=False),
                             voice.generate(base, second))
            for conflict in [base + f"set {voice.HOSTS} = []",
                             extended.replace("suffix(chatgpt.livekit.cloud)", "suffix(livekit.cloud)")]:
                with self.assertRaises(ValueError):
                    voice.generate(conflict, first, include_voice_domains=True)

    def test_refresh_preserves_crlf_and_missing_trailing_newline(self):
        base = BASE.rstrip().replace("\n", "\r\n")
        old = voice.generate(base, payload("8.8.8.8/32"))
        new = voice.generate(old, payload("1.1.1.1/32"))
        self.assertEqual(new, voice.generate(base, payload("1.1.1.1/32")))
        self.assertNotIn("8.8.8.8", new)
        self.assertNotIn("\n", new.replace("\r\n", ""))
        self.assertTrue(new.endswith("-> Other"))

    def test_rejects_ambiguous_or_hand_edited_rules(self):
        data = payload("1.1.1.1/32")
        rendered = voice.generate(BASE, data)
        for existing in [
            PREFIX, BASE + ANCHOR, BASE.replace("primary", "secondary"),
            BASE.replace("direct @wan(primary)", "direct @sticky"),
            BASE.replace("udp:3478", "udp:34780"), BASE.replace(ANCHOR, "# " + ANCHOR),
            BASE.replace("udp:3478", "udp:3478 && suffix(example.org)"),
            BASE + "set " + voice.NAME + " = []", BASE + "\r\n", BASE + voice.END,
            rendered.replace(voice.BEGIN, ""), rendered.replace(voice.END, voice.BEGIN),
            rendered.replace(ANCHOR, "# custom\n" + ANCHOR),
            rendered.replace("1.1.1.1/32", "8.8.8.8/32"),
            rendered.replace("-> OpenAI", "-> Other"), rendered + rendered,
        ]:
            with self.subTest(existing=existing), self.assertRaises(ValueError):
                voice.generate(existing, data)

    def test_rejects_bad_or_broader_addresses(self):
        for addr in [
            "0.0.0.0/32", "10.2.3.4/32", "100.64.1.2/32", "127.0.0.1/32",
            "169.254.0.1/32", "192.0.0.11/32", "192.0.2.4/32", "192.88.99.1/32",
            "224.1.2.3/32", "255.255.255.255/32", "::1/32", "1.1.1.0/24",
            "1.1.1.1", "1.1.1.1/32\nrule default -> direct\n#/32", None, 42,
        ]:
            with self.subTest(address=addr), self.assertRaises(ValueError):
                voice.generate(BASE, payload(addr))

    def test_rejects_malformed_or_unsupported_inputs(self):
        valid = payload("1.1.1.1/32")
        for data in [
            b"", b"[]", b"{}", b"x" * (voice.MAX_BYTES + 1), payload(),
            payload("1.1.1.1/32", "1.1.1.1/32"), payload(*(["8.8.8.8/32"] * (voice.MAX_IPS + 1))),
            valid.replace(b"ipv4Prefix", b"ipv6Prefix"),
            valid.replace(b'"ipv4Prefix"', b'"ipv4Prefix":"8.8.8.8/32","ipv4Prefix"'),
            valid.replace(STAMP.encode(), b"not a date"), valid.replace(b"00Z", b"00"),
            json.dumps({"prefixes": [None], "creationTime": STAMP}).encode(),
        ]:
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                voice.generate(BASE, data)

    def test_cli_only_writes_a_complete_candidate_to_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules, feed = Path(tmp) / "input.wrl", Path(tmp) / "list.json"
            rules.write_bytes(BASE.encode())
            cmd = [sys.executable, "-B", str(SCRIPT), str(rules), str(feed)]
            feed.write_bytes(payload("8.8.8.8/32"))
            result = subprocess.run(cmd, capture_output=True, check=True)
            self.assertEqual(result.stdout.decode(), voice.generate(BASE, feed.read_bytes()))
            extended = subprocess.run([*cmd, "--include-voice-domains"], capture_output=True, check=True)
            self.assertEqual(extended.stdout.decode(),
                             voice.generate(BASE, feed.read_bytes(), include_voice_domains=True))
            refreshed = Path(tmp) / "extended.wrl"
            refreshed.write_bytes(extended.stdout)
            refresh = [sys.executable, "-B", str(SCRIPT), str(refreshed), str(feed)]
            self.assertEqual(subprocess.check_output(refresh), extended.stdout)
            self.assertEqual(subprocess.check_output([*refresh, "--ip-only"]), result.stdout)
            conflicting = subprocess.run([*cmd, "--ip-only", "--include-voice-domains"], capture_output=True)
            self.assertNotEqual(conflicting.returncode, 0)
            self.assertFalse(conflicting.stdout)
            feed.write_bytes(b"[]")
            result = subprocess.run(cmd, capture_output=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
            self.assertEqual(rules.read_bytes(), BASE.encode())


if __name__ == "__main__":
    unittest.main()
