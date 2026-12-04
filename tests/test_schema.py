"""Unit tests for the config parser and its rule classes."""

from __future__ import annotations

import ipaddress
import unittest
from pathlib import Path
from types import SimpleNamespace

from jsonschema import ValidationError

from packet_parser import Packet, parse_packet
from schema import (
    AddressRule,
    MatchRule,
    Rule,
    SizeRule,
    TcpFlagsRule,
    load_config,
    parse_config,
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "docs" / "ids-config.example.json"


def config_with_match(match: dict, **extra: object) -> dict:
    return {
        "version": "1.0",
        "capture": {"interface": "eth0"},
        "rules": [{"id": "TEST-1", "match": match, **extra}],
    }


def packet(data: bytes = b"", **overrides: object) -> Packet:
    values = {
        "source_ip": (4, (10, 0, 0, 1)),
        "dest_ip": (4, (192, 168, 1, 10)),
        "transport": "TCP",
        "source_port": 12345,
        "dest_port": 80,
        "data": data,
    }
    values.update(overrides)
    return Packet(**values)  # type: ignore[arg-type]


def syn_frame() -> bytes:
    """A minimal Ethernet/IPv4/TCP packet with the SYN flag set."""
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ipv4 = bytes.fromhex(
        "4500002800000000400600000a000001c0a8010a"
    )
    tcp = bytes.fromhex(
        "3039" + "0050" + "00000000" + "00000000" + "50" + "02" + "0000" + "00000000"
    )
    return ethernet + ipv4 + tcp


class LoadAndValidateTests(unittest.TestCase):
    def test_load_example(self) -> None:
        config = load_config(EXAMPLE)  # contains comments and a trailing comma
        self.assertEqual(config.version, "1.0")
        self.assertEqual(config.capture.interface, "eth0")
        self.assertEqual(config.capture.filter, "tcp or udp or icmp")
        self.assertEqual(config.logging.format, "json")
        self.assertEqual([rule.id for rule in config.rules],
                         ["SCAN-001", "WEB-SQLI-001", "DNS-TUNNEL-001", "ICMP-FLOOD-001"])
        self.assertFalse(config.rule_by_id("ICMP-FLOOD-001").enabled)
        self.assertEqual(len(config.enabled_rules()), 3)

    def test_defaults(self) -> None:
        config = parse_config({"version": "1.0", "capture": {"pcap_file": "x.pcap"},
                               "rules": [{"id": "R", "match": {"protocol": "any"}}]})
        self.assertEqual(config.capture.snaplen, 65535)
        self.assertTrue(config.capture.promiscuous)
        self.assertIsNone(config.capture.interface)
        self.assertEqual(config.logging.level, "info")
        self.assertEqual(config.logging.format, "text")
        self.assertTrue(config.rules[0].enabled)

    def test_invalid_configs_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            parse_config({"version": "1.0",
                          "capture": {"interface": "eth0", "pcap_file": "x.pcap"},
                          "rules": [{"id": "R", "match": {"protocol": "any"}}]})
        with self.assertRaises(ValidationError):
            parse_config({"version": "1.0", "capture": {"interface": "eth0"}, "rules": []})
        with self.assertRaises(ValidationError):
            parse_config(config_with_match({"unknown_field": 1}))


class RuleHierarchyTests(unittest.TestCase):
    def test_rule_is_abstract(self) -> None:
        with self.assertRaises(TypeError):
            Rule()  # type: ignore[abstract]
        config = parse_config(config_with_match({"protocol": "tcp"}))
        rule = config.rules[0]
        self.assertIsInstance(rule, Rule)
        self.assertTrue(all(isinstance(child, Rule) for child in rule.criteria.children))
        self.assertIsInstance(rule.matches(packet()), bool)

    def test_address_include_exclude(self) -> None:
        config = parse_config(config_with_match(
            {"source": {"include": ["10.0.0.0/8", "203.0.113.5"],
                        "exclude": ["10.0.1.0/24"]}}
        ))
        rule = config.rules[0]
        self.assertTrue(rule.matches(packet(source_ip=(4, (10, 0, 0, 9)))))
        self.assertFalse(rule.matches(packet(source_ip=(4, (10, 0, 1, 9)))))
        self.assertTrue(rule.matches(packet(source_ip=(4, (203, 0, 113, 5)))))
        self.assertFalse(rule.matches(packet(source_ip=(4, (8, 8, 8, 8)))))
        self.assertFalse(rule.matches(packet(source_ip=(6, "2001:db8::1"))))

    def test_address_exclude_only_means_any_except(self) -> None:
        rule = parse_config(config_with_match(
            {"destination": {"exclude": ["10.0.0.0/8"]}}
        )).rules[0]
        self.assertFalse(rule.matches(packet(dest_ip=(4, (10, 1, 2, 3)))))
        self.assertTrue(rule.matches(packet(dest_ip=(4, (203, 0, 113, 5)))))

    def test_protocol_and_ports(self) -> None:
        rule = parse_config(config_with_match({
            "protocol": ["tcp", "udp"],
            "source_port": {"min": 1024, "max": 65535},
            "destination_port": [80, "8000-8010"],
        })).rules[0]
        self.assertTrue(rule.matches(packet(source_port=1024, dest_port=8005)))
        self.assertFalse(rule.matches(packet(source_port=80, dest_port=8005)))
        self.assertFalse(rule.matches(packet(dest_port=443)))
        self.assertFalse(rule.matches(packet(transport="ICMP")))

        any_rule = parse_config(config_with_match({"protocol": "any"})).rules[0]
        self.assertTrue(any_rule.matches(packet(transport="ICMP")))

    def test_regex_payload_flags_and_negate(self) -> None:
        rule = parse_config(config_with_match({
            "regex": {"pattern": "union select", "flags": ["i"], "negate": False}
        })).rules[0]
        self.assertTrue(rule.matches(packet(b"x UNION SELECT y")))
        self.assertFalse(rule.matches(packet(b"harmless")))

        negated = parse_config(config_with_match({
            "regex": {"pattern": "admin", "negate": True}
        })).rules[0]
        self.assertTrue(negated.matches(packet(b"guest")))
        self.assertFalse(negated.matches(packet(b"admin")))

    def test_regex_against_raw_packet(self) -> None:
        rule = parse_config(config_with_match({
            "regex": {"pattern": "^\\x00\\x11\\x22", "target": "packet"}
        })).rules[0]
        self.assertTrue(rule.matches(SimpleNamespace(raw=syn_frame(), data=b"")))
        self.assertFalse(rule.matches(SimpleNamespace(raw=b"xxxxxx", data=b"")))

    def test_tcp_flags_size_and_raw_frame(self) -> None:
        frame = syn_frame()
        parsed = parse_packet(frame)
        self.assertIsNotNone(parsed)
        parsed.raw = frame  # type: ignore[attr-defined]

        flags = TcpFlagsRule(frozenset({"SYN"}))
        self.assertTrue(flags.matches(parsed))
        self.assertFalse(TcpFlagsRule(frozenset({"ACK"})).matches(parsed))
        self.assertFalse(flags.matches(packet()))

        size = SizeRule(minimum=len(frame), maximum=len(frame))
        self.assertTrue(size.matches(parsed))
        self.assertFalse(size.matches(packet()))

    def test_threshold_and_disabled_rule(self) -> None:
        rule: MatchRule = parse_config(config_with_match(
            {"protocol": "tcp"}, threshold={"count": 3, "window": 10}
        )).rules[0]
        times = [0.0, 1.0, 2.0, 20.0]
        self.assertFalse(rule.should_alert(packet(), now=times[0]))
        self.assertFalse(rule.should_alert(packet(), now=times[1]))
        self.assertTrue(rule.should_alert(packet(), now=times[2]))
        self.assertFalse(rule.should_alert(packet(), now=times[3]))  # window expired

        disabled: MatchRule = parse_config(config_with_match(
            {"protocol": "tcp"}, enabled=False
        )).rules[0]
        self.assertFalse(disabled.matches(packet()))
        self.assertTrue(disabled.criteria_matches(packet()))
        self.assertFalse(disabled.should_alert(packet()))

    def test_independent_address_rule(self) -> None:
        direct = AddressRule(
            side="source", exclude=(ipaddress.ip_network("10.0.0.0/8"),)
        )
        self.assertFalse(direct.matches(packet(source_ip=(4, (10, 1, 1, 1)))))


if __name__ == "__main__":
    unittest.main()
