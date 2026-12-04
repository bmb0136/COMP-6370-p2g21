"""Small CLI for validating an IDS config and testing rules against a packet.

Kept separate from ``schema.py`` so the library has no CLI dependencies.

Examples::

    .venv/bin/python cli.py docs/ids-config.example.json
    .venv/bin/python cli.py docs/ids-config.example.json --json
    .venv/bin/python cli.py docs/ids-config.example.json --packet deadbeef...
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import ValidationError

from schema import IDSConfig, load_config


def _summary(config: IDSConfig) -> dict[str, Any]:
    return {
        "version": config.version,
        "capture": {
            "interface": config.capture.interface,
            "pcap_file": config.capture.pcap_file,
            "filter": config.capture.filter,
            "snaplen": config.capture.snaplen,
            "promiscuous": config.capture.promiscuous,
        },
        "logging": {
            "level": config.logging.level,
            "format": config.logging.format,
            "file": config.logging.file,
            "alert_file": config.logging.alert_file,
        },
        "rules": [
            {
                "id": rule.id,
                "name": rule.name,
                "enabled": rule.enabled,
                "criteria": [type(child).__name__ for child in rule.criteria.children],
                "threshold": (
                    {"count": rule.threshold.count, "window": rule.threshold.window}
                    if rule.threshold
                    else None
                ),
            }
            for rule in config.rules
        ],
    }


def _print_summary(config: IDSConfig, *, as_json: bool) -> None:
    summary = _summary(config)
    if as_json:
        print(json.dumps(summary, indent=2))
        return

    capture = config.capture
    source = f"interface {capture.interface!r}" if capture.interface else f"pcap {capture.pcap_file!r}"
    print(f"version: {config.version}")
    print(f"capture: {source} (snaplen={capture.snaplen}, promiscuous={capture.promiscuous})")
    if capture.filter:
        print(f"filter:  {capture.filter}")
    print(f"logging: {config.logging.level}/{config.logging.format}")
    print(f"rules:   {len(config.rules)} ({len(config.enabled_rules())} enabled)")
    for rule in config.rules:
        threshold = (
            f", threshold {rule.threshold.count}/{rule.threshold.window}s"
            if rule.threshold
            else ""
        )
        print(f"  {rule.id}: enabled={rule.enabled}{threshold}")
        print(f"    {', '.join(type(child).__name__ for child in rule.criteria.children)}")


def _test_packet(config: IDSConfig, hex_data: str) -> int:
    from packet_parser import parse_packet

    try:
        frame = bytes.fromhex(hex_data)
    except ValueError as exc:
        print(f"invalid packet hex: {exc}", file=sys.stderr)
        return 2

    packet = parse_packet(frame)
    if packet is None:
        print("could not parse packet (expected an Ethernet IPv4/IPv6 TCP/UDP frame)", file=sys.stderr)
        return 2
    # Rules that look at raw bytes / TCP flags need the original frame.
    packet.raw = frame  # type: ignore[attr-defined]

    print(f"packet: {packet.source_ip} -> {packet.dest_ip} {packet.transport} "
          f"{packet.source_port} -> {packet.dest_port} ({len(packet.data)} payload bytes)")
    for rule in config.rules:
        verdict = "MATCH" if rule.matches(packet) else "no match"
        alert = " (alert)" if rule.should_alert(packet) else ""
        print(f"  {rule.id}: {verdict}{alert}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("config", type=Path, help="path to the IDS JSON config")
    parser.add_argument("--json", action="store_true", help="print a JSON summary")
    parser.add_argument("--packet", metavar="HEX", help="test rules against a raw Ethernet frame in hex")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if (not args.config):
            config = load_config("docs/ids-config.example.json")
        else:
            config = load_config(args.config)
    except (OSError, ValidationError, ValueError, TypeError) as exc:
        detail = exc.message if isinstance(exc, ValidationError) else str(exc)
        print(f"invalid config {args.config}: {detail}", file=sys.stderr)
        return 2

    _print_summary(config, as_json=args.json)
    if args.packet is not None:
        return _test_packet(config, args.packet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
