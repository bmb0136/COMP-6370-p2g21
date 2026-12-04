from collections.abc import Iterable
import os
import sys
import json
from typing import cast
from config import IDSConfig
from config_types import JSON
from packet_parser import Packet, parse_packet
from sniffer import Sniffer

def create_packet_stream(interface: str) -> Iterable[Packet]:
    with Sniffer(interface) as sniffer:
        while True:
            try:
                raw = sniffer.read_packet()
                if (packet := parse_packet(raw)):
                    yield packet
            except KeyboardInterrupt:
                break
            except Exception as e:
                print(e, file=sys.stderr)

def run(config: IDSConfig, stream: Iterable[Packet]):
    for packet in stream:

        for rule in config.rules:
            if rule.matches(packet):
                break
        else:
            continue

        for alert in config.alerts:
            alert.log(packet, rule)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(f"Usage: {argv[0]} <config path>", file=sys.stderr)
        return 1

    config_path = argv[1]
    if not os.path.isfile(config_path):
        print(f"Config file '{config_path}' does not exist", file=sys.stderr)
        return 2

    try:
        with open(config_path) as f:
            config_json = cast(JSON, json.load(f))
    except Exception as e:
        print(f"Failed to parse config: {e}")
        return 3

    config = IDSConfig.parse(config_json)
    if isinstance(config, list):
        print("Invalid config:", file=sys.stderr)
        for err in config:
            print(f"{err.trace}: {err.message}", file=sys.stderr)
        return 4

    run(config, create_packet_stream(config.interface))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
