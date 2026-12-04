import socket
from dataclasses import dataclass
from typing import Literal

type IP = tuple[Literal[4], tuple[int, int, int, int]] | tuple[Literal[6], str]
type TransportProtocol = Literal["TCP"] | Literal["UDP"]

@dataclass
class Packet:
    source_ip: IP
    dest_ip: IP
    transport: TransportProtocol
    source_port: int
    dest_port: int
    data: bytes

def parse_packet(data: bytes) -> Packet | None:
    # Link Layer
    if len(data) < 14:
        return None

    protocol = int.from_bytes(data[12:14], "big")
    data = data[14:]

    # Network Layer
    source_ip: IP
    dest_ip: IP
    transport_protocol_id: int
    if protocol == 0x0800: # IPv4
        # IPv4 header is 20 bytes
        if len(data) < 20:
            return None
        
        offset = (data[0] & 0x0F) << 2

        source_ip = (4, (data[12], data[13], data[14], data[15]))
        dest_ip = (4, (data[16], data[17], data[18], data[19]))
        transport_protocol_id = data[9]

        data = data[offset:]
    elif protocol == 0x086DD: # IPv6
        # IPv6 header is 40 bytes
        if len(data) < 40:
            return None

        offset = int.from_bytes(data[4:6], "big")
        
        source_ip = (6, socket.inet_ntop(socket.AF_INET6, data[8:24]))
        dest_ip = (6, socket.inet_ntop(socket.AF_INET6, data[24:40]))
        transport_protocol_id = data[6]

        data = data[offset:]
    else:
        return None

    # Transport Layer
    transport: TransportProtocol
    source_port: int
    dest_port: int
    if transport_protocol_id == 6:
        transport = "TCP"
        if len(data) < 20:
            return None

        offset = data[12] >> 2

        source_port = int.from_bytes(data[:2], "big")
        dest_port = int.from_bytes(data[2:4], "big")

        data = data[offset:]
    elif transport_protocol_id == 7:
        transport = "UDP"

        offset = int.from_bytes(data[4:6]) - 8

        source_port = int.from_bytes(data[:2], "big")
        dest_port = int.from_bytes(data[2:4], "big")

        data = data[offset:]
    else:
        return None

    return Packet(
        source_ip,
        dest_ip,
        transport,
        source_port,
        dest_port,
        data
    )
