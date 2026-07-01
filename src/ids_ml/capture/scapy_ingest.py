from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, Optional


def _get_layer(pkt: Any, name: str) -> Optional[Any]:
    try:
        return pkt.getlayer(name)
    except Exception:
        return None


@dataclass(frozen=True)
class PacketRecord:
    ts: float
    src_ip: str
    dst_ip: str
    proto: str
    src_port: int
    dst_port: int
    size: int
    tcp_flags: Optional[int]


def packet_to_record(pkt: Any) -> Optional[PacketRecord]:
    """
    Convert a Scapy packet into a normalized record for feature aggregation.
    Returns None for non-IP packets.
    """
    ip = _get_layer(pkt, "IP") or _get_layer(pkt, "IPv6")
    if ip is None:
        return None

    ts = float(getattr(pkt, "time", time.time()))
    src_ip = str(getattr(ip, "src", ""))
    dst_ip = str(getattr(ip, "dst", ""))

    tcp = _get_layer(pkt, "TCP")
    udp = _get_layer(pkt, "UDP")

    proto = "OTHER"
    src_port = 0
    dst_port = 0
    tcp_flags: Optional[int] = None

    if tcp is not None:
        proto = "TCP"
        src_port = int(getattr(tcp, "sport", 0))
        dst_port = int(getattr(tcp, "dport", 0))
        tcp_flags = int(getattr(tcp, "flags", 0))
    elif udp is not None:
        proto = "UDP"
        src_port = int(getattr(udp, "sport", 0))
        dst_port = int(getattr(udp, "dport", 0))

    size = int(len(pkt)) if hasattr(pkt, "__len__") else int(getattr(ip, "len", 0) or 0)
    return PacketRecord(
        ts=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        proto=proto,
        src_port=src_port,
        dst_port=dst_port,
        size=size,
        tcp_flags=tcp_flags,
    )


def iter_pcap_records(pcap_path: str) -> Iterator[PacketRecord]:
    from scapy.utils import PcapReader

    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            rec = packet_to_record(pkt)
            if rec is not None:
                yield rec


def sniff_records(
    *,
    iface: Optional[str] = None,
    bpf_filter: Optional[str] = None,
    store: bool = False,
) -> Iterator[PacketRecord]:
    """
    Live capture generator yielding PacketRecord.
    """
    from scapy.all import sniff  # type: ignore

    q: list[PacketRecord] = []

    def _on_pkt(pkt: Any) -> None:
        rec = packet_to_record(pkt)
        if rec is not None:
            q.append(rec)

    sniff(iface=iface, filter=bpf_filter, prn=_on_pkt, store=store)
    # sniff() blocks; this generator is mainly for API symmetry.
    yield from q

