#!/usr/bin/env python3
"""Concatenate two client TLS records into one TCP segment.

snifftest feeds each pcap record to ssl_DecodePacketWithSessionInfoStoreData
separately. The store-data callback only overflows when two application-data
records share that one call, so this rewrites a capture accordingly.
"""
import struct
import sys

PCAP_GHDR = 24
PCAP_PHDR = 16


def parse_pcap(blob):
    if len(blob) < PCAP_GHDR:
        raise SystemExit("short pcap")
    magic = struct.unpack_from("<I", blob, 0)[0]
    if magic != 0xA1B2C3D4:
        raise SystemExit("expected little-endian microsecond pcap")
    linktype = struct.unpack_from("<I", blob, 20)[0]
    packets = []
    off = PCAP_GHDR
    while off + PCAP_PHDR <= len(blob):
        ts_sec, ts_usec, incl, orig = struct.unpack_from("<IIII", blob, off)
        off += PCAP_PHDR
        pkt = blob[off:off + incl]
        off += incl
        packets.append([ts_sec, ts_usec, pkt])
    return linktype, packets


def ip_offset(linktype):
    return {1: 14, 0: 4, 113: 16, 276: 20, 101: 0}[linktype]


def client_tls_payloads(packets, linktype, server_port):
    base_off = ip_offset(linktype)
    found = []
    for i, (_ts, _us, pkt) in enumerate(packets):
        if len(pkt) < base_off + 40:
            continue
        base = base_off
        if (pkt[base] >> 4) != 4 or pkt[base + 9] != 6:
            continue
        ihl = (pkt[base] & 0x0F) * 4
        total = struct.unpack_from("!H", pkt, base + 2)[0]
        tcp = base + ihl
        if tcp + 20 > len(pkt):
            continue
        sport, dport = struct.unpack_from("!HH", pkt, tcp)
        if dport != server_port:
            continue
        doff = ((pkt[tcp + 12] >> 4) & 0xF) * 4
        payload_off = tcp + doff
        ip_end = base + total
        if payload_off > ip_end or ip_end > len(pkt):
            continue
        payload = pkt[payload_off:ip_end]
        if not payload or payload[0] != 0x17:
            continue
        found.append({
            "index": i,
            "base": base,
            "ihl": ihl,
            "seq": struct.unpack_from("!I", pkt, tcp + 4)[0],
            "payload": payload,
            "sport": sport,
        })
    return found


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def merge_sizes(packets, linktype, server_port, size_a, size_b):
    infos = client_tls_payloads(packets, linktype, server_port)
    chosen = None
    for n in range(len(infos) - 1):
        a = infos[n]
        b = infos[n + 1]
        if len(a["payload"]) != size_a or len(b["payload"]) != size_b:
            continue
        if b["seq"] != (a["seq"] + len(a["payload"])) & 0xFFFFFFFF:
            continue
        chosen = (a, b)
        break
    if chosen is None:
        raise SystemExit(
            "no adjacent client TLS records of %d then %d bytes" % (size_a, size_b)
        )
    a, b = chosen
    pkt = bytearray(packets[a["index"]][2])
    end = a["base"] + struct.unpack_from("!H", pkt, a["base"] + 2)[0]
    pkt[end:end] = b["payload"]
    new_total = struct.unpack_from("!H", pkt, a["base"] + 2)[0] + len(b["payload"])
    struct.pack_into("!H", pkt, a["base"] + 2, new_total)
    struct.pack_into("!H", pkt, a["base"] + 10, 0)
    csum = checksum(bytes(pkt[a["base"]:a["base"] + a["ihl"]]))
    struct.pack_into("!H", pkt, a["base"] + 10, csum)
    packets[a["index"]][2] = bytes(pkt)
    del packets[b["index"]]
    return len(a["payload"]), len(b["payload"])


def write_pcap(path, linktype, packets):
    out = bytearray()
    out += struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for ts_sec, ts_usec, pkt in packets:
        out += struct.pack("<IIII", ts_sec, ts_usec, len(pkt), len(pkt))
        out += pkt
    with open(path, "wb") as fh:
        fh.write(out)


def main():
    src, dst, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    size_a, size_b = int(sys.argv[4]), int(sys.argv[5])
    blob = open(src, "rb").read()
    linktype, packets = parse_pcap(blob)
    n1, n2 = merge_sizes(packets, linktype, port, size_a, size_b)
    write_pcap(dst, linktype, packets)
    print("merged payloads %d+%d -> %s" % (n1, n2, dst))


if __name__ == "__main__":
    main()
