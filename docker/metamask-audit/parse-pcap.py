#!/usr/bin/env python3
"""
Pure-stdlib forensic PCAP parser for Deadrop MetaMask 3-round side-channel audit.

Parses standard libpcap files captured by `tcpdump -i any -s 0 -nn -U -w <file>.pcap`
(supports LINKTYPE_ETHERNET=1, LINKTYPE_LINUX_SLL=113, LINKTYPE_LINUX_SLL2=276, IPv4, IPv6).
Extracts:
  - SHA-256 of raw pcap bytes
  - DNS query names & DNS A/AAAA/CNAME IP->domain mappings (UDP/TCP port 53)
  - TLS ClientHello SNI hostnames (TCP port 443 and any TLS port)
  - Plain HTTP Host headers (e.g. deadrop-exit:8545)
  - Complete outbound packet & byte counts by domain, category, and external IP:port
"""
import hashlib
import ipaddress
import json
import os
import socket
import struct
import sys
from collections import defaultdict


def is_private_or_local(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_unspecified
            or addr.is_reserved
        )
    except ValueError:
        return True


def read_dns_name(buf: bytes, offset: int, depth: int = 0):
    if depth > 12 or offset >= len(buf):
        return "", offset
    labels = []
    orig_next = None
    pos = offset
    while pos < len(buf):
        length = buf[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            if orig_next is None:
                orig_next = pos + 2
            sub, _ = read_dns_name(buf, ptr, depth + 1)
            if sub:
                labels.append(sub)
            pos = orig_next
            break
        pos += 1
        if pos + length > len(buf):
            break
        try:
            labels.append(buf[pos : pos + length].decode("ascii", errors="ignore"))
        except Exception:
            pass
        pos += length
    return ".".join(l for l in labels if l).lower(), (orig_next if orig_next is not None else pos)


def parse_dns(payload: bytes):
    """Returns (is_response, queries: list[str], ip_to_domains: list[(ip, domain)])."""
    if len(payload) < 12:
        return False, [], []
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    is_resp = bool(flags & 0x8000)
    pos = 12
    queries = []
    for _ in range(min(qdcount, 16)):
        qname, pos = read_dns_name(payload, pos)
        if pos + 4 > len(payload):
            return is_resp, queries, []
        pos += 4
        if qname:
            queries.append(qname)

    ip_map = []
    cname_map = {}
    if is_resp and ancount > 0:
        for _ in range(min(ancount, 64)):
            name, pos = read_dns_name(payload, pos)
            if pos + 10 > len(payload):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", payload[pos : pos + 10])
            pos += 10
            if pos + rdlen > len(payload):
                break
            rdata = payload[pos : pos + rdlen]
            if rtype == 5:  # CNAME
                target, _ = read_dns_name(payload, pos)
                if target and name:
                    cname_map[target] = cname_map.get(name, name)
            elif rtype == 1 and rdlen == 4:  # A
                ip_str = socket.inet_ntop(socket.AF_INET, rdata)
                root_dom = cname_map.get(name, name)
                if root_dom:
                    ip_map.append((ip_str, root_dom))
            elif rtype == 28 and rdlen == 16:  # AAAA
                ip_str = socket.inet_ntop(socket.AF_INET6, rdata)
                root_dom = cname_map.get(name, name)
                if root_dom:
                    ip_map.append((ip_str, root_dom))
            pos += rdlen
    return is_resp, queries, ip_map


def parse_tls_sni(payload: bytes):
    """Extract Server Name Indication (SNI) from a TLS ClientHello record."""
    if len(payload) < 43:
        return None
    # Record layer: ContentType=0x16 (Handshake), Version=0x0300..0x0304
    if payload[0] != 0x16 or payload[1] != 0x03:
        return None
    # HandshakeType=0x01 (ClientHello)
    if payload[5] != 0x01:
        return None
    pos = 9  # skip record header (5) + handshake header (4)
    pos += 2 + 32  # client_version (2) + random (32)
    if pos >= len(payload):
        return None
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > len(payload):
        return None
    cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos >= len(payload):
        return None
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > len(payload):
        return None
    ext_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2
    end = min(len(payload), pos + ext_len)
    while pos + 4 <= end:
        ext_type, e_len = struct.unpack("!HH", payload[pos : pos + 4])
        pos += 4
        if pos + e_len > end:
            break
        if ext_type == 0x0000 and e_len >= 5:  # server_name
            list_len = struct.unpack("!H", payload[pos : pos + 2])[0]
            spos = pos + 2
            send = min(pos + e_len, spos + list_len)
            while spos + 3 <= send:
                name_type = payload[spos]
                name_len = struct.unpack("!H", payload[spos + 1 : spos + 3])[0]
                spos += 3
                if name_type == 0 and spos + name_len <= send:
                    try:
                        return payload[spos : spos + name_len].decode("ascii", errors="ignore").lower()
                    except Exception:
                        return None
                spos += name_len
        pos += e_len
    return None


def parse_http_host(payload: bytes):
    if not payload:
        return None
    for prefix in (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"OPTIONS "):
        if payload.startswith(prefix):
            try:
                head = payload[:2048].decode("latin1", errors="ignore")
                for line in head.split("\r\n")[1:]:
                    if line.lower().startswith("host:"):
                        return line.split(":", 1)[1].strip().lower()
            except Exception:
                return None
    return None


def classify_domain(dom: str, validator_ips: set):
    d = (dom or "").lower().strip(".")
    if not d:
        return "unattributed_ip"
    if d.startswith("deadrop-exit") or d.startswith("127.") or d == "localhost":
        return "deadrop_proxy_internal"
    if d == "validator.nymtech.net" or d in validator_ips:
        return "nym_bootstrap"
    if any(
        k in d
        for k in (
            "bnbchain.org",
            "binance.org",
            "publicnode.com",
            "defibit.io",
            "ninicoin.io",
            "ankr.com",
            "nodereal.io",
            "drpc.org",
            "llamarpc.com",
            "bscscan.com",
        )
    ):
        return "bnb_rpc_clearnet"
    if "infura.io" in d or "alchemy.com" in d or "quiknode.pro" in d or "quicknode.com" in d:
        return "infura_default_rpc"
    if any(
        k in d
        for k in (
            "metamask.io",
            "consensys.net",
            "consensys.io",
            "codefi.network",
            "blockaid.io",
            "segment.io",
            "segment.com",
            "sentry.io",
            "coingecko.com",
            "4byte.directory",
            "sourcify.dev",
            "ipfs.io",
            "web3modal",
            "walletconnect",
            "reown.com",
            "ens.domains",
            "etherscan.io",
            "launchdarkly.com",
            "mixpanel.com",
            "datadoghq.com",
            "onramper",
            "transak",
            "moonpay",
            "sardine.ai",
        )
    ):
        return "metamask_telemetry_vendor"
    if any(
        k in d
        for k in (
            "googleapis.com",
            "google.com",
            "gstatic.com",
            "gvt1.com",
            "gvt2.com",
            "chrome.com",
            "chromium.org",
            "pki.goog",
            "digicert.com",
            "letsencrypt.org",
            "globalsign.com",
            "sectigo.com",
            "cloudflare-dns.com",
        )
    ):
        return "browser_background"
    return "other_clearnet"


def parse_pcap_file(path: str, validator_ips=None):
    validator_ips = set(validator_ips or [])
    raw = open(path, "rb").read()
    sha256 = hashlib.sha256(raw).hexdigest()
    file_size = len(raw)

    if len(raw) < 24:
        raise ValueError(f"pcap too small: {len(raw)} bytes")

    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError(f"Unsupported capture magic {magic.hex()} (expected classic libpcap)")

    _vmaj, _vmin, _tz, _sig, _snaplen, linktype = struct.unpack(endian + "HHiiii", raw[4:24])

    pos = 24
    total_packets = 0
    arp_packets = 0
    dns_query_counts = defaultdict(int)
    ip_to_domain = {}
    sni_counts = defaultdict(int)
    http_host_counts = defaultdict(int)
    ext_dest_packets = defaultdict(int)
    ext_dest_bytes = defaultdict(int)
    ext_port_packets = defaultdict(int)
    int_dest_packets = defaultdict(int)
    conn_sni = {}  # (src, sport, dst, dport) -> sni
    # Track external outbound packet counts by domain
    ext_packets_by_dest_key = []  # (dst_ip, dst_port, pkt_len, sni_or_none)

    while pos + 16 <= len(raw):
        _ts_sec, _ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", raw[pos : pos + 16])
        pos += 16
        if pos + incl_len > len(raw):
            break
        pkt = raw[pos : pos + incl_len]
        pos += incl_len
        total_packets += 1

        # Decode link layer
        ethertype = None
        l3_off = None
        if linktype == 1:  # Ethernet
            if len(pkt) < 14:
                continue
            ethertype = struct.unpack("!H", pkt[12:14])[0]
            l3_off = 14
        elif linktype == 113:  # Linux SLL
            if len(pkt) < 16:
                continue
            ethertype = struct.unpack("!H", pkt[14:16])[0]
            l3_off = 16
        elif linktype == 276:  # Linux SLL2
            if len(pkt) < 20:
                continue
            ethertype = struct.unpack("!H", pkt[0:2])[0]
            l3_off = 20
        else:
            continue

        if ethertype == 0x0806:
            arp_packets += 1
            continue

        if ethertype == 0x0800:  # IPv4
            if len(pkt) < l3_off + 20:
                continue
            ihl = (pkt[l3_off] & 0x0F) * 4
            proto = pkt[l3_off + 9]
            src_ip = socket.inet_ntop(socket.AF_INET, pkt[l3_off + 12 : l3_off + 16])
            dst_ip = socket.inet_ntop(socket.AF_INET, pkt[l3_off + 16 : l3_off + 20])
            l4_off = l3_off + ihl
        elif ethertype == 0x86DD:  # IPv6
            if len(pkt) < l3_off + 40:
                continue
            proto = pkt[l3_off + 6]
            src_ip = socket.inet_ntop(socket.AF_INET6, pkt[l3_off + 8 : l3_off + 24])
            dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[l3_off + 24 : l3_off + 40])
            l4_off = l3_off + 40
        else:
            continue

        src_port = None
        dst_port = None
        payload = b""
        if proto == 6 and len(pkt) >= l4_off + 20:  # TCP
            src_port, dst_port = struct.unpack("!HH", pkt[l4_off : l4_off + 4])
            data_off = ((pkt[l4_off + 12] >> 4) & 0x0F) * 4
            payload = pkt[l4_off + data_off :]
        elif proto == 17 and len(pkt) >= l4_off + 8:  # UDP
            src_port, dst_port = struct.unpack("!HH", pkt[l4_off : l4_off + 4])
            payload = pkt[l4_off + 8 :]
        elif proto in (1, 58):  # ICMP / ICMPv6
            dst_port = "icmp"

        # DNS inspection (both port 53 AND Docker embedded resolver 127.0.0.11 on any UDP/TCP port after DNAT!)
        if (dst_port == 53 or src_port == 53 or dst_ip == "127.0.0.11" or src_ip == "127.0.0.11") and payload and proto in (6, 17):
            dns_bytes = payload[2:] if proto == 6 and len(payload) > 2 else payload
            is_resp, queries, ip_map = parse_dns(dns_bytes)
            if not is_resp:
                for q in queries:
                    if q and not q.endswith(".arpa") and "." in q:
                        dns_query_counts[q] += 1
            else:
                for ip_str, dom in ip_map:
                    if dom and not dom.endswith(".arpa") and "." in dom:
                        ip_to_domain[ip_str] = dom

        # TLS SNI inspection
        sni = None
        if proto == 6 and payload and dst_port not in (None, 80, 53):
            sni = parse_tls_sni(payload)
            if sni:
                sni_counts[sni] += 1
                conn_sni[(src_ip, src_port, dst_ip, dst_port)] = sni
                if not is_private_or_local(dst_ip):
                    ip_to_domain[dst_ip] = sni

        # Plain HTTP Host inspection
        if proto == 6 and payload:
            hhost = parse_http_host(payload)
            if hhost:
                http_host_counts[hhost] += 1

        # Classify internal vs external destination
        dst_key = f"{dst_ip}:{dst_port}" if ":" not in dst_ip else f"[{dst_ip}]:{dst_port}"
        if is_private_or_local(dst_ip):
            int_dest_packets[dst_key] += 1
        else:
            ext_dest_packets[dst_key] += 1
            ext_dest_bytes[dst_key] += orig_len
            ext_port_packets[str(dst_port)] += 1
            flow_sni = conn_sni.get((src_ip, src_port, dst_ip, dst_port))
            ext_packets_by_dest_key.append((dst_ip, dst_port, orig_len, flow_sni))

    # Build domain-level accounting from all observed EXTERNAL traffic (SNI + external IP packets)
    # Separately record local DNS lookups that received NXDOMAIN/SERVFAIL and produced 0 external packets (e.g. inside airlock!)
    domain_stats = defaultdict(
        lambda: {
            "domain": "",
            "category": "",
            "dnsQueries": 0,
            "tlsClientHellos": 0,
            "outboundPackets": 0,
            "outboundBytes": 0,
            "ports": set(),
            "ips": set(),
        }
    )

    for dom, cnt in sni_counts.items():
        st = domain_stats[dom]
        st["domain"] = dom
        st["category"] = classify_domain(dom, validator_ips)
        st["tlsClientHellos"] += cnt

    for dst_ip, dst_port, pkt_len, flow_sni in ext_packets_by_dest_key:
        dom = flow_sni or ip_to_domain.get(dst_ip) or dst_ip
        st = domain_stats[dom]
        st["domain"] = dom
        if str(dst_port) == "9001":
            st["category"] = "nym_entry_gateway"
        elif not st["category"]:
            st["category"] = classify_domain(dom, validator_ips)
        st["outboundPackets"] += 1
        st["outboundBytes"] += pkt_len
        st["ports"].add(str(dst_port))
        st["ips"].add(dst_ip)

    # Attach DNS query counts to observed external domains; collect local-only DNS attempts that emitted 0 external packets
    blocked_local_dns = {}
    for dom, cnt in dns_query_counts.items():
        if (
            dom in ("deadrop-exit", "localhost")
            or dom.endswith(".local")
            or dom.endswith(".internal")
            or dom.endswith(".lan")
            or dom.endswith(".home.arpa")
            or dom.startswith("deadrop-exit.")
            or dom.endswith("deadrop-exit")
        ):
            continue
        if dom in domain_stats:
            domain_stats[dom]["dnsQueries"] += cnt
        else:
            blocked_local_dns[dom] = {
                "domain": dom,
                "category": classify_domain(dom, validator_ips),
                "localDnsAttempts": cnt,
                "externalPacketsEmitted": 0,
            }

    domains_list = []
    category_summary = defaultdict(lambda: {"domains": 0, "outboundPackets": 0, "outboundBytes": 0, "dnsQueries": 0, "tlsClientHellos": 0})
    for dom, st in sorted(
        domain_stats.items(),
        key=lambda kv: (-kv[1]["outboundPackets"], -kv[1]["tlsClientHellos"], -kv[1]["dnsQueries"], kv[0]),
    ):
        cat = st["category"]
        entry = {
            "domain": dom,
            "category": cat,
            "dnsQueries": st["dnsQueries"],
            "tlsClientHellos": st["tlsClientHellos"],
            "outboundPackets": st["outboundPackets"],
            "outboundBytes": st["outboundBytes"],
            "ports": sorted(st["ports"]),
            "ips": sorted(st["ips"]),
        }
        domains_list.append(entry)
        cs = category_summary[cat]
        cs["domains"] += 1
        cs["outboundPackets"] += st["outboundPackets"]
        cs["outboundBytes"] += st["outboundBytes"]
        cs["dnsQueries"] += st["dnsQueries"]
        cs["tlsClientHellos"] += st["tlsClientHellos"]

    blocked_local_dns_list = sorted(
        blocked_local_dns.values(),
        key=lambda x: (-x["localDnsAttempts"], x["domain"]),
    )

    external_total_packets = sum(ext_dest_packets.values())
    external_total_bytes = sum(ext_dest_bytes.values())

    return {
        "pcapFile": os.path.basename(path),
        "pcapSha256": sha256,
        "pcapSizeBytes": file_size,
        "linkType": linktype,
        "totalPacketsCaptured": total_packets,
        "arpPackets": arp_packets,
        "externalClearnetPackets": external_total_packets,
        "externalClearnetBytes": external_total_bytes,
        "externalPorts": dict(sorted(ext_port_packets.items(), key=lambda kv: -kv[1])),
        "distinctExternalDomains": len(domains_list),
        "distinctTlsSniDomains": len(sni_counts),
        "distinctBlockedLocalDnsDomains": len(blocked_local_dns_list),
        "httpHostsObserved": dict(sorted(http_host_counts.items(), key=lambda kv: -kv[1])),
        "categorySummary": dict(category_summary),
        "domains": domains_list,
        "blockedLocalDnsAttempts": blocked_local_dns_list,
        "externalDestinations": dict(sorted(ext_dest_packets.items(), key=lambda kv: -kv[1])),
        "internalTopDestinations": dict(sorted(int_dest_packets.items(), key=lambda kv: -kv[1])[:12]),
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: parse-pcap.py <file.pcap> [validator_ip1,validator_ip2]", file=sys.stderr)
        sys.exit(1)
    vips = sys.argv[2].split(",") if len(sys.argv) > 2 and sys.argv[2] else []
    result = parse_pcap_file(sys.argv[1], vips)
    print(json.dumps(result, indent=2))
