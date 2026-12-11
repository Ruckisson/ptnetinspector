"""Active sending helpers for discovery and validation.

Wraps Scapy routines that send probes (e.g., EAPOL, LLMNR/mDNS triggers) to
solicit responses, complementing passive capture when active/aggressive modes
are selected.
"""
import ipaddress
import csv
import socket
import struct
import subprocess
import multiprocessing
import random
import time
import logging
from dataclasses import dataclass
from typing import List

import netifaces
from scapy.all import *
from scapy.layers.eap import EAPOL
from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6NDOptDstLLAddr
from scapy.layers.l2 import Ether, ARP
from scapy.layers.hsrp import HSRP
from scapy.layers.vrrp import VRRP, VRRPv3

from ptnetinspector.entities.default_gw import DefaultGateway
from ptnetinspector.utils.interface import Interface
from ptnetinspector.utils.ip_utils import is_global_unicast_ipv6, is_ipv6_ula, is_valid_ipv6, is_link_local_ipv6, has_additional_data, convert_timestamp_to_date
from ptnetinspector.utils.path import get_csv_path
from ptnetinspector.send.send_ipv4 import SendIPv4
from ptnetinspector.send.send_ipv6 import SendIPv6
from ptnetinspector.utils.burst_control import sendp_with_retries

logger = logging.getLogger(__name__)


@dataclass
class IPMode:
    def __init__(self, ipv4: bool, ipv6: bool) -> None:
        self.ipv4 = ipv4
        self.ipv6 = ipv6


class Send:
    @staticmethod
    def send_8021x_security(interface):
        # Checking the existence of the interface
        # This function tests 802.1x security by sending an EAPOL packet and looking for a response
        exist_interface = Interface(interface).check_interface()

        if exist_interface:
            src_mac = get_if_hwaddr(interface)
            # Create an EAPOL packet
            eapol = Ether(src=src_mac, dst="01:80:c2:00:00:03") / EAPOL(version=1, type=1)

            # Send the EAPOL packet on the specified interface
            sendp_with_retries(
                packets=eapol,
                interface=interface,
                logger=logger,
                context="send-8021x-eapol",
                retries=3,
                retry_delay=0.05,
                verbose=False,
            )

    @staticmethod
    def send_voice_phone(interface):
        # Announce the tester as an IP phone over CDP and LLDP-MED, so a switch that
        # discloses the voice VLAN only to a phone reveals it in its reply.
        exist_interface = Interface(interface).check_interface()
        if not exist_interface:
            return

        src_mac = get_if_hwaddr(interface)
        src_bytes = bytes.fromhex(src_mac.replace(":", ""))

        def cdp_checksum(data):
            body = data[:-1] if len(data) % 2 else data
            total = sum((body[i] << 8) | body[i + 1] for i in range(0, len(body), 2))
            if len(data) % 2:
                last = data[-1]
                total += struct.unpack(">H", struct.pack(">h", last - 0x100 if last >= 0x80 else last))[0]
            total = (total >> 16) + (total & 0xFFFF)
            total += total >> 16
            return (~total) & 0xFFFF

        def cdp_tlv(tlv_type, body):
            return struct.pack(">HH", tlv_type, 4 + len(body)) + body

        def lldp_tlv(tlv_type, body):
            length = len(body)
            return bytes([(tlv_type << 1) | ((length >> 8) & 1), length & 0xFF]) + body

        cdp = bytes([2, 180]) + b"\x00\x00" + cdp_tlv(1, b"SEP" + src_bytes.hex().upper().encode()) + cdp_tlv(4, struct.pack(">I", 0x10)) + cdp_tlv(6, b"Cisco IP Phone")
        cdp = cdp[:2] + struct.pack(">H", cdp_checksum(cdp)) + cdp[4:]
        cdp_frame = Dot3(dst="01:00:0c:cc:cc:cc", src=src_mac) / LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(OUI=0x00000C, code=0x2000) / Raw(cdp)

        lldp = (
            lldp_tlv(1, b"\x04" + src_bytes)
            + lldp_tlv(2, b"\x03" + src_bytes)
            + lldp_tlv(3, struct.pack(">H", 120))
            + lldp_tlv(127, b"\x00\x12\xbb\x01" + struct.pack(">H", 0x0003) + b"\x03")
            + lldp_tlv(0, b"")
        )
        lldp_frame = Ether(dst="01:80:c2:00:00:0e", src=src_mac, type=0x88CC) / Raw(lldp)

        for frame in (cdp_frame, lldp_frame):
            sendp_with_retries(
                packets=frame,
                interface=interface,
                logger=logger,
                context="send-voice-phone",
                retries=3,
                retry_delay=0.05,
                verbose=False,
            )

    @staticmethod
    def send_fhrp_takeover(interface):
        # Claim the active role in every gateway redundancy group heard on the
        # port by sending an unauthenticated higher-priority hello, then step
        # back down, so an unprotected group reveals it accepts the takeover.
        exist_interface = Interface(interface).check_interface()
        if not exist_interface:
            return

        src_mac = get_if_hwaddr(interface)
        src_ip = get_if_addr(interface)

        hsrp_groups = {}
        vrrp_groups = {}

        def collect(pkt):
            if pkt.haslayer(HSRP):
                layer = pkt[HSRP]
                hsrp_groups[layer.group] = layer.virtualIP
            elif pkt.haslayer(VRRP):
                layer = pkt[VRRP]
                version = 3 if pkt.haslayer(VRRPv3) else 2
                address = layer.addrlist[0] if layer.addrlist else None
                vrrp_groups[layer.vrid] = (address, version)

        sniff(iface=interface, timeout=6, store=False, prn=collect,
              filter="udp port 1985 or ip proto 112")

        def hsrp_frame(group, virtual_ip, opcode, state, priority):
            return (Ether(src=src_mac, dst="01:00:5e:00:00:02")
                    / IP(src=src_ip, dst="224.0.0.2")
                    / UDP(sport=1985, dport=1985)
                    / HSRP(opcode=opcode, state=state, priority=priority,
                           group=group, virtualIP=virtual_ip))

        def vrrp_frame(vrid, address, version, priority):
            body = VRRPv3 if version == 3 else VRRP
            layer = body(vrid=vrid, priority=priority, ipcount=1, addrlist=[address])
            return (Ether(src=src_mac, dst="01:00:5e:00:00:12")
                    / IP(src=src_ip, dst="224.0.0.18", proto=112, ttl=255)
                    / layer)

        for _ in range(10):
            for group, virtual_ip in hsrp_groups.items():
                sendp_with_retries(
                    packets=hsrp_frame(group, virtual_ip, 1, 16, 255),
                    interface=interface, logger=logger,
                    context="send-fhrp-hsrp-coup", retries=1, retry_delay=0.05,
                    verbose=False,
                )
            for vrid, (address, version) in vrrp_groups.items():
                if address is None:
                    continue
                sendp_with_retries(
                    packets=vrrp_frame(vrid, address, version, 255),
                    interface=interface, logger=logger,
                    context="send-fhrp-vrrp-advert", retries=1, retry_delay=0.05,
                    verbose=False,
                )
            time.sleep(1)

        for group, virtual_ip in hsrp_groups.items():
            sendp_with_retries(
                packets=hsrp_frame(group, virtual_ip, 2, 0, 0),
                interface=interface, logger=logger,
                context="send-fhrp-hsrp-resign", retries=1, retry_delay=0.05,
                verbose=False,
            )
        for vrid, (address, version) in vrrp_groups.items():
            if address is None:
                continue
            sendp_with_retries(
                packets=vrrp_frame(vrid, address, version, 0),
                interface=interface, logger=logger,
                context="send-fhrp-vrrp-resign", retries=1, retry_delay=0.05,
                verbose=False,
            )

    @staticmethod
    def send_dtp_desirable(interface):
        # Offer trunk negotiation with a DTP desirable frame, so a port left in a
        # dynamic mode reveals it switches to a trunk and exposes every VLAN.
        if not Interface(interface).check_interface():
            return
        src_mac = get_if_hwaddr(interface)
        neighbor = bytes.fromhex(src_mac.replace(":", ""))
        payload = (b"\x01"
                   + b"\x00\x01\x00\x05\x00"
                   + b"\x00\x02\x00\x05\x03"
                   + b"\x00\x03\x00\x05\xa5"
                   + b"\x00\x04\x00\x0a" + neighbor)
        frame = (Dot3(src=src_mac, dst="01:00:0c:cc:cc:cc")
                 / LLC(dsap=0xaa, ssap=0xaa, ctrl=3)
                 / SNAP(OUI=0x00000c, code=0x2004)
                 / Raw(load=payload))
        sendp_with_retries(
            packets=frame,
            interface=interface,
            logger=logger,
            context="send-dtp-desirable",
            retries=1,
            retry_delay=0.05,
            verbose=False,
        )

    @staticmethod
    def _mac_flood_burst(interface):
        frames = [
            Ether(
                src="02:00:00:%02x:%02x:%02x" % (
                    random.randint(0, 255), random.randint(0, 255), random.randint(0, 255)),
                dst="%02x:%02x:%02x:%02x:%02x:%02x" % (
                    random.randint(0, 127) * 2, random.randint(0, 255), random.randint(0, 255),
                    random.randint(0, 255), random.randint(0, 255), random.randint(0, 255)),
            ) / Raw(load=b"\x00" * 46)
            for _ in range(5000)
        ]
        sendp_with_retries(
            packets=frames,
            interface=interface,
            logger=logger,
            context="send-mac-flood",
            retries=1,
            retry_delay=0.05,
            verbose=False,
        )

    @staticmethod
    def _mac_flood_for(interface, seconds):
        # Bounded by its own clock so an orphaned flood process (e.g. if the parent
        # is killed) stops on its own instead of flooding forever.
        end = time.time() + seconds
        while time.time() < end:
            Send._mac_flood_burst(interface)
            time.sleep(0.01)

    @staticmethod
    def _save_flood_window(start, end):
        with open(get_csv_path("mac_flood_window.csv"), "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["start", "end"])
            writer.writeheader()
            writer.writerow({"start": start, "end": end})

    @staticmethod
    def send_mac_flood(interface, seconds=0):
        # Flood the port with frames from random locally-administered source MACs
        # to overflow the switch CAM table. A short pause before the flood leaves a
        # window of normal traffic in the capture to compare against, and the start
        # and end of the flood are written out so the capture can be split around
        # it. A zero duration sends one burst, a positive one floods for that long.
        if not Interface(interface).check_interface():
            return
        time.sleep(10)
        start = convert_timestamp_to_date(time.time())
        if seconds <= 0:
            Send._mac_flood_burst(interface)
        else:
            end_time = time.time() + seconds
            while time.time() < end_time:
                Send._mac_flood_burst(interface)
        Send._save_flood_window(start, convert_timestamp_to_date(time.time()))

    @staticmethod
    def send_mac_flood_dos(interface, seconds=45):
        # The destructive counterpart: flood continuously for a bounded duration
        # and at the same time sweep the local subnet with ARP requests. The ARP
        # replies in the capture measure whether the switch still forwards unicast;
        # a switch overwhelmed by the flood stops answering. The duration is bounded
        # so a mistyped value cannot flood endlessly.
        if not Interface(interface).check_interface():
            return
        seconds = min(max(int(seconds), 1), 600)
        src_mac = get_if_hwaddr(interface)
        src_ip = get_if_addr(interface)
        targets = []
        if src_ip and src_ip not in ("0.0.0.0", ""):
            base = src_ip.rsplit(".", 1)[0]
            targets = [f"{base}.{host}" for host in range(1, 255) if f"{base}.{host}" != src_ip]

        def arp_sweep():
            if not targets:
                return
            packets = [
                Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
                / ARP(op=1, hwsrc=src_mac, psrc=src_ip, pdst=target)
                for target in targets
            ]
            sendp_with_retries(
                packets=packets, interface=interface, logger=logger,
                context="mac-flood-probe", retries=1, retry_delay=0.05, verbose=False,
            )

        # Baseline: measure the unicast reply rate with no flood running.
        baseline_end = time.time() + 10
        while time.time() < baseline_end:
            arp_sweep()
            time.sleep(1)
        start = convert_timestamp_to_date(time.time())
        # Flood from a separate process so it runs truly in parallel with the ARP
        # probing (a thread would share the GIL and leave gaps the switch recovers
        # in), and keep probing to see whether replies still come back.
        flooder = multiprocessing.Process(target=Send._mac_flood_for, args=(interface, seconds + 10), daemon=True)
        flooder.start()
        end_time = time.time() + seconds
        while time.time() < end_time:
            arp_sweep()
            time.sleep(1)
        flooder.terminate()
        flooder.join(timeout=5)
        Send._save_flood_window(start, convert_timestamp_to_date(time.time()))

    @staticmethod
    def send_port_security(interface, safe_max=1):
        # Probe the port's MAC address limit without flooding: send ICMP echo to
        # the gateway from the real MAC (a baseline that proves the path works)
        # and then from a few more changing locally-administered source MACs than
        # the port is meant to allow, each with its own echo identifier. Replies
        # that echo an identifier show the switch forwarded that source MAC, so a
        # port answering more than the allowed number learns MACs without limit.
        # The allowed count and the identifiers are written out so the replies can
        # be matched back regardless of their destination MAC.
        if not Interface(interface).check_interface():
            return
        fieldnames = ["role", "mac", "icmp_id"]
        src_mac = get_if_hwaddr(interface)
        src_ip = get_if_addr(interface)
        gateways = get_gateway_addresses(interface, IPMode(True, False))
        gateway = gateways[0] if gateways else None
        if not gateway or not src_ip or src_ip in ("0.0.0.0", ""):
            with open(get_csv_path("port_security.csv"), "w", newline="") as handle:
                csv.DictWriter(handle, fieldnames=fieldnames).writeheader()
            return
        answer = srp1(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=src_mac, psrc=src_ip, pdst=gateway),
            iface=interface, timeout=3, verbose=False,
        )
        gateway_mac = answer.hwsrc if answer is not None and answer.haslayer(ARP) else None
        if not gateway_mac:
            with open(get_csv_path("port_security.csv"), "w", newline="") as handle:
                csv.DictWriter(handle, fieldnames=fieldnames).writeheader()
            return
        base_id = 0x7000
        probes = [("baseline", src_mac, base_id)]
        for index in range(1, safe_max + 3 + 1):
            probes.append(("probe", "02:00:01:00:%02x:%02x" % (index >> 8, index & 0xFF), base_id + index))
        with open(get_csv_path("port_security.csv"), "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerow({"role": "limit", "mac": "", "icmp_id": safe_max})
            for role, mac, icmp_id in probes:
                writer.writerow({"role": role, "mac": mac, "icmp_id": icmp_id})
        for role, mac, icmp_id in probes:
            frame = (
                Ether(src=mac, dst=gateway_mac)
                / IP(src=src_ip, dst=gateway)
                / ICMP(type=8, id=icmp_id, seq=1)
                / Raw(load=b"\x00" * 32)
            )
            sendp_with_retries(
                packets=[frame], interface=interface, logger=logger,
                context="send-port-security", retries=1, retry_delay=0.05, verbose=False,
            )
            time.sleep(0.5)

    @staticmethod
    def send_ip_source_guard_v4(interface):
        Send._send_ip_source_guard(interface, 4)

    @staticmethod
    def send_ip_source_guard_v6(interface):
        Send._send_ip_source_guard(interface, 6)

    @staticmethod
    def _send_ip_source_guard(interface, version):
        # Probe IP source guard on the port: send probes to the gateway from the
        # own address (a baseline that proves the path and the gateway answer)
        # and from unused addresses of the same subnet, all from the real MAC.
        # A gateway that resolves a spoofed address with ARP or NDP shows the
        # switch forwarded it. Each probe is sent over ICMP and TCP so a gateway
        # that drops one of them still answers, and every probe carries its own
        # identifier so replies can be matched back. Unused addresses are only
        # those that do not answer resolution, and resolution is never answered,
        # so no live host is impersonated and no neighbor cache is poisoned.
        if not Interface(interface).check_interface():
            return
        fieldnames = ["role", "ip", "probe", "id"]
        csv_name = f"ip_source_guard_v{version}.csv"
        src_mac = get_if_hwaddr(interface)
        tcp_ports = (443, 80, 22)

        def write_rows(rows):
            with open(get_csv_path(csv_name), "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(rows)

        def solicited_node(address):
            low = int(ipaddress.IPv6Address(address)) & 0xFFFFFF
            group = ipaddress.IPv6Address(int(ipaddress.IPv6Address("ff02::1:ff00:0")) | low)
            return str(group), "33:33:ff:%02x:%02x:%02x" % (low >> 16, (low >> 8) & 0xFF, low & 0xFF)

        def resolve(own_ip, targets, timeout):
            frames = []
            for target in targets:
                if version == 4:
                    frames.append(Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=src_mac, psrc=own_ip, pdst=target))
                    continue
                group, group_mac = solicited_node(target)
                frames.append(
                    Ether(src=src_mac, dst=group_mac) / IPv6(src=own_ip, dst=group, hlim=255)
                    / ICMPv6ND_NS(tgt=target) / ICMPv6NDOptSrcLLAddr(lladdr=src_mac)
                )
            answered, _ = srp(frames, iface=interface, timeout=timeout, retry=1, verbose=False)
            resolved = {}
            for _, answer in answered:
                if version == 4 and answer.haslayer(ARP) and answer[ARP].op == 2:
                    resolved[answer[ARP].psrc] = answer[ARP].hwsrc
                elif version == 6 and answer.haslayer(ICMPv6ND_NA):
                    resolved[str(ipaddress.IPv6Address(answer[ICMPv6ND_NA].tgt))] = answer[Ether].src
            return resolved

        def own_network():
            if version == 4:
                return Send._arp_scan_network(interface)
            entries = netifaces.ifaddresses(interface).get(netifaces.AF_INET6, [])
            chosen = None
            for entry in entries:
                address = entry.get("addr", "").split("%")[0]
                prefix = entry.get("netmask", "").split("/")[-1]
                if not address or not prefix.isdigit():
                    continue
                network = ipaddress.ip_interface(f"{address}/{prefix}").network
                if not is_link_local_ipv6(address):
                    return address, network
                chosen = chosen or (address, network)
            return chosen if chosen else (None, None)

        def find_gateway(own_ip):
            gateways = get_gateway_addresses(interface, IPMode(version == 4, version == 6))
            gateway = gateways[0].split("%")[0] if gateways else None
            if gateway or version == 4:
                return str(ipaddress.ip_address(gateway)) if gateway else None
            neighbors = subprocess.run(["ip", "-6", "neigh", "show", "dev", interface], capture_output=True, text=True).stdout
            for line in neighbors.splitlines():
                if " router" in line and "FAILED" not in line:
                    return line.split()[0]
            solicitations = [
                Ether(src=src_mac, dst="33:33:00:00:00:02") / IPv6(src=own_ip, dst="ff02::2", hlim=255)
                / ICMPv6ND_RS() / ICMPv6NDOptSrcLLAddr(lladdr=src_mac),
                Ether(src=src_mac, dst="33:33:00:00:00:02") / IPv6(src=own_ip, dst="ff02::2") / ICMPv6EchoRequest(),
            ]
            for _ in range(3):
                answers = sniff(
                    iface=interface, timeout=2, count=1,
                    lfilter=lambda pkt: (
                        (pkt.haslayer(ICMPv6ND_RA) or pkt.haslayer(ICMPv6EchoReply))
                        and pkt[Ether].src != src_mac and is_link_local_ipv6(pkt[IPv6].src)
                    ),
                    started_callback=lambda: sendp(solicitations, iface=interface, verbose=False),
                )
                if answers:
                    return answers[0][IPv6].src
            return None

        def candidates(network):
            if version == 4:
                for offset in range(1, min(network.num_addresses - 2, 64) + 1):
                    yield str(network.broadcast_address - offset)
                return
            limit = 1 << min(network.max_prefixlen - network.prefixlen, 32)
            for _ in range(64):
                yield str(network.network_address + random.randrange(1, limit))

        own_ip, network = own_network()
        gateway = find_gateway(own_ip) if own_ip else None
        gateway_mac = resolve(own_ip, [gateway], 3).get(gateway) if gateway else None
        if not own_ip or not gateway or not gateway_mac:
            write_rows([])
            return

        checked = []
        for address in candidates(network):
            if len(checked) == 8:
                break
            if address not in (own_ip, gateway) and address not in checked:
                checked.append(address)
        live = resolve(own_ip, checked, 2) if checked else {}
        spoofed = [address for address in checked if address not in live][:3]

        base_id = 0x7100 if version == 4 else 0x7200
        base_port = 61000 if version == 4 else 62000
        rows = []
        for index, (role, address) in enumerate([("baseline", own_ip)] + [("spoofed", ip) for ip in spoofed]):
            rows.append({"role": role, "ip": address, "probe": "icmp", "id": base_id + index})
            for port_index, port in enumerate(tcp_ports):
                rows.append({"role": role, "ip": address, "probe": f"tcp/{port}", "id": base_port + index * 10 + port_index})
        write_rows(rows)

        if version == 6:
            link_local = own_ip if is_link_local_ipv6(own_ip) else next(iter(Interface(interface).get_interface_link_local_list()), own_ip)
            for address in spoofed:
                group, group_mac = solicited_node(address)
                report = (
                    Ether(src=src_mac, dst="33:33:00:00:00:16")
                    / IPv6(src=link_local, dst="ff02::16", hlim=1)
                    / IPv6ExtHdrHopByHop(options=[RouterAlert(value=0)])
                    / ICMPv6MLReport2(records=[ICMPv6MLDMultAddrRec(dst=group, rtype=4)])
                )
                sendp_with_retries(
                    packets=[report], interface=interface, logger=logger,
                    context="send-ip-source-guard", retries=1, retry_delay=0.05, verbose=False,
                )
            time.sleep(0.5)

        layer = IP if version == 4 else IPv6
        echo = (lambda ident: ICMP(type=8, id=ident, seq=1)) if version == 4 else (lambda ident: ICMPv6EchoRequest(id=ident, seq=1))
        for _ in range(2):
            for row in rows:
                if row["probe"] == "icmp":
                    payload = echo(row["id"]) / Raw(load=b"\x00" * 32)
                else:
                    payload = TCP(sport=row["id"], dport=int(row["probe"].split("/")[1]), flags="S", seq=random.randint(0, 0xFFFFFFFF))
                frame = Ether(src=src_mac, dst=gateway_mac) / layer(src=row["ip"], dst=gateway) / payload
                sendp_with_retries(
                    packets=[frame], interface=interface, logger=logger,
                    context="send-ip-source-guard", retries=1, retry_delay=0.05, verbose=False,
                )
            time.sleep(1)

    @staticmethod
    def send_tcp_handshake_spoof_v4(interface):
        Send._send_tcp_handshake_spoof(interface, 4)

    @staticmethod
    def send_tcp_handshake_spoof_v6(interface):
        Send._send_tcp_handshake_spoof(interface, 6)

    @staticmethod
    def _send_tcp_handshake_spoof(interface, version):
        # Open TCP connections to the gateway from the own address (a baseline
        # that proves the gateway has an open port and answers a handshake) and
        # from the real address and MAC of up to three neighbors taken from the
        # host's own ARP and neighbor cache. A frame with a neighbor's source MAC
        # moves that MAC in the switch CAM table to this port, so a SYN-ACK the
        # gateway returns to the neighbor is delivered here instead. Every probe
        # carries its own source port and sequence number so replies can be
        # matched back.
        if not Interface(interface).check_interface():
            return
        fieldnames = ["role", "neighbor", "ip", "mac", "target", "port", "sport", "seq"]
        csv_name = f"handshake_spoof_v{version}.csv"
        src_mac = get_if_hwaddr(interface)
        tcp_ports = (443, 80, 22)

        def write_rows(rows):
            with open(get_csv_path(csv_name, interface), "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(rows)

        def own_network():
            if version == 4:
                return Send._arp_scan_network(interface)
            entries = netifaces.ifaddresses(interface).get(netifaces.AF_INET6, [])
            chosen = None
            for entry in entries:
                address = entry.get("addr", "").split("%")[0]
                prefix = entry.get("netmask", "").split("/")[-1]
                if not address or not prefix.isdigit():
                    continue
                network = ipaddress.ip_interface(f"{address}/{prefix}").network
                if not is_link_local_ipv6(address):
                    return address, network
                chosen = chosen or (address, network)
            return chosen if chosen else (None, None)

        def resolve_mac(own_ip, target):
            if version == 4:
                frame = Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=src_mac, psrc=own_ip, pdst=target)
            else:
                low = int(ipaddress.IPv6Address(target)) & 0xFFFFFF
                group = str(ipaddress.IPv6Address(int(ipaddress.IPv6Address("ff02::1:ff00:0")) | low))
                group_mac = "33:33:ff:%02x:%02x:%02x" % (low >> 16, (low >> 8) & 0xFF, low & 0xFF)
                frame = Ether(src=src_mac, dst=group_mac) / IPv6(src=own_ip, dst=group, hlim=255) / ICMPv6ND_NS(tgt=target) / ICMPv6NDOptSrcLLAddr(lladdr=src_mac)
            answered, _ = srp(frame, iface=interface, timeout=3, retry=1, verbose=False)
            for _, answer in answered:
                if version == 4 and answer.haslayer(ARP) and answer[ARP].op == 2:
                    return answer[ARP].hwsrc
                if version == 6 and answer.haslayer(ICMPv6ND_NA):
                    return answer[Ether].src
            return None

        def find_gateway(own_ip):
            gateways = get_gateway_addresses(interface, IPMode(version == 4, version == 6))
            gateway = gateways[0].split("%")[0] if gateways else None
            if gateway:
                return str(ipaddress.ip_address(gateway))
            if version == 6:
                neighbors = subprocess.run(["ip", "-6", "neigh", "show", "dev", interface], capture_output=True, text=True).stdout
                for line in neighbors.splitlines():
                    if " router" in line and "FAILED" not in line:
                        return line.split()[0]
            return None

        def cached_neighbors():
            entries = []
            if version == 4:
                try:
                    with open("/proc/net/arp") as handle:
                        lines = handle.read().splitlines()[1:]
                except OSError:
                    lines = []
                for line in lines:
                    fields = line.split()
                    if len(fields) < 6 or fields[5] != interface or fields[3] == "00:00:00:00:00:00":
                        continue
                    entries.append((fields[0], fields[3]))
            else:
                output = subprocess.run(["ip", "-6", "neigh", "show", "dev", interface], capture_output=True, text=True).stdout
                for line in output.splitlines():
                    fields = line.split()
                    if "lladdr" not in fields[:-1]:
                        continue
                    entries.append((fields[0].split("%")[0], fields[fields.index("lladdr") + 1]))
            return entries

        def load_neighbors(network):
            result = []
            seen = set()
            for ip, mac in cached_neighbors():
                octets = mac.split(":")
                if not mac or not ip or len(octets) != 6 or mac.upper() == src_mac.upper():
                    continue
                try:
                    if int(octets[0], 16) & 1:
                        continue
                    address = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if address.version != version or address not in network or ip in (own_ip, gateway):
                    continue
                key = (ip, mac.upper())
                if key in seen:
                    continue
                seen.add(key)
                result.append((ip, mac))
                if len(result) == 3:
                    break
            return result

        own_ip, network = own_network()
        gateway = find_gateway(own_ip) if own_ip else None
        gateway_mac = resolve_mac(own_ip, gateway) if (own_ip and gateway) else None
        if not own_ip or not gateway or not gateway_mac:
            write_rows([])
            return

        neighbors = load_neighbors(network)
        base_sport = 50000 if version == 4 else 51000
        base_seq = 0x28000000 if version == 4 else 0x28010000
        rows = []

        def add_probes(role, neighbor, ip, mac):
            for port in tcp_ports:
                index = len(rows)
                rows.append({
                    "role": role, "neighbor": neighbor, "ip": ip, "mac": mac,
                    "target": gateway, "port": port,
                    "sport": base_sport + index, "seq": base_seq + index * 4,
                })

        add_probes("baseline", "0", own_ip, src_mac)
        for number, (ip, mac) in enumerate(neighbors, start=1):
            add_probes("spoofed", str(number), ip, mac)
        write_rows(rows)

        layer = IP if version == 4 else IPv6
        for _ in range(2):
            for row in rows:
                frame = (
                    Ether(src=row["mac"], dst=gateway_mac)
                    / layer(src=row["ip"], dst=gateway)
                    / TCP(sport=int(row["sport"]), dport=int(row["port"]), flags="S", seq=int(row["seq"]))
                )
                sendp_with_retries(
                    packets=[frame], interface=interface, logger=logger,
                    context="send-tcp-handshake-spoof", retries=1, retry_delay=0.05, verbose=False,
                )
            time.sleep(1)

    @staticmethod
    def send_double_tagging_v4(interface, outer=1, vlan=None, target=None):
        Send._send_double_tagging(interface, 4, outer, vlan, target)

    @staticmethod
    def send_double_tagging_v6(interface, outer=1, vlan=None, target=None):
        Send._send_double_tagging(interface, 6, outer, vlan, target)

    @staticmethod
    def _send_double_tagging(interface, version, outer=1, vlan=None, target=None):
        # Send ICMP echo requests wrapped in two 802.1Q tags from a single access
        # port. The outer tag carries the native VLAN; when it matches the native
        # VLAN of a trunk the switch forwards the frame untagged, strips the outer
        # tag and the frame lands in the inner VLAN. The inner source is the
        # tester's own address and every probe carries a unique ICMP identifier, so
        # an echo reply routed back untagged shows the frame crossed into the inner
        # VLAN. Without a usable source address no frame can be sourced, so the CSV
        # is left empty and the result is undetermined.
        if not Interface(interface).check_interface():
            return
        fieldnames = ["version", "outer", "inner", "target", "src", "id", "seq"]
        csv_name = f"double_tagging_v{version}.csv"
        src_mac = get_if_hwaddr(interface)

        def write_rows(rows):
            with open(get_csv_path(csv_name, interface), "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(rows)

        def own_v6():
            fallback = None
            for entry in netifaces.ifaddresses(interface).get(netifaces.AF_INET6, []):
                address = entry.get("addr", "").split("%")[0]
                if not address:
                    continue
                if is_global_unicast_ipv6(address):
                    return address
                fallback = fallback or address
            return fallback

        def v4_targets(inner):
            if target is not None:
                return [target]
            octets = str(own_ip).split(".")
            return [".".join(octets[:2] + [str(inner), "1"]), ".".join(octets[:2] + [str(inner), "254"])]

        def v6_targets(inner):
            if target is not None:
                return [target]
            groups = ipaddress.IPv6Address(own_ip).exploded.split(":")
            groups[2] = format(inner, "x")
            base = ipaddress.IPv6Address(":".join(groups[:4]) + "::")
            return [str(base + 1), str(base + 0xfe)]

        if version == 4:
            own_ip, _ = Send._arp_scan_network(interface)
        else:
            own_ip = own_v6()
        if not own_ip:
            write_rows([])
            return

        inner_vlans = [vlan] if vlan is not None else [number for number in range(2, 41) if number != outer]
        base_id = 40000 if version == 4 else 41000
        rows = []
        for inner in inner_vlans:
            for dst in (v4_targets(inner) if version == 4 else v6_targets(inner)):
                index = len(rows)
                rows.append({
                    "version": str(version), "outer": str(outer), "inner": str(inner),
                    "target": dst, "src": str(own_ip), "id": base_id + index, "seq": 1,
                })
        write_rows(rows)

        layer = IP if version == 4 else IPv6
        for _ in range(2):
            for row in rows:
                if version == 4:
                    payload = ICMP(type="echo-request", id=int(row["id"]), seq=int(row["seq"]))
                else:
                    payload = ICMPv6EchoRequest(id=int(row["id"]), seq=int(row["seq"]))
                frame = (
                    Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
                    / Dot1Q(vlan=outer)
                    / Dot1Q(vlan=int(row["inner"]))
                    / layer(src=row["src"], dst=row["target"])
                    / payload
                )
                sendp_with_retries(
                    packets=[frame], interface=interface, logger=logger,
                    context="send-double-tagging", retries=1, retry_delay=0.05, verbose=False,
                )
            time.sleep(0.5)

    @staticmethod
    def send_mcast_group_join_v4(interface):
        # Subscribe to well-known sensitive IPv4 multicast groups (SAP session
        # announcements, PTP) so a port that may join them without a filter
        # reveals it delivers their traffic.
        if not Interface(interface).check_interface():
            return
        for group in ("224.2.127.254", "224.0.1.129", "224.0.1.130", "224.0.1.131", "224.0.1.132"):
            SendIPv4.send_igmp_snoop_probe(interface, group)

    @staticmethod
    def send_mcast_group_join_v6(interface):
        # Subscribe to well-known sensitive IPv6 multicast groups (PTP) so a port
        # that may join them without a filter reveals it delivers their traffic.
        if not Interface(interface).check_interface():
            return
        for group in ("ff05::181", "ff0e::181"):
            SendIPv6.send_mld_snoop_probe(interface, group)

    @staticmethod
    def _arp_scan_network(interface):
        # The subnet of the interface's first IPv4 address. A subnet larger than
        # /22 is cut down to the /24 around the address to bound the sweep.
        for entry in netifaces.ifaddresses(interface).get(netifaces.AF_INET, []):
            address, netmask = entry.get("addr"), entry.get("netmask")
            if not address or not netmask:
                continue
            network = ipaddress.ip_interface(f"{address}/{netmask}").network
            if network.prefixlen < 22:
                network = ipaddress.ip_interface(f"{address}/24").network
            return address, network
        return None, None

    @staticmethod
    def send_arp_scan(interface):
        # Sweep the interface's IPv4 subnet with ARP requests, so every host in
        # it reveals its MAC, including hosts that never send anything on their own.
        if not Interface(interface).check_interface():
            return
        src_ip, network = Send._arp_scan_network(interface)
        targets = [str(host) for host in network.hosts() if str(host) != src_ip] if network else []
        with open(get_csv_path("arp_scan.csv"), "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["network", "targets"])
            writer.writeheader()
            writer.writerow({"network": str(network) if network else "", "targets": len(targets)})
        if not targets:
            return
        src_mac = get_if_hwaddr(interface)
        packets = [
            Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc=src_mac, psrc=src_ip, pdst=target)
            for target in targets
        ]
        for _ in range(2):
            for start in range(0, len(packets), 100):
                sendp_with_retries(
                    packets=packets[start:start + 100], interface=interface, logger=logger,
                    context="send-arp-scan", retries=1, retry_delay=0.05, verbose=False,
                )
                time.sleep(1)

    @staticmethod
    def send_wol(interface, macs=None):
        # Listen briefly first, to learn which targets already talk and which MACs
        # the magic packets on the port wake, then send each target a magic packet
        # over both transports. Without explicit MACs the heard targets are used.
        if not Interface(interface).check_interface():
            return
        src_mac = get_if_hwaddr(interface).lower()
        src_ip = get_if_addr(interface)
        heard = set()
        woken = set()

        def magic_target(load):
            index = load.find(b"\xff" * 6)
            while index >= 0:
                target = load[index + 6:index + 12]
                if len(target) == 6 and load[index + 6:index + 102] == target * 16:
                    return ":".join(f"{byte:02x}" for byte in target)
                index = load.find(b"\xff" * 6, index + 1)
            return None

        def collect(pkt):
            if not pkt.haslayer(Ether):
                return
            heard.add(pkt[Ether].src.lower())
            if pkt.haslayer(Raw):
                target = magic_target(bytes(pkt[Raw].load))
                if target:
                    woken.add(target)

        sniff(iface=interface, timeout=6, store=False, prn=collect)
        if macs:
            targets = [(mac.lower(), "option") for mac in macs]
        else:
            targets = [(mac, "heard") for mac in sorted(woken)]
        targets = [(mac, source) for mac, source in targets if mac not in (src_mac, "ff:ff:ff:ff:ff:ff")]
        sent = convert_timestamp_to_date(time.time())
        with open(get_csv_path("wol_probe.csv"), "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["target", "source", "active", "sent"])
            writer.writeheader()
            for mac, source in targets:
                writer.writerow({"target": mac, "source": source, "active": "yes" if mac in heard else "no", "sent": sent})
        for _ in range(3):
            for mac, _source in targets:
                payload = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
                packets = [
                    Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff", type=0x0842) / Raw(load=payload),
                    Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
                    / IP(src=src_ip, dst="255.255.255.255") / UDP(sport=random.randint(49152, 65535), dport=9)
                    / Raw(load=payload),
                ]
                sendp_with_retries(
                    packets=packets, interface=interface, logger=logger,
                    context="send-wol", retries=1, retry_delay=0.05, verbose=False,
                )
            time.sleep(1)

    @staticmethod
    def send_eap_methods(interface):
        # Act as a supplicant with an anonymous identity and read which EAP methods
        # the authenticator offers; for each weak method it did not offer on its own,
        # ask for it with an EAP-Nak and see whether the authenticator presents it.
        if not Interface(interface).check_interface():
            return
        src_mac = get_if_hwaddr(interface)
        pae_group = "01:80:c2:00:00:03"
        weak_methods = [(4, "MD5-Challenge"), (5, "OTP"), (6, "GTC"), (17, "LEAP"), (26, "MSCHAPv2")]
        method_names = {
            1: "Identity", 4: "MD5-Challenge", 5: "OTP", 6: "GTC", 13: "TLS",
            17: "LEAP", 18: "SIM", 21: "TTLS", 25: "PEAP", 43: "FAST", 55: "TEAP",
            26: "MSCHAPv2",
        }

        def wanted(pkt):
            return (
                pkt.haslayer(EAPOL) and pkt.haslayer(EAP)
                and pkt[Ether].src.lower() != src_mac.lower()
            )

        def exchange(frame, dst, timeout):
            # Start sniffing before the stimulus leaves, so a reply that comes in a
            # few milliseconds is not missed, and stop at the first EAP frame back.
            holder: list = []

            def stop(pkt):
                holder.append(pkt)
                return True

            def stimulus():
                sendp_with_retries(
                    packets=Ether(src=src_mac, dst=dst) / frame,
                    interface=interface, logger=logger, context="send-eap-methods",
                    retries=1, retry_delay=0.05, verbose=False,
                )

            sniff(iface=interface, timeout=timeout, store=False, lfilter=wanted,
                  stop_filter=stop, started_callback=stimulus)
            return holder[0] if holder else None

        def logoff(auth_mac):
            sendp_with_retries(
                packets=Ether(src=src_mac, dst=auth_mac) / EAPOL(version=1, type=2),
                interface=interface, logger=logger, context="send-eap-methods-logoff",
                retries=1, retry_delay=0.05, verbose=False,
            )

        def session(desired_type=None):
            packet = exchange(EAPOL(version=1, type=1), pae_group, 8)
            if packet is None:
                return False, None
            auth_mac = packet[Ether].src
            request = packet[EAP]
            if request.code != 1 or request.type != 1:
                logoff(auth_mac)
                return True, None
            offer = exchange(
                EAPOL(version=1, type=0) / EAP(code=2, id=request.id, type=1, identity="anonymous"),
                auth_mac, 8,
            )
            if offer is None or offer[EAP].code == 4:
                logoff(auth_mac)
                return True, None
            offered_type = offer[EAP].type
            if desired_type is None or offered_type == desired_type:
                logoff(auth_mac)
                return True, offered_type
            after_nak = exchange(
                EAPOL(version=1, type=0) / EAP(code=2, id=offer[EAP].id, type=3, desired_auth_types=[desired_type]),
                auth_mac, 8,
            )
            logoff(auth_mac)
            if after_nak is None or after_nak[EAP].code == 4:
                return True, offered_type
            return True, after_nak[EAP].type

        identity_seen = False
        offered: dict[int, str] = {}

        seen, offered_type = session()
        identity_seen = identity_seen or seen
        if offered_type is not None:
            offered[offered_type] = method_names.get(offered_type, str(offered_type))

        if identity_seen:
            for method_type, _name in weak_methods:
                if method_type in offered:
                    continue
                seen, offered_type = session(method_type)
                identity_seen = identity_seen or seen
                if offered_type is not None:
                    offered[offered_type] = method_names.get(offered_type, str(offered_type))

        with open(get_csv_path("eap_methods.csv"), "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["field", "value"])
            writer.writeheader()
            writer.writerow({"field": "identity", "value": "yes" if identity_seen else "no"})
            for method_type in sorted(offered):
                writer.writerow({"field": "offered", "value": f"{offered[method_type]}:{method_type}"})

    @staticmethod
    def send_llmnr_mdns(interface, ip_mode):
        """Send LLMNR and mDNS queries to discover hosts and addresses.

        Args:
            interface (str): Network interface name.
            ip_mode (IPMode): Enabled IP versions (IPv4/IPv6).
        """
        ipv6_targets: list[str] = []
        ipv4_targets: list[str] = []

        csv_file = get_csv_path('addresses.csv')
        with open(csv_file, 'r', encoding='utf-8', errors='replace', newline='') as csvfile:
            reader = csv.reader(csvfile, delimiter=',')
            next(reader)
            for row in reader:
                if len(row) < 2:  # Avoid the situation like this [':fffb:8']
                    continue
                ip_address = row[1]
                if is_valid_ipv6(ip_address) and ip_mode.ipv6:
                    if (
                        is_link_local_ipv6(ip_address)
                        or is_global_unicast_ipv6(ip_address)
                        or is_ipv6_ula(ip_address)
                    ):
                        ipv6_targets.append(ip_address)
                elif ip_mode.ipv4:
                    try:
                        ipv4_address = ipaddress.IPv4Address(ip_address)
                        if ipv4_address.is_link_local or ipv4_address.is_unspecified:
                            continue
                        ipv4_targets.append(ip_address)
                    except ipaddress.AddressValueError:
                        # Ignore non-IPv4 rows while iterating shared addresses CSV.
                        continue

        if ip_mode.ipv6 and ipv6_targets:
            try:
                SendIPv6.IPv6_test_mdns_llmnr_batch(ipv6_targets, interface)
            except Exception as ex:
                logger.debug("IPv6 reverse batch lookup failed: %s", ex)

        if ip_mode.ipv4 and ipv4_targets:
            try:
                SendIPv4.IPv4_test_mdns_llmnr_batch(ipv4_targets, interface)
            except Exception as ex:
                logger.debug("IPv4 reverse batch lookup failed: %s", ex)

    @staticmethod
    def probe_gateways(interface: str, ip_mode: IPMode) -> None:
        """
        Retrieve all gateways for the specified interface and send probes.

        Args:
            interface (str): Network interface to check
            ip_mode (IPMode): IP version to probe
        """
        gateway_addresses = get_gateway_addresses(interface, ip_mode)

        for address in gateway_addresses:
            try:
                socket.inet_pton(socket.AF_INET, address)
                ans = SendIPv4.send_arp_request(address, interface, True)
                for _, packet in (ans or []):
                    if ARP in packet and packet[ARP].op == 2 and packet[ARP].psrc == address:
                        DefaultGateway(packet[ARP].hwsrc, address).save_addresses()

            except socket.error:
                try:
                    socket.inet_pton(socket.AF_INET6, address)
                    ans = SendIPv6.send_ns(address, interface, True)
                    for _, packet in (ans or []):
                        if ICMPv6ND_NA in packet and ICMPv6NDOptDstLLAddr in packet:
                            if packet[ICMPv6ND_NA].tgt == address:
                                DefaultGateway(packet[ICMPv6NDOptDstLLAddr].lladdr, address).save_addresses()
                except Exception as ex:
                    logger.debug("IPv6 gateway probe failed for %s: %s", address, ex)
            except Exception as ex:
                logger.debug("Gateway probe failed for %s: %s", address, ex)

    @staticmethod
    def probe_interesting_network_addresses(interface: str, ip_mode: IPMode) -> None:
        """
        Read networks from networks.csv and send ARP or NS probes to first and last addresses
        in each network depending on IP version.

        For IPv4: Sends to first and last usable address in the network
        For IPv6: Sends to network address with ::0 and ::1

        Args:
            interface (str): Network interface to use for sending probes
            ip_mode (IPMode): IP version to probe
        """
        networks = []

        csv_file = get_csv_path('networks.csv')
        with open(csv_file, 'r', encoding='utf-8', errors='replace') as csvfile:
            reader = csv.reader(csvfile)
            next(reader)  # skip header
            for row in reader:
                if len(row) >= 2:
                    network_prefix, prefix_length = row[0], int(row[1])
                    try:
                        network = ipaddress.ip_network(f"{network_prefix}/{prefix_length}", strict=False)
                        networks.append(network)
                    except Exception as ex:
                        logger.debug("Skipping invalid network row %s/%s: %s", network_prefix, prefix_length, ex)

        if ip_mode.ipv6:
            SendIPv6.probe_ipv6_interesting_addresses(ipaddress.IPv6Network("fe80::/64"), interface)

        for network in networks:
            if isinstance(network, ipaddress.IPv4Network) and ip_mode.ipv4:
                SendIPv4.probe_ipv4_interesting_addresses(network, interface)
            elif isinstance(network, ipaddress.IPv6Network) and ip_mode.ipv6:
                if network == ipaddress.IPv6Network("fe80::/64"):
                    continue
                SendIPv6.probe_ipv6_interesting_addresses(network, interface)

    @staticmethod
    def send_wsdiscovery_probe(interface: str, ip_mode: IPMode) -> None:
        """
        Send WS-Discovery probe to multicast address on the specified interface.

        Args:
            interface (str): Network interface to use for sending probe
            ip_mode (IPMode): IP version to probe
        """
        if ip_mode.ipv4:
            SendIPv4.send_wsdiscovery_probe(interface)
        if ip_mode.ipv6:
            SendIPv6.send_wsdiscovery_probe(interface)

    @staticmethod
    def send_dns_sd_probe(interface: str, ip_mode: IPMode) -> None:
        """
        Send DNS-SD probe to multicast address on the specified interface.

        Args:
            interface (str): Network interface to use for sending probe
            ip_mode (IPMode): IP version to probe
        """
        if ip_mode.ipv4:
            SendIPv4.send_dns_sd_probe(interface)
        if ip_mode.ipv6:
            SendIPv6.send_dns_sd_probe(interface)

    @staticmethod
    def send_dhcp_probe(interface: str, ip_mode: IPMode) -> None:
        """
        Send DHCP probe on the specified interface. For IPv4, it sends a DHCP discovery packet,
        and for IPv6, it sends a DHCPv6 solicit packet.

        Args:
            interface (str): Network interface to use for sending probe
            ip_mode (IPMode): IP version to probe
        """
        if ip_mode.ipv4:
            SendIPv4.send_dhcp_discover(interface)
        if ip_mode.ipv6:
            SendIPv6.send_dhcpv6_solicit(interface)
            # Solicit only asks for an address; Information-Request is what
            # returns the resolvers, search list, NTP/SIP servers and boot URL.
            SendIPv6.send_dhcpv6_inforequest(interface)

    @staticmethod
    def send_node_information_queries(interface: str, ip_mode: IPMode, addresses=None) -> None:
        """
        Send ICMPv6 Node Information Queries to discovered nodes and the link.

        Args:
            interface (str): Network interface to use for sending probe
            ip_mode (IPMode): IP version to probe
            addresses (list[str] | None): Known node addresses to query directly
        """
        if ip_mode.ipv6:
            SendIPv6.send_ni_queries(interface, addresses)

    @staticmethod
    def send_dnssd_walk(interface: str, ip_mode: IPMode) -> None:
        """
        Follow up the DNS-SD probe by walking the advertised service tree.

        Args:
            interface (str): Network interface to use for sending probe
            ip_mode (IPMode): IP version to probe
        """
        if ip_mode.ipv6:
            SendIPv6.send_dnssd_walk(interface)
        if ip_mode.ipv4:
            SendIPv4.send_dnssd_walk(interface)

    @staticmethod
    def collect_known_addresses(ip_mode: IPMode) -> List[str]:
        """Unicast addresses discovered so far, as targets for follow-up probes."""
        addresses: List[str] = []
        addresses_file = get_csv_path("addresses.csv")
        if not has_additional_data(addresses_file):
            return addresses

        try:
            with open(addresses_file, 'r', encoding='utf-8', errors='replace', newline='') as handle:
                for row in csv.DictReader(handle):
                    ip = str(row.get("IP", "")).strip()
                    if not ip or ip in addresses:
                        continue
                    try:
                        address = ipaddress.ip_address(ip)
                    except ValueError:
                        continue
                    if address.is_multicast or address.is_unspecified or address.is_loopback:
                        continue
                    if address.version == 6 and not ip_mode.ipv6:
                        continue
                    if address.version == 4 and not ip_mode.ipv4:
                        continue
                    addresses.append(ip)
        except OSError as error:
            logger.debug("Could not read discovered addresses: %s", error)

        return addresses

    @staticmethod
    def send_snooping_probes(interface: str, ip_mode: IPMode) -> None:
        """
        Join an otherwise unused multicast group to test for L2 snooping.

        Args:
            interface (str): Network interface to use for sending probe
            ip_mode (IPMode): IP version to probe
        """
        if ip_mode.ipv6:
            SendIPv6.send_mld_snoop_probe(interface)
        if ip_mode.ipv4:
            SendIPv4.send_igmp_snoop_probe(interface)


def get_gateway_addresses(interface: str, ip_mode: IPMode) -> List[str]:
    """
    Extract gateway addresses from routing table for the specified interface.

    Args:
        interface (str): The network interface to check
        ip_mode (IPMode): IP version to probe

    Returns:
        List[str]: List of gateway IP addresses (both IPv4 and IPv6)
    """
    gateways = []

    if ip_mode.ipv4 and ip_mode.ipv6:
        ip_versions = [4, 6]
    else:
        ip_versions = [4] if ip_mode.ipv4 else [6]

    for ip_version in ip_versions:
        try:
            result = subprocess.run(['ip', f'-{ip_version}', 'route'],
                                    capture_output=True,
                                    text=True,
                                    check=True)

            for line in result.stdout.splitlines():
                if line.startswith('default via') and f"dev {interface}" in line:
                    parts = line.split()
                    if len(parts) >= 5 and parts[0] == 'default' and parts[1] == 'via':
                        gateway_ip = parts[2]
                        gateways.append(gateway_ip)
        except subprocess.CalledProcessError as ex:
            logger.debug("Failed to read IPv%s route table for %s: %s", ip_version, interface, ex)

    return gateways