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