"""CLI parsing, validation, and normalization for ptnetinspector.

Exposes argument parsing, normalization to internal types, and convenience
helpers to validate network-related inputs and drive scan configuration.
"""
import argparse
import ipaddress
import logging
import os
import subprocess
import sys
import difflib

import netifaces
import pandas as pd
from netaddr import IPNetwork
from ptlibs import ptprinthelper
from ptlibs.ptjsonlib import PtJsonLib
from scapy.all import get_if_hwaddr

from ptnetinspector.output.non_json import Non_json
from ptnetinspector.send.send import IPMode
from ptnetinspector.utils.interface import Interface
from ptnetinspector.utils.ip_utils import (
    check_prefRA,
    convert_preferenceRA,
    convert_preferenceRA_to_numeric,
    is_non_negative_float,
    is_valid_integer,
    is_valid_ipv6,
    is_valid_ipv6_prefix,
    is_valid_mac,
    is_valid_MTU,
)
from ptnetinspector.utils.path import get_output_dir, get_tmp_path, set_current_interface
from ptnetinspector.utils.vuln_catalog import load_vuln_catalog, load_vuln_catalog_by_test
from ptnetinspector._version import __version__


logger = logging.getLogger(__name__)
ptjsonlib_object = PtJsonLib()
SCRIPTNAME = "ptnetinspector"
_LOGO_SHOWN = False


def _stringify_error(message) -> str:
    if isinstance(message, list):
        return "\n".join(str(m) for m in message)
    return str(message)


def _is_more_detail_enabled() -> bool:
    """Return True when verbose terminal output is enabled (-vv)."""
    return '-vv' in sys.argv


def _store_error_outputs(message, json_output: bool, interface: str | None = None, more_detail: bool = False) -> None:
    """Persist error outputs: JSON when -j, text otherwise. With more_detail, stores both formats."""
    msg_str = _stringify_error(message)

    # Check if interface is valid (exists in system)
    interface_is_valid = False
    if interface is not None:
        try:
            valid_interfaces = netifaces.interfaces()
            interface_is_valid = interface in valid_interfaces
        except Exception:
            # Interface discovery failed; fall back to generic output directory.
            logger.debug("Interface discovery failed for %s (falling back to base output dir)", interface)
            pass

    # If interface is invalid or None, store in base data directory
    # If valid, store in tmp/interface directory
    if interface_is_valid:
        output_dir = get_tmp_path(interface)
    else:
        output_dir = get_output_dir()

    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / "ptnetinspector-output.json"
    txt_path = output_dir / "ptnetinspector-output.txt"

    if json_output:
        # Write JSON
        try:
            ptjsonlib_object.__init__()
            ptjsonlib_object.set_status("error", msg_str)
            json_content = ptjsonlib_object.get_result_json()
            json_path.write_text(json_content, encoding="utf-8")
        except Exception as ex:
            logger.debug("Failed to write JSON error output at %s: %s", json_path, ex)
            pass
        # If not more_detail, remove old txt file; if more_detail, keep both
        if not more_detail:
            try:
                if txt_path.exists():
                    txt_path.unlink()
            except Exception:
                # Best-effort cleanup of stale text output; safe to ignore failures.
                pass
        else:
            # Write text file as well when more_detail is True
            try:
                txt_path.write_text(msg_str + "\n", encoding="utf-8")
            except Exception as ex:
                logger.debug("Failed to write text error output at %s: %s", txt_path, ex)
                pass
    else:
        # Remove old JSON file if it exists
        try:
            if json_path.exists():
                json_path.unlink()
        except Exception:
            # Best-effort cleanup of stale JSON output; safe to ignore failures.
            pass
        # Write text
        try:
            txt_path.write_text(msg_str + "\n", encoding="utf-8")
        except Exception as ex:
            logger.debug("Failed to write text error output at %s: %s", txt_path, ex)
            pass
# ============================================================================
# SECTION 1: ARGUMENT PARSER CLASS & PARSING FUNCTIONS
# ============================================================================

class CustomArgumentParser(argparse.ArgumentParser):
    """
    Custom ArgumentParser to handle specific error messages.

    Output:
        Error message printed and exits on error.
    """
    def error(self, message: str) -> None:
        error_msgs = [
            "argument -t: expected at least one argument",
            "argument -i: expected one argument",
            "argument -d: expected one argument",
            "argument -da+: expected one argument",
            "argument -prefix: expected one argument",
            "argument -smac: expected one argument",
            "argument -sip: expected one argument",
            "argument -rpref: expected one argument",
            "argument -period: expected one argument",
            "argument -chl: expected one argument",
            "argument -dns: expected at least one argument",
            "argument -mtu: expected one argument"
        ]
        # Check for invalid choice errors
        if "invalid choice:" in message:
            msg = "Invalid choice."
            json_output = '-j' in sys.argv
            more_detail = _is_more_detail_enabled()
            # Extract interface from sys.argv if present
            interface = None
            if '-i' in sys.argv:
                try:
                    i_index = sys.argv.index('-i')
                    if i_index + 1 < len(sys.argv):
                        interface = sys.argv[i_index + 1]
                except (ValueError, IndexError):
                    # Invalid/missing -i argument while constructing error context.
                    pass
            # Show logo for errors unless -j without -vv
            if not json_output or more_detail:
                _print_banner_fitting_width()
            _store_error_outputs(msg, json_output, interface, more_detail)
            # Print to terminal if not json_output OR if more_detail is set
            if not json_output or more_detail:
                ptprinthelper.ptprint(msg, "ERROR")
            _exit_usage_error(msg, json_output)

        for err in error_msgs:
            if err in message:
                msg = "Expected argument after the prefix or the argument is invalid."
                json_output = '-j' in sys.argv
                more_detail = _is_more_detail_enabled()
                # Extract interface from sys.argv if present
                interface = None
                if '-i' in sys.argv:
                    try:
                        i_index = sys.argv.index('-i')
                        if i_index + 1 < len(sys.argv):
                            interface = sys.argv[i_index + 1]
                    except (ValueError, IndexError):
                        # Invalid/missing -i argument while constructing error context.
                        pass
                # Show logo for errors unless -j without -vv
                if not json_output or more_detail:
                    _print_banner_fitting_width()
                _store_error_outputs(msg, json_output, interface, more_detail)
                # Print to terminal if not json_output OR if more_detail is set
                if not json_output or more_detail:
                    ptprinthelper.ptprint(msg, "ERROR")
                _exit_usage_error(msg, json_output)


def _exit_usage_error(msg: str, json_output: bool) -> None:
    """Emit a usage error and exit with the conventional usage status (2).

    ptlibs' end_error() terminates the process itself with os._exit(1), which
    made the same invalid invocation exit 2 in text mode and 1 under -j. Anything
    driving the tool from a script needs one answer, so the payload is written
    here and the exit status is ours.
    """
    if json_output:
        ptjsonlib_object.set_status("error", msg)
        print(ptjsonlib_object.get_result_json())
    sys.exit(2)


def _mac_list(value: str) -> list:
    macs = [mac.strip() for mac in value.split(",") if mac.strip()]
    if not macs or not all(is_valid_mac(mac) for mac in macs):
        raise argparse.ArgumentTypeError(f"invalid MAC address list: {value}")
    hexes = ["".join(ch for ch in mac if ch not in ":-.").lower() for mac in macs]
    return [":".join(digits[i:i + 2] for i in range(0, 12, 2)) for digits in hexes]


def parse_args() -> argparse.Namespace:
    """
    Parse command-line arguments for ptnetinspector.

    Returns:
        argparse.Namespace: Object with parsed arguments.
    """
    parser = CustomArgumentParser(description='start ptnetinspector')
    parser.add_argument("-t", nargs='+', choices=["802.1x", "p", "a", "a+", "NULL"], help="first mandatory argument")
    parser.add_argument("-i", dest="interface", help="second mandatory argument")
    parser.add_argument("-j", action="store_true")
    parser.add_argument("-target", dest="targets", nargs="+", action="append", help="target MAC/IP address(es) for results filtering (space-separated; -target can be repeated)")
    parser.add_argument("-vv", dest="vv", action="store_true", default=False)
    parser.add_argument("-less", action="store_true", default=False)
    parser.add_argument("-nc", action="store_false", default=True)
    parser.add_argument("-4", dest="ipv4", action="store_true", default=False)
    parser.add_argument("-6", dest="ipv6", action="store_true", default=False)
    parser.add_argument("-d", action="store")
    parser.add_argument("-da+", dest="duration_router", action="store")
    parser.add_argument("-prefix", action="store")
    parser.add_argument("-smac", action="store", help="the MAC address of sender (resolved from the interface if skipping).")
    parser.add_argument("-sip", action="store", help="the MAC address of sender (resolved from the interface if skipping).")
    parser.add_argument("-rpref", action="store", help="the preference flag of RA in aggressive mode (High if skipping).")
    parser.add_argument("-period", action="store", help="the sending rate of RA in aggressive mode.")
    parser.add_argument("-chl", action="store", help="the current of RA in aggressive mode.")
    parser.add_argument("-dns", dest="dns", action="store", nargs="+", help="the IPv6 address of DNS server (separated by space if more than 1 address is inserted).")
    parser.add_argument("-mtu", action="store", help="the MTU of RA in aggressive mode.")
    parser.add_argument("-nofwd", action="store_true", default=False)
    parser.add_argument("-rdns", dest="reverse_dns", action="store_true", default=False)
    parser.add_argument("-ts", dest="target_codes", nargs="+", help="filter vulnerabilities by code (space-separated)")
    parser.add_argument("-tmpret", dest="tmp_retention", type=float, default=1800.0, help="temporary file retention in seconds (default: 1800)")
    parser.add_argument("-mac-flood-time", dest="mac_flood_time", type=int, default=45, help="MAC-FLOODING-DOS sustained flood duration in seconds (default: 45)")
    parser.add_argument("-portsec-max", dest="portsec_max", type=int, default=1, help="PORT-SECURITY: number of MAC addresses allowed on the port before it is vulnerable (default: 1, max 64)")
    parser.add_argument("-fhrp-password", dest="fhrp_password", choices=["hide", "show"], default="hide", help="FHRP: print the captured plaintext password (default: hide)")
    parser.add_argument("-wol-mac", dest="wol_macs", type=_mac_list, default=None, help="WOL-PROBE: MAC address(es) to wake, comma-separated (default: targets of magic packets heard on the port)")
    parser.add_argument("-dtag-outer", dest="dtag_outer", type=int, default=1, help="4/6-DOUBLE-TAGGING: outer tag VLAN of the double-tagged frame (default: 1, the native VLAN)")
    parser.add_argument("-dtag-vlan", dest="dtag_vlan", type=int, default=None, help="4/6-DOUBLE-TAGGING: single inner VLAN to target instead of sweeping (default: sweep 2-40)")
    parser.add_argument("-dtag-target", dest="dtag_target", type=str, default=None, help="4/6-DOUBLE-TAGGING: exact target address inside the inner VLAN (use with -dtag-vlan)")

    # Print help message if no arguments provided or "-h" is used
    if len(sys.argv) == 1 or "-h" in sys.argv:
        # help_print prints the fixed-width banner itself; swap in the
        # width-aware version for the duration so it does not wrap on a narrow
        # terminal, then restore the library function.
        _original_banner = ptprinthelper.print_banner
        ptprinthelper.print_banner = lambda *a, **k: _print_banner_fitting_width(_original_banner)
        try:
            ptprinthelper.help_print(get_help(), SCRIPTNAME, __version__)
        finally:
            ptprinthelper.print_banner = _original_banner
        sys.exit(0)

    args, unknown_args = parser.parse_known_args()

    if unknown_args:
        msg = "Unexpected arguments found."
        verbose_output = args.vv
        # Show logo for errors unless -j without -vv
        if not args.j or verbose_output:
            _print_banner_fitting_width()
        _store_error_outputs(msg, args.j, args.interface, verbose_output)
        if not args.j or verbose_output:
            ptprinthelper.ptprint(msg, "ERROR")
        _exit_usage_error(msg, args.j)

    return args


# ============================================================================
# SECTION 2: HELP & DOCUMENTATION FUNCTIONS
# ============================================================================

def _print_banner_fitting_width(banner=None) -> None:
    """Print the banner, or a compact title when it will not fit.

    The shared ASCII banner is 64 columns wide; on a narrower terminal it
    wraps into unreadable fragments. Every place that shows the banner goes
    through here so the fallback is consistent. `banner` lets a caller pass the
    real print_banner explicitly, which the help path needs because it swaps
    the module function out.
    """
    if Non_json._terminal_width() >= 64:
        (banner or ptprinthelper.print_banner)(SCRIPTNAME, __version__)
    else:
        ptprinthelper.ptprint(f"{SCRIPTNAME} v{__version__}", "TEXT", condition=True)
        ptprinthelper.ptprint("https://www.penterep.com", condition=True)
        ptprinthelper.ptprint("", condition=True)


def display_logo(json_output: bool = False, more_detail: bool = False) -> None:
    """
    Display the Penterep Tools logo/banner.

    Args:
        json_output: Whether JSON output mode is enabled (-j flag)
        more_detail: Whether verbose mode is enabled (-vv flag)

    The logo is displayed unless -j is used without -vv.
    """
    global _LOGO_SHOWN
    if _LOGO_SHOWN:
        return
    if not json_output or more_detail:
        _print_banner_fitting_width()
        _LOGO_SHOWN = True


def get_help() -> list:
    """
    Returns help information for the script.

    output: list of help sections and examples.
    description: Provides usage, options, and examples for ptnetinspector.
    """
    return [
        {"description": [
            "Network reconnaissance scanner for local IPv6 and IPv4 networks",
            "Reports each device's MAC, vendor, role, addresses and the ports it",
            "was passively seen using (observation of traffic, not a port scan)"
        ]},
        {"usage": ["ptnetinspector -t <mode> -i <interface> [options]"]},
        {"options": [
            ["-ts", "Filter vulnerabilities by Test code (space-separated, e.g., -ts 4-MDNS 6-LLMNR)"],
            ["", "   Layer 2 and switching"],
            ["", "      TRUNK                 Port receives 802.1Q tagged frames (trunk port)"],
            ["", "      DTP                   Port negotiates trunking with DTP (switch spoofing)"],
            ["", "      DTP-PROBE             Port switches to trunk after a DTP desirable frame (active)"],
            ["", "      MAC-FLOODING          Switch does not limit learned source MACs, port security missing (active)"],
            ["", "      MAC-FLOODING-DOS      Switch stops forwarding under sustained MAC flooding, denial of service (active, destructive)"],
            ["", "      4-SNOOPING            IPv4 multicast delivered to ports that did not join (IGMP snooping)"],
            ["", "      6-SNOOPING            IPv6 multicast delivered to ports that did not join (MLD snooping)"],
            ["", "      4-MCAST-GROUPS        Sensitive IPv4 multicast groups (IPTV, audio, industrial, PTP) readable from the port"],
            ["", "      6-MCAST-GROUPS        Sensitive IPv6 multicast groups readable from the port"],
            ["", "      4-MCAST-GROUPS-PROBE  Subscribe to a sensitive IPv4 multicast group and read its traffic (active)"],
            ["", "      6-MCAST-GROUPS-PROBE  Subscribe to a sensitive IPv6 multicast group and read its traffic (active)"],
            ["", "      4-ISOLATION           IPv4 hosts in the same VLAN reachable directly at layer 2 (no port isolation)"],
            ["", "      6-ISOLATION           IPv6 hosts in the same VLAN reachable directly at layer 2 (no port isolation)"],
            ["", "      ARP-SCAN              Identify IPv4 hosts in the subnet with an ARP sweep (active)"],
            ["", "      VOICE-VLAN            Voice VLAN advertised to the port (CDP, LLDP-MED) or IP telephony in the data VLAN"],
            ["", "      VOICE-VLAN-PROBE      Voice VLAN disclosed to a device claiming to be an IP phone (active)"],
            ["", "      FHRP                  HSRP, VRRP or GLBP heard without authentication (gateway takeover possible)"],
            ["", "      FHRP-PROBE            Gateway takeover via an unauthenticated higher-priority FHRP hello (active)"],
            ["", "      WOL                   Wake-on-LAN magic packets reach the port"],
            ["", "      WOL-PROBE             Wake a device with an unauthenticated magic packet (active)"],
            ["", "      EAP-METHODS           802.1X authenticator offers weak EAP methods (EAP-MD5, LEAP) (active)"],
            ["", "      PORT-SECURITY         Switch does not limit the number of MAC addresses on the port (active)"],
            ["", "      4-IP-SOURCE-GUARD     Switch forwards packets with a spoofed source IPv4 address (active)"],
            ["", "      6-IP-SOURCE-GUARD     Switch forwards packets with a spoofed source IPv6 address (active)"],
            ["", "      4-TCP-HANDSHAKE       Complete an IPv4 TCP handshake while impersonating a neighbor's IP and MAC (active)"],
            ["", "      6-TCP-HANDSHAKE       Complete an IPv6 TCP handshake while impersonating a neighbor's IP and MAC (active)"],
            ["", "      4-DOUBLE-TAGGING      Reach another VLAN over IPv4 with a double-tagged 802.1Q frame (active)"],
            ["", "      6-DOUBLE-TAGGING      Reach another VLAN over IPv6 with a double-tagged 802.1Q frame (active)"],
            ["", "      802-1X                Network does not have 802.1x deployed"],
            ["", "   Passive reconnaissance"],
            ["", "      4-INVENTORY           IPv4 devices and ports revealed by passive observation"],
            ["", "      6-INVENTORY           IPv6 devices and ports revealed by passive observation"],
            ["", "      LOCAL                 Local information of the tester's host, DHCP servers on public addresses"],
            ["", "      4-DHCP                Settings handed out by DHCP servers, boot, proxy or vendor options (active)"],
            ["", "      6-DHCP                Settings handed out by DHCPv6 servers, boot or vendor options (active)"],
            ["", "      6-PREDICT-GLOBIP      Device uses predictable IPv6 global address"],
            ["", "      6-PREDICT-LINKLOCALIP Device uses predictable IPv6 link-local address"],
            ["", "   Name and service discovery"],
            ["", "      4-MDNS                Delivery of IPv4 mDNS queries"],
            ["", "      6-MDNS                Delivery of IPv6 mDNS queries"],
            ["", "      4-LLMNR               Delivery of IPv4 LLMNR queries"],
            ["", "      6-LLMNR               Delivery of IPv6 LLMNR queries"],
            ["", "      4-DNSSD               Device discovery with IPv4 DNS Service Discovery"],
            ["", "      6-DNSSD               Device discovery with IPv6 DNS Service Discovery"],
            ["", "      4-WS                  Device discovery with IPv4 WS-Discovery"],
            ["", "      6-WS                  Device discovery with IPv6 WS-Discovery"],
            ["", "   ICMP and ICMPv6"],
            ["", "      4-BRCASTECHO          Delivery of broadcast ICMP Echo Request"],
            ["", "      4-MULTIECHO           Delivery of multicast ICMP Echo Request"],
            ["", "      6-MULTIECHO           Delivery of multicast ICMPv6 Echo Request"],
            ["", "      4-INVPACKET           Delivery of invalid ICMP packets"],
            ["", "      6-INVPACKET           Delivery of invalid ICMPv6 packets"],
            ["", "      6-INVECHODO           Delivery of ICMPv6 Echo Request with invalid Destination Options"],
            ["", "      6-INVECHOHBH          Delivery of ICMPv6 Echo Request with invalid Hop-by-Hop Options"],
            ["", "      6-INVEMPTYDO          Delivery of empty packets with invalid Destination Options"],
            ["", "      6-INVEMPTYHBH         Delivery of empty packets with invalid Hop-by-Hop Options"],
            ["", "      6-OUTRANGE            Delivery of ICMPv6 from sources outside the local network range"],
            ["", "      4-ICMPREDIR           Network does not block ICMP Redirect messages"],
            ["", "   Multicast listener discovery"],
            ["", "      6-MLDV1               Delivery of illegitimate MLDv1 queries"],
            ["", "      6-MLDV2               Delivery of illegitimate MLDv2 queries"],
            ["", "   Router advertisement"],
            ["", "      6-FAKERA              Network does not have RA guard configured (requires -prefix and -dns)"],
            ["-t", "Type of scan (mandatory, multiple choices allowed):"],
            ["", "   802.1x    Test for 802.1x protocol"],
            ["", "   p         Passive mode - sniff incoming packets"],
            ["", "   a         Active mode - test vulnerabilities with various packets"],
            ["", "   a+        Aggressive mode - perform tests as fake router"],
            ["", "   NULL      No scan, only evaluate already-available data (used by LOCAL)"],
            ["-i", "Interface (mandatory)"],
            ["-j", "Output in JSON format"],
            ["-target", "Target MAC/IP address(es) for filtering (space-separated; MAC => device + all IPs, IP => only that address)"],
            ["-vv", "Show full details of network scan plus DEBUG diagnostics"],
            ["-less", "Show minimum details of network scan"],
            ["-nc", "Do not probe found addresses for reachability (reports all observed addresses)"],
            ["-rdns", "Reverse-resolve discovered addresses (PTR) against the DNS servers found on the link"],
            ["", "   sends unicast DNS off-link, so it is off by default"],
            ["-4", "Only IPv4 traffic (cannot be used alone for a+ mode)"],
            ["-6", "Only IPv6 traffic"],
            ["", "   default: IPv6 only; add -4 to also scan IPv4"],
            ["-tmpret", "Temporary file retention in seconds (default: 1800; set small for dev reset)"],
            ["-mac-flood-time", "Duration of the MAC-FLOODING-DOS sustained flood in seconds (default: 45)"],
            ["-portsec-max", "PORT-SECURITY: number of MAC addresses allowed on the port before it is vulnerable (default: 1, max 64)"],
            ["-fhrp-password", "FHRP: print the captured plaintext password (hide|show, default: hide)"],
            ["-wol-mac", "WOL-PROBE: MAC address(es) to wake, comma-separated (default: targets of magic packets heard)"],
            ["-dtag-outer", "4/6-DOUBLE-TAGGING: outer tag VLAN of the double-tagged frame (default: 1)"],
            ["-dtag-vlan", "4/6-DOUBLE-TAGGING: single inner VLAN to target instead of sweeping (default: sweep 2-40)"],
            ["-dtag-target", "4/6-DOUBLE-TAGGING: exact target address inside the inner VLAN (use with -dtag-vlan)"],
            ["-h", "Show this help message and exit"]
        ]},
        {"passive scan options (mode p)": [
            ["-d       <seconds>     ", "Duration of passive scan (float allowed, default: 30)"]
        ]},
        {"active scan options (mode a)": [
            ["-smac    <mac_address> ", "Source MAC address (default: from interface)"]
        ]},
        {"aggressive scan options (mode a+)": [
            ["-da+     <seconds>     ", "Duration of aggressive scan (float allowed, default: 30)"],
            ["-prefix  <ipv6/prefix> ", "IPv6 prefix to advertise (default: fe80::/64)"],
            ["-smac    <mac_address> ", "Source MAC address (default: from interface)"],
            ["-sip     <ipv6>        ", "Source IPv6 address (default: link-local from interface)"],
            ["-rpref   <preference>  ", "Router preference: Reserved/Low/Medium/High (default: High)"],
            ["-period  <seconds>     ", "RA sending rate (float allowed, default: duration/10)"],
            ["-chl     <hop_limit>   ", "Current hop limit in RA message (default: 0)"],
            ["-mtu     <mtu>         ", "MTU to broadcast on the link"],
            ["-dns     <ipv6> ...    ", "DNS server IPv6 address(es), space-separated if multiple"],
            ["-nofwd                 ", "Do not forward packets (disable MiTM)"]
        ]},
        {"examples": [
            ["802.1x mode:"],
            ["   Send EAPOL-Start and wait for responses"],
            ["      ptnetinspector -t 802.1x -i eth0 -j"],
            ["      ptnetinspector -t 802.1x -i eth0 -less -j"],
            [""],
            ["Passive mode:"],
            ["   Deactivate outgoing traffic and sniff incoming packets"],
            ["      ptnetinspector -t p -i eth0 -less"],
            ["      ptnetinspector -t p -i eth0 -d 60 -j"],
            [""],
            ["Active mode:"],
            ["   Test vulnerabilities such as IPv4/IPv6, MLD/IGMP, ICMPv6/ICMP, LLMNR, mDNS, DHCPv6/DHCP, WS-Discovery"],
            ["      ptnetinspector -t a -i eth0 -vv"],
            ["      ptnetinspector -t a -i eth0 -less -j"],
            [""],
            ["Aggressive mode:"],
            ["   Perform active tests plus fake router attacks"],
            ["      ptnetinspector -t a+ -i eth0 -j -da+ 35 -prefix 2001::/64 -smac 00:01:02:03:04:05 -sip fe80::1 -period 5"],
            ["      ptnetinspector -t a+ -i eth0 -less -j -prefix 2001:a:b:1::/64"],
            [""],
            ["Combined modes:"],
            ["   Run multiple scan modes in sequence"],
            ["      ptnetinspector -t 802.1x a a+ -i eth0 -vv"],
            [""],
            ["Test code filtering (-ts):"],
            ["   Run only specific tests by Test code (auto-infers mode and IP version)"],
            ["      ptnetinspector -ts 4-MDNS 6-LLMNR -i eth0 -j"],
            ["      ptnetinspector -ts 6-MLDV1 -i eth0"],
            ["      ptnetinspector -ts 6-OUTRANGE -i eth0"],
            ["      ptnetinspector -ts 6-FAKERA -i eth0 -prefix 2000:6675:7272:7900::/64 -dns 2001:4860:4860::8888 (FAKERA requires prefix and DNS)"],
            ["      ptnetinspector -ts TRUNK -i eth0"],
            ["      ptnetinspector -ts 4-INVENTORY -i eth0"],
            ["      ptnetinspector -ts 6-INVENTORY -i eth0"],
            ["      ptnetinspector -ts LOCAL -i eth0"],
            ["      ptnetinspector -ts 4-SNOOPING -i eth0"],
            ["      ptnetinspector -ts 6-SNOOPING -i eth0"],
            ["      ptnetinspector -ts 4-MCAST-GROUPS -i eth0"],
            ["      ptnetinspector -ts 6-MCAST-GROUPS -i eth0"],
            ["      ptnetinspector -ts 4-MCAST-GROUPS-PROBE -i eth0"],
            ["      ptnetinspector -ts 6-MCAST-GROUPS-PROBE -i eth0"],
            ["      ptnetinspector -ts 4-ISOLATION -i eth0"],
            ["      ptnetinspector -ts 6-ISOLATION -i eth0"],
            ["      ptnetinspector -ts ARP-SCAN -i eth0"],
            ["      ptnetinspector -ts VOICE-VLAN -i eth0"],
            ["      ptnetinspector -ts VOICE-VLAN-PROBE -i eth0"],
            ["      ptnetinspector -ts FHRP -i eth0"],
            ["      ptnetinspector -ts FHRP-PROBE -i eth0"],
            ["      ptnetinspector -ts 4-DHCP -i eth0"],
            ["      ptnetinspector -ts 6-DHCP -i eth0"],
            ["      ptnetinspector -ts WOL -i eth0"],
            ["      ptnetinspector -ts WOL-PROBE -i eth0 -wol-mac 00:11:22:33:44:55"],
            ["      ptnetinspector -ts EAP-METHODS -i eth0"],
            ["      ptnetinspector -ts PORT-SECURITY -i eth0"],
            ["      ptnetinspector -ts 4-IP-SOURCE-GUARD -i eth0"],
            ["      ptnetinspector -ts 6-IP-SOURCE-GUARD -i eth0"],
            ["      ptnetinspector -ts 4-TCP-HANDSHAKE -i eth0"],
            ["      ptnetinspector -ts 6-TCP-HANDSHAKE -i eth0"],
            ["      ptnetinspector -ts 4-DOUBLE-TAGGING -i eth0"],
            ["      ptnetinspector -ts 6-DOUBLE-TAGGING -i eth0"],
        ]}
    ]


# ============================================================================
# SECTION 3: OUTPUT CONTROL FUNCTIONS
# ============================================================================

# Global variable to store original stdout
_original_stdout = None


def blockPrint() -> None:
    """
    Disables printing to stdout.

    output: None
    description: Redirects sys.stdout to os.devnull to suppress output.
    """
    global _original_stdout
    _original_stdout = sys.stdout
    sys.stdout = open(os.devnull, 'w')


def enablePrint() -> None:
    """
    Restores printing to stdout.

    output: None
    description: Restores sys.stdout to its previously saved value.
    """
    global _original_stdout
    if _original_stdout is not None:
        # Close the devnull file handle
        if sys.stdout != _original_stdout:
            sys.stdout.close()
        sys.stdout = _original_stdout
        _original_stdout = None


# ============================================================================
# SECTION 4: PARAMETER VALIDATION FUNCTIONS
# ============================================================================

def _validate_mandatory_args(type, interface, json_output, more_detail, target_codes=None) -> None:
    """Validate mandatory arguments (type and interface)."""
    # When -ts is provided, allow omitting -t (type) and infer later
    missing_type = (not type) and (not target_codes)
    if missing_type or not interface:
        # Show logo for errors unless -j without -vv
        display_logo(json_output, more_detail)
        if not json_output or more_detail:
            ptprinthelper.ptprint("Missing compulsory parameters (type, interface).", "ERROR")
        _store_error_outputs("Missing compulsory parameters (type, interface).", json_output, None, more_detail)
        if json_output:
            print(ptjsonlib_object.end_error("Missing compulsory parameters (type, interface).", ptjsonlib_object))
        sys.exit(1)


def _validate_type_combination(type, json_output, more_detail) -> None:
    """Validate scan type combinations."""
    # Allow missing type when it will be inferred from -ts later
    if not type:
        return
    if len(type) == 2:
        if "p" in type and "a" in type:
            # Show logo for errors unless -j without -vv
            display_logo(json_output, more_detail)
            if not json_output or more_detail:
                ptprinthelper.ptprint("Passive mode is also a part of active mode.", "ERROR")
            _store_error_outputs("Passive mode is also a part of active mode.", json_output, None, more_detail)
            if json_output:
                print(ptjsonlib_object.end_error("Passive mode is also a part of active mode.", ptjsonlib_object))
            sys.exit(1)
        if "p" in type and "a+" in type:
            # Show logo for errors unless -j without -vv
            display_logo(json_output, more_detail)
            if not json_output or more_detail:
                ptprinthelper.ptprint("Passive mode is also a part of aggressive mode.", "ERROR")
            _store_error_outputs("Passive mode is also a part of aggressive mode.", json_output, None, more_detail)
            if json_output:
                print(ptjsonlib_object.end_error("Passive mode is also a part of aggressive mode.", ptjsonlib_object))
            sys.exit(1)
        if type[0] == type[1]:
            # Show logo for errors unless -j without -vv
            display_logo(json_output, more_detail)
            if not json_output or more_detail:
                ptprinthelper.ptprint("Duplicated choices.", "ERROR")
            _store_error_outputs("Duplicated choices.", json_output, None, more_detail)
            if json_output:
                print(ptjsonlib_object.end_error("Duplicated choices.", ptjsonlib_object))
            sys.exit(1)

    if len(type) >= 3:
        if "802.1x" in type and "a" in type and "a+" in type and len(type) == 3:
            pass
        else:
            # Show logo for errors unless -j without -vv
            display_logo(json_output, more_detail)
            if not json_output or more_detail:
                ptprinthelper.ptprint("Invalid choice.", "ERROR")
            _store_error_outputs("Invalid choice.", json_output, None, more_detail)
            if json_output:
                print(ptjsonlib_object.end_error("Invalid choice.", ptjsonlib_object))
            sys.exit(1)


def _validate_interface(interface, json_output, more_detail) -> None:
    """Validate network interface exists."""
    if interface is not None:
        valid_interface = netifaces.interfaces()
        if interface not in valid_interface:
            err = f"Invalid inserted interface: {interface}."
            # Show logo for errors unless -j without -vv
            display_logo(json_output, more_detail)
            if not json_output or more_detail:
                ptprinthelper.ptprint(err, "ERROR")
            _store_error_outputs(err, json_output, None, more_detail)
            if json_output:
                print(ptjsonlib_object.end_error(err, ptjsonlib_object))
            sys.exit(1)


def _validate_detail_flags(more_detail, less_detail, json_output) -> None:
    """Validate detail display flags."""
    if more_detail and less_detail:
        err = "Showing full detail and less detail can not be set at the same time."
        # Show logo for errors unless -j without -vv
        display_logo(json_output, more_detail)
        if not json_output or more_detail:
            ptprinthelper.ptprint(err, "ERROR")
        _store_error_outputs(err, json_output, None, more_detail)
        if json_output:
            print(ptjsonlib_object.end_error(err, ptjsonlib_object))
        sys.exit(1)


def _normalize_target_codes(target_codes: list[str] | None) -> list[str] | None:
    """Normalize user-provided Test codes to uppercase and de-duplicate."""
    if not target_codes:
        return None
    cleaned: list[str] = []
    for code in target_codes:
        code_clean = code.strip().upper()
        if code_clean:
            cleaned.append(code_clean)
    if not cleaned:
        return None
    # Preserve order while removing duplicates
    seen = set()
    unique_codes = []
    for code in cleaned:
        if code not in seen:
            seen.add(code)
            unique_codes.append(code)
    return unique_codes


def _validate_target_codes(target_codes, scan_types, ip_mode, ipv4, ipv6, list_error, list_warning):
    """Validate target Test codes and infer appropriate Mode/IPver if not explicitly provided.

    Returns:
        - tuple of (validated_test_codes, inferred_scan_types, inferred_ip_mode, auto_filled_params)
        - or None if validation fails
    """
    normalized = _normalize_target_codes(target_codes)
    if normalized is None:
        return None

    try:
        test_catalog = load_vuln_catalog_by_test()
    except FileNotFoundError:
        list_error.append("Vulnerability catalog not found; unable to apply -ts filter.")
        return None
    except Exception:
        list_error.append("Unable to load vulnerability catalog; unable to apply -ts filter.")
        return None

    # Check unknown test codes and suggest closest matches
    missing = []
    for test_code in normalized:
        if test_code not in test_catalog:
            suggestions = difflib.get_close_matches(test_code, test_catalog.keys(), n=3, cutoff=0.55)
            suggestion_text = f". Nearest correct option(s): {', '.join(suggestions)}" if suggestions else ""
            missing.append(f"{test_code}{suggestion_text}")
    if missing:
        list_error.append(f"Unknown target Test code(s): {', '.join(missing)}.")
        return None

    # Collect all vulnerability codes associated with selected Test codes
    associated_vulns: dict[str, dict[str, str]] = {}
    for test_code in normalized:
        for entry in test_catalog[test_code]:
            code = entry["Code"]
            if code not in associated_vulns:
                associated_vulns[code] = entry

    # Infer Mode and IPver based on test codes if not explicitly provided by user
    inferred_scan_types = scan_types if scan_types else None
    inferred_ip_mode = IPMode(ip_mode.ipv4, ip_mode.ipv6) if (ip_mode.ipv4 or ip_mode.ipv6) else None
    auto_filled_params = {}

    # If user didn't specify scan types, infer from Test codes using custom rules
    if not inferred_scan_types:
        # Gather modes per entry to check exclusivity and compose a combined scan plan
        modes_per_entry: list[list[str]] = []
        for entry in associated_vulns.values():
            mode_field = entry.get("Mode", "")
            modes = [m.strip() for m in mode_field.split(',') if m.strip()]
            if modes:
                modes_per_entry.append(modes)

        if not modes_per_entry:
            list_error.append("Cannot infer scan mode from Test code(s). Please specify -t explicitly.")
            return None

        has_eap = False
        has_null = False
        passive_only = False
        passive_possible = False
        active_only = False
        active_possible = False
        aggressive_only = False
        aggressive_possible = False

        for modes in modes_per_entry:
            if modes == ["802.1x"]:
                has_eap = True
            if modes == ["NULL"]:
                has_null = True
            if modes == ["p"]:
                passive_only = True
            if "p" in modes:
                passive_possible = True
            if modes == ["a"]:
                active_only = True
            if "a" in modes:
                active_possible = True
            if modes == ["a+"]:
                aggressive_only = True
            if "a+" in modes:
                aggressive_possible = True

        inferred_scan_types = []

        if has_eap:
            inferred_scan_types.append("802.1x")

        if has_null:
            inferred_scan_types.append("NULL")

        # Choose the SINGLE most appropriate mode based on what tests require:
        # Strategy: Prefer the less intrusive mode that can satisfy all selected tests
        # 1. If ANY test requires ONLY aggressive mode → use a+
        # 2. Else if ANY test requires ONLY active mode → use a
        # 3. Else if ANY test requires ONLY passive mode → use p
        # 4. Else (all tests support multiple modes) → prefer active (less intrusive than a+)

        if aggressive_only:
            # At least one test requires aggressive mode exclusively
            inferred_scan_types.append("a+")
        elif active_only:
            # At least one test requires active mode exclusively (and none require a+ only)
            inferred_scan_types.append("a")
        elif passive_only:
            # At least one test requires passive mode exclusively (and none require a/a+ only)
            inferred_scan_types.append("p")
        elif active_possible:
            # All tests support active mode among other options - choose active (less intrusive than a+)
            inferred_scan_types.append("a")
        elif passive_possible:
            # All tests support passive mode but not active
            inferred_scan_types.append("p")
        elif aggressive_possible:
            # All tests support only aggressive mode
            inferred_scan_types.append("a+")

        if not inferred_scan_types:
            list_error.append("Cannot infer scan mode from Test code(s). Please specify -t explicitly.")
            return None

    # If user didn't specify IP version, infer from test codes
    # Check if user explicitly specified -4 or -6 (not just using defaults)
    user_specified_ipver = ipv4 or ipv6

    if not user_specified_ipver:
        # User didn't specify IP version, so infer from test codes
        allowed_ipvers = set()
        for entry in associated_vulns.values():
            ipver = entry.get("IPver", "").strip()
            if ipver:
                allowed_ipvers.add(ipver)

        # Enable only the IP versions that appear in the selected test codes
        ipv4_enabled = "4" in allowed_ipvers
        ipv6_enabled = "6" in allowed_ipvers

        inferred_ip_mode = IPMode(ipv4_enabled, ipv6_enabled)
    else:
        # User explicitly specified IP version(s), use that
        inferred_ip_mode = ip_mode

    # Validate that at least one vulnerability matches the inferred mode/ipver
    valid_codes = set()
    for code, entry in associated_vulns.items():
        mode_field = entry.get("Mode", "")
        ipver_field = entry.get("IPver", "").strip()

        # Check mode compatibility
        if inferred_scan_types:
            mode_match = False
            if mode_field:
                modes = [m.strip() for m in mode_field.split(',') if m.strip()]
                mode_match = any(m in modes for m in inferred_scan_types)
            if not mode_match:
                continue

        # Check IP version compatibility
        ipver_match = True
        if ipver_field == "4" and not inferred_ip_mode.ipv4:
            ipver_match = False
        elif ipver_field == "6" and not inferred_ip_mode.ipv6:
            ipver_match = False

        if ipver_match:
            valid_codes.add(code)

    if not valid_codes:
        list_error.append(
            f"No vulnerabilities match the inferred scan mode(s) {inferred_scan_types} and/or IP version(s). "
            f"Consider specifying -t and/or -4/-6 explicitly."
        )
        return None

    return (normalized, inferred_scan_types, inferred_ip_mode, auto_filled_params)


def _require_fakera_params(validated_target_codes, prefix, dns, list_error) -> None:
    """Ensure FAKERA-related tests have required RA parameters."""
    if not validated_target_codes:
        return
    if not any("FAKERA" in code for code in validated_target_codes):
        return

    if prefix is None or not is_valid_ipv6_prefix(prefix):
        list_error.append("Test code FAKERA requires -prefix with a valid IPv6 prefix.")

    if not dns:
        list_error.append("Test code FAKERA requires -dns with at least one IPv6 address.")
    else:
        invalid_dns = [addr for addr in dns if not is_valid_ipv6(addr)]
        if invalid_dns:
            list_error.append(
                f"Test code FAKERA requires IPv6 DNS address(es); invalid: {', '.join(invalid_dns)}."
            )


def _validate_passive_mode(duration_passive, duration_aggressive, prefix, smac, sip, rpref, period, chl, mtu, dns, nofwd, list_error, list_warning) -> float:
    """Validate and process passive mode parameters."""
    if duration_passive is None:
        duration_passive = 30
        war = f"Missing passive duration, so the default value is chosen: {duration_passive} s"
        list_warning.append(war)
    if duration_passive is not None and not is_non_negative_float(duration_passive):
        err = "Invalid passive duration."
        list_error.append(err)
    else:
        duration_passive = float(duration_passive)

    for param, msg in [
        (duration_aggressive, "Aggressive duration is not applied in this mode."),
        (prefix, "Network prefix is not applied in this mode."),
        (smac, "Source MAC is not applied in this mode."),
        (sip, "Source IP is not applied in this mode."),
        (rpref, "Preference flag in RA is not applied in this mode."),
        (period, "Period (RA sending rate) is not applied in this mode."),
        (chl, "Current hop limit is not applied in this mode."),
        (mtu, "MTU is not applied in this mode."),
        (dns, "DNS address is not applied in this mode."),
    ]:
        if param is not None:
            list_error.append(msg)
    if nofwd:
        list_error.append("No forwarding is not applied in this mode.")

    return duration_passive


def _validate_802_1x_mode(duration_passive, duration_aggressive, prefix, smac, sip, rpref, period, chl, mtu, dns, nofwd, list_error) -> None:
    """Validate and process 802.1x mode parameters."""
    for param, msg in [
        (duration_passive, "Passive duration is not applied in this mode."),
        (duration_aggressive, "Aggressive duration is not applied in this mode."),
        (prefix, "Network prefix is not applied in this mode."),
        (smac, "Source MAC is not applied in this mode."),
        (sip, "Source IP is not applied in this mode."),
        (rpref, "Preference flag in RA is not applied in this mode."),
        (period, "Period (RA sending rate) is not applied in this mode."),
        (chl, "Current hop limit is not applied in this mode."),
        (mtu, "MTU is not applied in this mode."),
        (dns, "DNS address is not applied in this mode."),
    ]:
        if param is not None:
            list_error.append(msg)
    if nofwd:
        list_error.append("No forwarding is not applied in this mode.")


def _validate_active_mode(interface, ip_mode, duration_passive, duration_aggressive, prefix, sip, rpref, period, chl, mtu, dns, smac, nofwd, list_error, list_warning) -> tuple:
    """Validate and process active mode parameters.

    Returns:
        tuple: (smac, ip_mode). The IP mode is reconciled against the interface
        earlier, by _reconcile_ip_mode, for every scan type.
    """
    for param, msg in [
        (duration_passive, "Passive duration is not applied in this mode."),
        (duration_aggressive, "Aggressive duration is not applied in this mode."),
        (prefix, "Network prefix is not applied in this mode."),
        (sip, "Source IP is not applied in this mode."),
        (rpref, "Preference flag in RA is not applied in this mode."),
        (period, "Period (RA sending rate) is not applied in this mode."),
        (chl, "Current hop limit is not applied in this mode."),
        (mtu, "MTU is not applied in this mode."),
        (dns, "DNS address is not applied in this mode."),
    ]:
        if param is not None:
            list_error.append(msg)
    if nofwd:
        list_error.append("No forwarding is not applied in this mode.")

    # MAC address for active mode
    if smac is None:
        smac = get_if_hwaddr(interface)
        war = f"Missing source MAC, so scanner's MAC is resolved from interface: {smac}"
        list_warning.append(war)
    elif smac is not None and not is_valid_mac(smac):
        err = "Invalid inserted MAC address."
        list_error.append(err)

    return smac, ip_mode


def _is_ip_less_selection(test_codes) -> bool:
    """True when every selected Test code has no IP version (TRUNK, LOCAL, 802-1X),
    so the interface does not need an address to run them."""
    if not test_codes:
        return False
    try:
        test_catalog = load_vuln_catalog_by_test()
    except Exception:
        return False
    return all(
        not entry.get("IPver") for code in test_codes for entry in test_catalog.get(code, [])
    )


def _reconcile_ip_mode(interface, ip_mode, ipver_explicit, list_error, list_warning) -> IPMode:
    """Drop or swap a family the interface cannot carry.

    A family the user asked for explicitly with -4/-6 must be present, and its
    absence is an error. A family enabled only by the default is adjusted with a
    warning instead, so a single-stack interface still scans the family it has.

    This runs for every scan type. It used to sit inside the active-mode
    validation, which was survivable while the default was dual-stack - one of
    the two families was always present - but the default is IPv6 only, so a
    passive scan on an IPv4-only interface would otherwise capture a family that
    is not there and say nothing about it.
    """
    interface_obj = Interface(interface)
    has_ipv4 = bool(interface_obj.get_interface_ipv4_ips())
    has_ipv6 = bool(interface_obj.get_interface_ipv6_ips())

    # Each branch enables the family the interface does have rather than only
    # clearing the one it does not, so no combination can end with both off.
    if ip_mode.ipv4 and not has_ipv4:
        if ipver_explicit or not has_ipv6:
            list_error.append(f"No available IPv4 address on the interface: {interface}.")
        else:
            ip_mode = IPMode(False, True)
            list_warning.append(
                f"No IPv4 address on interface {interface}, so IPv6 is scanned instead")

    if ip_mode.ipv6 and not has_ipv6:
        if ipver_explicit or not has_ipv4:
            list_error.append(f"No available IPv6 address on the interface: {interface}.")
        else:
            ip_mode = IPMode(True, False)
            list_warning.append(
                f"No IPv6 address on interface {interface}, so IPv4 is scanned instead")

    return ip_mode


def _validate_aggressive_mode(interface, ip_mode, duration_passive, duration_aggressive, prefix, smac, sip, rpref, period, chl, mtu, dns, nofwd, list_error, list_warning) -> tuple:
    """Validate and process aggressive mode parameters."""
    if not ip_mode.ipv6:
        err = "IPv6 mode is required for aggressive mode."
        list_error.append(err)
    if duration_passive is not None:
        list_error.append("Passive duration is not applied in this mode.")

    # Duration
    if duration_aggressive is None:
        duration_aggressive = 30
        war = f"Missing aggressive duration, so the default value is chosen: {duration_aggressive} s"
        list_warning.append(war)
    if duration_aggressive is not None and not is_non_negative_float(duration_aggressive):
        err = "Invalid aggressive duration."
        list_error.append(err)
    else:
        duration_aggressive = float(duration_aggressive)

    # Prefix
    if not is_valid_ipv6_prefix(prefix):
        if prefix is None:
            war = "Missing prefix, so the prefix is set to: fe80::/64"
            list_warning.append(war)
            prefix_len = 64
            network = "fe80::"
        else:
            err = "Invalid inserted network prefix."
            list_error.append(err)
            prefix_len = None
            network = None
    else:
        prefix_len = IPNetwork(prefix).prefixlen
        network = str(IPNetwork(prefix).network)

    # MAC address
    if smac is None:
        smac = get_if_hwaddr(interface)
        war = f"Missing source MAC, so scanner's MAC is resolved from interface: {smac}"
        list_warning.append(war)
    elif smac is not None and not is_valid_mac(smac):
        err = "Invalid inserted MAC address."
        list_error.append(err)

    # IPv6 address
    if sip is not None and not is_valid_ipv6(sip):
        if Interface(interface).check_available_ipv6():
            err = "Invalid inserted IPv6 address."
            list_error.append(err)
        else:
            err = f"No available IP on the interface: {interface}."
            list_error.append(err)
    if sip is None:
        if Interface(interface).check_available_ipv6():
            sip_list = Interface(interface).get_interface_link_local_list()
            sip_list_new = []
            for s in sip_list:
                sip_list_new.append(s.split('%', 1)[0])
            war = f"Missing source IP, so scanner's IP is resolved from interface: {sip_list_new}"
            list_warning.append(war)
            sip = sip_list_new
        else:
            err = f"No available IP on the interface: {interface}."
            list_error.append(err)

    # Preference flag
    if rpref is not None:
        if not check_prefRA(rpref):
            err = "Invalid inserted preference flag."
            list_error.append(err)
        else:
            rpref = convert_preferenceRA_to_numeric(rpref)
    if rpref is None:
        war = "Missing preference flag, so scanner's flag is set to High"
        list_warning.append(war)
        rpref = convert_preferenceRA_to_numeric("High")

    # Period
    if is_non_negative_float(duration_aggressive):
        if period is None:
            period = duration_aggressive / 10
            war = f"Missing period (RA sending rate), so it is set to: 1 RA /{period} s"
            list_warning.append(war)
        if period is not None:
            if not is_non_negative_float(period):
                err = "Invalid period (RA sending rate)."
                list_error.append(err)
            elif float(period) > float(duration_aggressive):
                err = "Period (RA sending rate) must be smaller than aggressive duration."
                list_error.append(err)
    if not is_non_negative_float(duration_aggressive) and period is not None and not is_non_negative_float(period):
        err = "Invalid period (RA sending rate)."
        list_error.append(err)

    # Current hop limit
    if chl is None:
        chl = 0
        war = "Missing current hop limit, so it is set to: 0"
        list_warning.append(war)
    if chl is not None:
        if is_valid_integer(chl):
            chl = int(chl)
        else:
            err = "Invalid current hop limit."
            list_error.append(err)

    # MTU
    if mtu is None:
        mtu = None
        war = "Missing MTU, so this option is ignored"
        list_warning.append(war)
    if mtu is not None:
        if is_valid_MTU(mtu):
            mtu = int(mtu)
        else:
            err = "Invalid MTU."
            list_error.append(err)

    # DNS
    if dns is None:
        dns = None
        war = "Missing DNS address, so this option is ignored"
        list_warning.append(war)
    if dns is not None:
        for i in range(len(dns)):
            if not is_valid_ipv6(dns[i]):
                err = "Invalid DNS address."
                list_error.append(err)
                break

    return duration_aggressive, prefix_len, network, smac, sip, rpref, period, chl, mtu, dns


def _print_errors(list_error, json_output, more_detail) -> None:
    """Print accumulated errors and exit."""
    # Ensure stdout is restored (in case blockPrint was applied earlier)
    enablePrint()
    # Show logo for errors unless -j without -vv
    display_logo(json_output, more_detail)
    # JSON mode: if -vv (more_detail), print both terminal errors and JSON object
    if json_output:
        if more_detail:
            Non_json.print_box("Errors about inserted parameters")
            for info in list_error:
                ptprinthelper.ptprint(info, "ERROR", condition=True, indent=4)
            # Print JSON error next
            print(ptjsonlib_object.end_error(list_error, ptjsonlib_object))
            sys.exit(1)
        else:
            # -j without -vv: emit only JSON error payload
            print(ptjsonlib_object.end_error(list_error, ptjsonlib_object))
            sys.exit(1)

    # Text mode only
    Non_json.print_box("Errors about inserted parameters")
    for info in list_error:
        ptprinthelper.ptprint(info, "ERROR", condition=True, indent=4)
    sys.exit(1)


def _print_warnings(list_warning, json_output, more_detail, less_detail) -> None:
    """Print accumulated warnings."""
    GREY = "\033[90m"
    END = "\033[0m"
    if (not json_output or more_detail) and not less_detail:
        if len(list_warning) >= 1:
            Non_json.print_box("Warning about inserted parameters")
            for info in list_warning:
                ptprinthelper.ptprint(f"{GREY}{info}{END}", "WARNING", condition=True, indent=4)


def _print_parameter_info(interface, ip_mode, json_output, type, more_detail, less_detail, check_addresses, duration_passive, duration_aggressive, network, prefix_len, smac, sip, rpref, period, chl, mtu, dns, nofwd, target_codes, target_macs, target_ips, tmp_retention) -> None:
    """Print information about inserted parameters."""
    if not less_detail:
        Non_json.print_box("Information about inserted parameters")
        ptprinthelper.ptprint(f"Interface: {interface}", "INFO", condition=True, indent=4)
        if ip_mode.ipv4 and ip_mode.ipv6:
            ptprinthelper.ptprint("IPv4 and IPv6 mode", "INFO", condition=True, indent=4)
        elif ip_mode.ipv4 and not ip_mode.ipv6:
            ptprinthelper.ptprint("IPv4-only mode", "INFO", condition=True, indent=4)
        elif ip_mode.ipv6 and not ip_mode.ipv4:
            ptprinthelper.ptprint("IPv6-only mode", "INFO", condition=True, indent=4)
        if json_output:
            ptprinthelper.ptprint("Allowing json output", "INFO", condition=True, indent=4)
        if not json_output:
            ptprinthelper.ptprint("Disabling json output", "INFO", condition=True, indent=4)

        for ele in type:
            if ele == "802.1x":
                ptprinthelper.ptprint(f"Using mode {ele}", "INFO", condition=True, indent=4)
            if ele == "p":
                ptprinthelper.ptprint(f"Using mode passive", "INFO", condition=True, indent=4)
            if ele == "a":
                ptprinthelper.ptprint(f"Using mode active", "INFO", condition=True, indent=4)
            if ele == "a+":
                ptprinthelper.ptprint(f"Using mode aggressive", "INFO", condition=True, indent=4)
            if ele == "NULL":
                ptprinthelper.ptprint("Using mode NULL (no scan, local data only)", "INFO", condition=True, indent=4)

        if more_detail:
            ptprinthelper.ptprint("Displaying full detail", "INFO", condition=True, indent=4)
            ptprinthelper.ptprint("Chatty DEBUG diagnostics enabled (-vv)", "INFO", condition=True, indent=4)
        if not more_detail:
            ptprinthelper.ptprint("Displaying only basic detail", "INFO", condition=True, indent=4)
        # Reachability probes only exist in the modes that may transmit; passive and
        # 802.1x never probe, so reporting a check there would be misleading.
        if any(mode in type for mode in ("a", "a+")):
            if check_addresses:
                ptprinthelper.ptprint("Checking the found addresses if they are valid or not", "INFO", condition=True, indent=4)
            else:
                ptprinthelper.ptprint("Not checking the found addresses if they are valid or not", "INFO", condition=True, indent=4)

        if "p" in type:
            ptprinthelper.ptprint(f"Passive duration: {duration_passive}s", "INFO", condition=True, indent=4)
        if "a" in type:
            ptprinthelper.ptprint(f"Source MAC used in active mode: {smac}", "INFO", condition=True, indent=4)
        if "a+" in type:
            ptprinthelper.ptprint(f"Aggressive duration (time being the fake router): {duration_aggressive}s", "INFO", condition=True, indent=4)
            ptprinthelper.ptprint(f"Network prefix used in aggressive mode: {network}/{prefix_len}", "INFO", condition=True, indent=4)
            ptprinthelper.ptprint(f"Source MAC used in aggressive mode: {smac}", "INFO", condition=True, indent=4)
            ptprinthelper.ptprint(f"Source IP used in aggressive mode: {sip}", "INFO", condition=True, indent=4)
            ptprinthelper.ptprint(f"Preference flag of RA used in aggressive mode: {convert_preferenceRA(rpref)}", "INFO", condition=True, indent=4)
            ptprinthelper.ptprint(f"Sending rate of RA used in aggressive mode: 1 packet per {period}s", "INFO", condition=True, indent=4)
            ptprinthelper.ptprint(f"Current hop limit of RA used in aggressive mode: {chl}", "INFO", condition=True, indent=4)
            ptprinthelper.ptprint(f"MTU of RA used in aggressive mode: {mtu}", "INFO", condition=True, indent=4)
            ptprinthelper.ptprint(f"DNS of RA used in aggressive mode: {dns}", "INFO", condition=True, indent=4)
            if not nofwd:
                ptprinthelper.ptprint("Packets to remote network will be forwarded through the scanner in aggressive mode", "INFO", condition=True, indent=4)
            if nofwd:
                ptprinthelper.ptprint("Packets to remote network will be dropped at the scanner in aggressive mode", "INFO", condition=True, indent=4)
        if target_codes:
            ptprinthelper.ptprint(f"Target vulnerability test(s): {sorted(target_codes)}", "INFO", condition=True, indent=4)

        if target_macs:
            ptprinthelper.ptprint(f"Target devices (MAC addresses): {sorted(m.lower() for m in target_macs)}", "INFO", condition=True, indent=4)

        if target_ips:
            ptprinthelper.ptprint(f"Target addresses (IP): {sorted(target_ips)}", "INFO", condition=True, indent=4)

        ptprinthelper.ptprint(f"Temporary file retention: {tmp_retention}s", "INFO", condition=True, indent=4)


# ============================================================================
# SECTION 5: MAIN PARAMETER CONTROL FUNCTION
# ============================================================================

def parameter_control(
    interface,
    json_output,
    type,
    more_detail,
    less_detail,
    check_addresses,
    ipv4,
    ipv6,
    duration_passive,
    duration_aggressive,
    prefix,
    smac,
    sip,
    rpref,
    period,
    chl,
    mtu,
    dns,
    nofwd,
    target_codes,
    tmp_retention,
    targets,
    reverse_dns=False,
    portsec_max=1,
) -> tuple:
    """
    Checks and validates inserted parameters. Returns all variables if no error, otherwise prints errors and exits.

    output: tuple of validated parameters
    description: Validates arguments for scan modes, prints warnings/errors, and returns standardized parameter set.
    """
    list_error: list[str] = []
    list_warning: list[str] = []

    # Ensure tmp path is interface-scoped for any early errors
    try:
        set_current_interface(interface)
    except Exception as ex:
        logger.debug("Failed to set interface-scoped tmp context for %s: %s", interface, ex)
        pass

    _validate_mandatory_args(type, interface, json_output, more_detail, target_codes)
    _validate_type_combination(type, json_output, more_detail)
    _validate_interface(interface, json_output, more_detail)

    # Neither -4 nor -6 given: scan IPv6 only. This is an IPv6-first tool and
    # scanning both by default was reported as a change in behaviour; IPv4 is
    # opt-in with -4. An interface with no IPv6 falls back to IPv4 rather than
    # scanning nothing - see _reconcile_ip_mode.
    ip_mode = IPMode(ipv4, ipv6) if (ipv4 or ipv6) else IPMode(False, True)

    _validate_detail_flags(more_detail, less_detail, json_output)

    try:
        tmp_retention = float(tmp_retention) if tmp_retention is not None else 1800.0
        if tmp_retention <= 0:
            raise ValueError
    except (TypeError, ValueError):
        tmp_retention = 1800.0
        list_warning.append("Temporary file retention must be > 0; using default 1800s")

    validated_target_codes = None
    inferred_type = type
    inferred_ip_mode = ip_mode

    if target_codes:
        validation_result = _validate_target_codes(target_codes, type, ip_mode, ipv4, ipv6, list_error, list_warning)
        if validation_result is not None:
            test_codes, inferred_type, inferred_ip_mode, _ = validation_result
            validated_target_codes = test_codes
            if not type:
                type = inferred_type

    if not _is_ip_less_selection(validated_target_codes):
        ip_mode = _reconcile_ip_mode(
            interface, ip_mode, bool(ipv4 or ipv6), list_error, list_warning
        )
    if validated_target_codes and not (ipv4 or ipv6) and inferred_ip_mode:
        ip_mode = inferred_ip_mode

    _require_fakera_params(validated_target_codes, prefix, dns, list_error)

    if portsec_max is not None and not (1 <= portsec_max <= 64):
        list_error.append("The -portsec-max value must be between 1 and 64.")
        list_error.append("To test the switch under a large number of MAC addresses, use the MAC-FLOODING test instead.")

    if type is None:
        type = inferred_type if inferred_type else ["a"]

    prefix_len = None
    network = None

    scan_types = [mode for mode in type if mode != "NULL"]
    if scan_types == ["p"] or ("p" in scan_types and "802.1x" in scan_types):
        duration_passive = _validate_passive_mode(duration_passive, duration_aggressive, prefix, smac, sip, rpref, period, chl, mtu, dns, nofwd, list_error, list_warning)
    elif scan_types == ["802.1x"]:
        _validate_802_1x_mode(duration_passive, duration_aggressive, prefix, smac, sip, rpref, period, chl, mtu, dns, nofwd, list_error)
    elif scan_types == ["a"] or ("a" in scan_types and "802.1x" in scan_types and len(scan_types) == 2):
        smac, ip_mode = _validate_active_mode(interface, ip_mode, duration_passive, duration_aggressive, prefix, sip, rpref, period, chl, mtu, dns, smac, nofwd, list_error, list_warning)
    if scan_types == ["a+"] or ("a+" in scan_types and ("802.1x" in scan_types or "a" in scan_types)):
        duration_aggressive, prefix_len, network, smac, sip, rpref, period, chl, mtu, dns = _validate_aggressive_mode(
            interface, ip_mode, duration_passive, duration_aggressive, prefix, smac, sip, rpref, period, chl, mtu, dns, nofwd, list_error, list_warning
        )

    if list_error:
        _store_error_outputs(list_error, json_output, interface, more_detail)
        _print_errors(list_error, json_output, more_detail)

    if duration_aggressive is not None:
        duration_aggressive = float(duration_aggressive)
    if period is not None:
        period = float(period)

    validated_target_macs = None
    validated_target_ips = None
    if targets:
        # Flatten when -target provided multiple times with nargs+ (list of lists)
        flat_targets = []
        for item in targets:
            if isinstance(item, list):
                flat_targets.extend(item)
            else:
                flat_targets.append(item)
        normalized_macs = set()
        normalized_ips = set()
        for target in flat_targets:
            value = str(target).strip()
            if not value:
                continue
            mac_upper = value.upper()
            if is_valid_mac(mac_upper):
                normalized_macs.add(mac_upper)
                continue
            try:
                normalized_ips.add(str(ipaddress.ip_address(value)))
            except ValueError:
                list_error.append(f"Invalid target value (expected MAC or IP): {target}")
        if list_error:
            _store_error_outputs(list_error, json_output, interface, more_detail)
            _print_errors(list_error, json_output, more_detail)
        if normalized_macs and normalized_ips:
            list_error.append("Invalid target combination: mixing MAC and IP addresses in -target is not allowed.")
            _store_error_outputs(list_error, json_output, interface, more_detail)
            _print_errors(list_error, json_output, more_detail)
        if normalized_macs:
            validated_target_macs = normalized_macs
        if normalized_ips:
            validated_target_ips = normalized_ips

    if json_output and not (more_detail or less_detail):
        blockPrint()

    if not list_error:
        _print_warnings(list_warning, json_output, more_detail, less_detail)

    _print_parameter_info(
        interface,
        ip_mode,
        json_output,
        type,
        more_detail,
        less_detail,
        check_addresses,
        duration_passive,
        duration_aggressive,
        network,
        prefix_len,
        smac,
        sip,
        rpref,
        period,
        chl,
        mtu,
        dns,
        nofwd,
        validated_target_codes,
        validated_target_macs,
        validated_target_ips,
        tmp_retention,
    )

    return (
        interface,
        json_output,
        type,
        more_detail,
        less_detail,
        check_addresses,
        ip_mode,
        duration_passive,
        duration_aggressive,
        prefix_len,
        network,
        smac,
        sip,
        rpref,
        period,
        chl,
        mtu,
        dns,
        nofwd,
        validated_target_codes,
        tmp_retention,
        validated_target_macs,
        validated_target_ips,
        bool(reverse_dns),
    )
