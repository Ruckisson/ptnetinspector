"""Tests for the DHCP test: settings handed out by DHCP and DHCPv6 servers."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from scapy.all import Ether, IP, UDP, BOOTP, DHCP, Raw

from ptnetinspector.send import send_ipv4
from ptnetinspector.send.send_ipv4 import SendIPv4
from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

V4_CODE = "PTV-NET-4-DHCP-IDENT"
V6_CODE = "PTV-NET-6-DHCP-IDENT"
SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
SERVER_MAC = "00:11:22:33:44:55"


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=True):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _line(packet):
    return " ".join(packet.show(dump=True).replace("\r", "").replace("\n", " ").split())


def _reply(options, message_type="offer", src=SERVER_MAC, siaddr="0.0.0.0", file=b""):
    packet = (
        Ether(src=src, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="172.16.10.1", dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(op=2, yiaddr="172.16.10.50", siaddr=siaddr, file=file)
        / DHCP(options=[("message-type", message_type), ("server_id", "172.16.10.1"), *options, "end"])
    )
    return Ether(bytes(packet))


def _discover(src=SCANNER_MAC):
    packet = (
        Ether(src=src, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(op=1)
        / DHCP(options=[("message-type", "discover"), ("vendor_specific", b"\x01\x02"), "end"])
    )
    return Ether(bytes(packet))


BASIC = [("router", "172.16.10.1"), ("name_server", "172.16.10.1"), ("domain", b"lab.example")]
RISKY = BASIC + [
    (252, b"http://wpad.lab.example/wpad.dat"),
    ("tftp_server_name", b"172.16.10.5"),
    ("boot-file-name", b"pxelinux.0"),
    ("vendor_specific", b"\x01\x04\xac\x10\x0a\x05"),
]


def _run(packets=(), v6_rows=(), target_codes=None, ipver=None):
    with tempfile.TemporaryDirectory() as tmpdir:
        vuln_file = Path(tmpdir) / "vulnerability.csv"
        interface = f"testif-{uuid4().hex[:8]}"
        set_current_interface(interface)
        ptjsonlib_object.__init__()
        net_vuln_file = Path(get_csv_path("vulnerability_net.csv"))
        if net_vuln_file.exists():
            net_vuln_file.unlink()
        results_file = Path(get_csv_path("test_results.json"))
        if results_file.exists():
            results_file.unlink()

        time_file = Path(get_csv_path("time_all.csv"))
        time_file.parent.mkdir(parents=True, exist_ok=True)
        with open(time_file, "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["time", "MAC", "packet"])
            writer.writeheader()
            for mac, packet in packets:
                writer.writerow({"time": "0", "MAC": mac, "packet": _line(packet)})
        with open(get_csv_path("dhcpv6_options.csv"), "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["MAC", "IP", "Option", "Value"])
            writer.writeheader()
            for mac, ip, option, value in v6_rows:
                writer.writerow({"MAC": mac, "IP": ip, "Option": option, "Value": value})

        vuln = Vulnerability(
            interface=interface,
            mode=["a"],
            ipver=ipver or SimpleIPVer(),
            smac=SCANNER_MAC,
            network="",
            prefix_len=64,
            rpref=0,
            dns=[],
            target_codes=target_codes,
            vulnerability_file=str(vuln_file),
        )
        vuln.store_dhcp_vulnerability()
        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] in (V4_CODE, V6_CODE)]
        results = json.load(open(results_file)) if results_file.exists() else {}
        vulns = ptjsonlib_object.json_object["results"]["vulnerabilities"]
        return net_rows, results, vulns


def test_wpad_pxe_and_vendor_options_are_a_finding():
    net_rows, results, vulns = _run([(SERVER_MAC, _reply(RISKY))])
    assert results["4-DHCP"]["label"] == 1
    assert "hands out boot, proxy or vendor settings" in results["4-DHCP"]["sentence"]
    assert any(r["Code"] == V4_CODE and r["Label"] == "1" for r in net_rows)
    assert [v["vulnCode"] for v in vulns] == [V4_CODE]
    assert "wpad.lab.example" in json.dumps(vulns)
    assert "pxelinux.0" in json.dumps(vulns)
    assert "0104ac100a05" in json.dumps(vulns)


def test_details_list_every_setting():
    _, results, _ = _run([(SERVER_MAC, _reply(RISKY))])
    details = " ".join(results["4-DHCP"]["details"])
    assert "Server 172.16.10.1" in details
    assert "DNS 172.16.10.1" in details
    assert "domain lab.example" in details
    assert "WPAD http://wpad.lab.example/wpad.dat" in details


def test_address_settings_only_are_not_a_finding():
    net_rows, results, vulns = _run([(SERVER_MAC, _reply(BASIC))])
    assert results["4-DHCP"]["label"] == 0
    assert "NO boot" in results["4-DHCP"]["sentence"]
    assert any(r["Code"] == V4_CODE and r["Label"] == "0" for r in net_rows)
    assert vulns == []


def test_bootp_file_is_a_finding():
    _, results, vulns = _run([(SERVER_MAC, _reply(BASIC, siaddr="172.16.10.5", file=b"pxelinux.0"))])
    assert results["4-DHCP"]["label"] == 1
    assert "TFTP server 172.16.10.5" in " ".join(results["4-DHCP"]["details"])
    assert [v["vulnCode"] for v in vulns] == [V4_CODE]


def test_siaddr_without_boot_file_is_not_a_finding():
    _, results, vulns = _run([(SERVER_MAC, _reply(BASIC, siaddr="172.16.10.1"))])
    assert results["4-DHCP"]["label"] == 0
    assert vulns == []


def test_ack_counts_as_a_reply():
    _, results, _ = _run([(SERVER_MAC, _reply(RISKY, message_type="ack"))])
    assert results["4-DHCP"]["label"] == 1


def test_own_discover_is_ignored():
    _, results, vulns = _run([(SCANNER_MAC, _discover())])
    assert results["4-DHCP"]["label"] == 2
    assert vulns == []


def test_no_reply_is_na():
    net_rows, results, vulns = _run([(SERVER_MAC, Ether(src=SERVER_MAC) / Raw(load=b"hello"))])
    assert results["4-DHCP"]["label"] == 2
    assert results["6-DHCP"]["label"] == 2
    assert all(r["Label"] == "2" for r in net_rows)
    assert vulns == []


def test_corrupt_dump_does_not_crash():
    packet = Ether(src=SERVER_MAC) / IP() / UDP(sport=67, dport=68) / BOOTP(op=2) / Raw(load=b"\x63\x82\x53\x63\x35\x01")
    _, results, vulns = _run([(SERVER_MAC, packet)])
    assert results["4-DHCP"]["label"] == 2
    assert vulns == []


def test_dhcpv6_boot_file_url_is_a_finding():
    rows = [
        (SERVER_MAC, "fe80::1", "DNS server", "2001:db8::53"),
        (SERVER_MAC, "fe80::1", "Boot file URL", "tftp://[2001:db8::5]/boot.efi"),
    ]
    _, results, vulns = _run(v6_rows=rows, ipver=SimpleIPVer(ipv4=False))
    assert results["6-DHCP"]["label"] == 1
    assert results["6-DHCP"]["sentence"] == "DHCPv6 server hands out boot or vendor settings"
    assert [v["vulnCode"] for v in vulns] == [V6_CODE]
    assert "boot.efi" in json.dumps(vulns)


def test_dhcpv6_dns_only_is_not_a_finding():
    rows = [
        (SERVER_MAC, "fe80::1", "DNS server", "2001:db8::53"),
        (SERVER_MAC, "fe80::1", "Server DUID", "000300011122"),
    ]
    _, results, vulns = _run(v6_rows=rows, ipver=SimpleIPVer(ipv4=False))
    assert results["6-DHCP"]["label"] == 0
    assert "DNS 2001:db8::53" in " ".join(results["6-DHCP"]["details"])
    assert vulns == []


def test_log_is_written_without_a_finding():
    _run([(SERVER_MAC, _reply(BASIC))])
    log = json.dumps(ptjsonlib_object.json_object)
    assert "Sent DHCP Discover" in log
    assert "hands out no boot, proxy or vendor settings" in log


def test_not_selected_code_writes_nothing():
    net_rows, results, vulns = _run([(SERVER_MAC, _reply(RISKY))], target_codes={"TRUNK"})
    assert net_rows == []
    assert results == {}
    assert vulns == []


def test_only_selected_version_is_evaluated():
    _, results, _ = _run([(SERVER_MAC, _reply(RISKY))], target_codes={"4-DHCP"})
    assert set(results) == {"4-DHCP"}


def test_passive_mode_does_not_run():
    with tempfile.TemporaryDirectory() as tmpdir:
        set_current_interface(f"testif-{uuid4().hex[:8]}")
        results_file = Path(get_csv_path("test_results.json"))
        vuln = Vulnerability(
            interface="testif", mode=["p"], ipver=SimpleIPVer(), smac=SCANNER_MAC, network="",
            prefix_len=64, rpref=0, dns=[], vulnerability_file=str(Path(tmpdir) / "v.csv"),
        )
        vuln.store_dhcp_vulnerability()
        assert not results_file.exists() or "4-DHCP" not in json.load(open(results_file))


def test_discover_asks_for_the_reported_options(monkeypatch):
    sent = []
    monkeypatch.setattr(send_ipv4.Interface, "check_interface", lambda self: True)
    monkeypatch.setattr(send_ipv4, "get_if_hwaddr", lambda interface: SCANNER_MAC)
    monkeypatch.setattr(send_ipv4, "sendp_with_retries", lambda packets, **kwargs: sent.append(packets))
    SendIPv4.send_dhcp_discover("testif")
    options = dict(option for option in sent[0][DHCP].options if isinstance(option, tuple))
    assert options["message-type"] == "discover"
    assert {6, 15, 42, 43, 66, 67, 252} <= set(options["param_req_list"])
