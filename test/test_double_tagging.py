"""Tests for the 4-DOUBLE-TAGGING and 6-DOUBLE-TAGGING tests: reaching another VLAN with a double-tagged 802.1Q frame."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from scapy.layers.l2 import Ether, Dot1Q
from scapy.layers.inet import IP, ICMP

from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
GATEWAY_MAC = "cc:cc:cc:cc:cc:cc"
OWN = {"4": "172.16.10.200", "6": "2001:470:10::200"}
LINK_LOCAL = "fe80::200"
BASE_ID = {"4": 40000, "6": 41000}
OUTER = 1


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=False):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _probe_rows(version, src=None, vlans=(20, 30)):
    src = src if src is not None else OWN[version]
    rows = []
    for inner in vlans:
        for host in ("1", "254"):
            if version == "4":
                target = f"172.16.{inner}.{host}"
            else:
                target = f"2001:db8:{inner:x}::{'1' if host == '1' else 'fe'}"
            index = len(rows)
            rows.append({
                "version": version, "outer": str(OUTER), "inner": str(inner),
                "target": target, "src": src, "id": BASE_ID[version] + index, "seq": 1,
            })
    return rows


def _reply(version, probe):
    if version == "4":
        return (
            f"###[ Ethernet ]### dst = {SCANNER_MAC} src = {GATEWAY_MAC} type = IPv4 "
            f"###[ IP ]### version = 4 id = 1 proto = icmp src = {probe['target']} dst = {OWN['4']} "
            f"###[ ICMP ]### type = echo-reply code = 0 id = {hex(probe['id'])} seq = {hex(probe['seq'])} unused = b''"
        )
    return (
        f"###[ Ethernet ]### dst = {SCANNER_MAC} src = {GATEWAY_MAC} type = IPv6 "
        f"###[ IPv6 ]### version = 6 nh = ICMPv6 src = {probe['target']} dst = {OWN['6']} "
        f"###[ ICMPv6 Echo Reply ]### type = Echo Reply code = 0 id = {hex(probe['id'])} seq = {hex(probe['seq'])} data = b''"
    )


def _run(version="4", reply_probe_indices=(), src=None, write=True, target_codes=None):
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

        rows = _probe_rows(version, src=src)
        probe_file = Path(get_csv_path(f"double_tagging_v{version}.csv"))
        time_all_file = Path(get_csv_path("time_all.csv"))
        probe_file.parent.mkdir(parents=True, exist_ok=True)
        if write:
            with open(probe_file, "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["version", "outer", "inner", "target", "src", "id", "seq"])
                writer.writeheader()
                writer.writerows(rows)
        elif probe_file.exists():
            probe_file.unlink()
        with open(time_all_file, "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["time", "MAC", "packet"])
            writer.writeheader()
            for index in reply_probe_indices:
                writer.writerow({"time": "2026-01-01 00:00:00", "MAC": GATEWAY_MAC, "packet": _reply(version, rows[index])})

        vuln = Vulnerability(
            interface=interface,
            mode=["a"],
            ipver=SimpleIPVer(ipv4=version == "4", ipv6=version == "6"),
            smac=SCANNER_MAC,
            network="",
            prefix_len=64,
            rpref=0,
            dns=[],
            target_codes=target_codes,
            vulnerability_file=str(vuln_file),
        )
        if version == "4":
            vuln.store_double_tagging_vulnerability_v4()
        else:
            vuln.store_double_tagging_vulnerability_v6()

        code = f"PTV-NET-{version}-DBLTAG-VLANHOP"
        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == code]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get(f"{version}-DOUBLE-TAGGING")
        vulns = ptjsonlib_object.json_object["results"]["vulnerabilities"]
        logs = ptjsonlib_object.json_object["results"].get("log", "")
        return net_rows, result, vulns, logs


def test_double_tagged_frame_builds_two_vlan_tags():
    frame = Ether(src=SCANNER_MAC, dst="ff:ff:ff:ff:ff:ff") / Dot1Q(vlan=1) / Dot1Q(vlan=20) / IP(src=OWN["4"], dst="172.16.20.1") / ICMP()
    parsed = Ether(bytes(frame))
    assert parsed[Ether].dst == "ff:ff:ff:ff:ff:ff"
    assert parsed[Dot1Q].vlan == 1
    assert parsed[Dot1Q].payload[Dot1Q].vlan == 20
    assert parsed.haslayer(ICMP)


def test_returned_reply_for_a_vlan_is_a_finding():
    for version in ("4", "6"):
        net_rows, result, vulns, _ = _run(version, reply_probe_indices=(0,))
        assert net_rows and net_rows[0]["Label"] == "1"
        assert [v["vulnCode"] for v in vulns] == [f"PTV-NET-{version}-DBLTAG-VLANHOP"]
        assert result["label"] == 1
        assert "crossed into another VLAN" in result["sentence"]
        assert "20" in json.dumps(vulns[0])


def test_reply_from_a_second_vlan_is_a_finding():
    net_rows, _, vulns, _ = _run("4", reply_probe_indices=(2,))
    assert net_rows[0]["Label"] == "1"
    assert len(vulns) == 1


def test_no_reply_with_ipv4_is_not_vulnerable():
    net_rows, result, vulns, _ = _run("4", reply_probe_indices=())
    assert net_rows[0]["Label"] == "0"
    assert vulns == []
    assert result["label"] == 0
    assert "No double-tagged frame reached another VLAN" in result["sentence"]


def test_no_ipv4_address_is_not_applicable():
    net_rows, result, vulns, _ = _run("4", write=False)
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "no IPv4 address" in result["sentence"]


def test_ipv6_link_local_only_is_not_applicable():
    net_rows, result, vulns, _ = _run("6", reply_probe_indices=(0,), src=LINK_LOCAL)
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "No global IPv6 address" in result["sentence"]


def test_ipv6_global_without_reply_is_not_vulnerable():
    net_rows, result, vulns, _ = _run("6", reply_probe_indices=())
    assert net_rows[0]["Label"] == "0"
    assert vulns == []
    assert result["label"] == 0


def test_json_with_and_without_finding():
    _, _, vulns, logs = _run("4", reply_probe_indices=(0,))
    assert [v["vulnCode"] for v in vulns] == ["PTV-NET-4-DBLTAG-VLANHOP"]
    assert logs
    _, _, clean, logs = _run("4", reply_probe_indices=())
    assert clean == []
    assert logs


def test_unselected_code_writes_no_result():
    net_rows, result, vulns, _ = _run("4", reply_probe_indices=(0,), target_codes={"6-DOUBLE-TAGGING"})
    assert net_rows == []
    assert result is None
    assert vulns == []
