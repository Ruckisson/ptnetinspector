"""Tests for the 4-TCP-HANDSHAKE and 6-TCP-HANDSHAKE tests: completing a TCP handshake under a neighbor's identity."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
GATEWAY_MAC = "cc:cc:cc:cc:cc:cc"
NEIGH_MAC = ["dd:dd:dd:dd:dd:dd", "ee:ee:ee:ee:ee:ee", "bb:bb:bb:bb:bb:bb"]
OWN = {"4": "172.16.10.200", "6": "2001:db8:10::200"}
GATEWAY = {"4": "172.16.10.254", "6": "fe80::254"}
NEIGH = {
    "4": ["172.16.10.10", "172.16.10.11", "172.16.10.12"],
    "6": ["2001:db8:10::10", "2001:db8:10::11", "2001:db8:10::12"],
}
BASE_SPORT = {"4": 50000, "6": 51000}
BASE_SEQ = {"4": 0x28000000, "6": 0x28010000}
PORTS = (443, 80, 22)


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=False):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _probe_rows(version, neighbor_count=3):
    rows = []
    entries = [("baseline", "0", OWN[version], SCANNER_MAC)]
    for number in range(neighbor_count):
        entries.append(("spoofed", str(number + 1), NEIGH[version][number], NEIGH_MAC[number]))
    for role, neighbor, ip, mac in entries:
        for port in PORTS:
            index = len(rows)
            rows.append({
                "role": role, "neighbor": neighbor, "ip": ip, "mac": mac,
                "target": GATEWAY[version], "port": port,
                "sport": BASE_SPORT[version] + index, "seq": BASE_SEQ[version] + index * 4,
            })
    return rows


def _sport_seq(version, neighbor_index, port_index=0):
    index = neighbor_index * len(PORTS) + port_index
    return BASE_SPORT[version] + index, BASE_SEQ[version] + index * 4


def _reply(version, sport, seq, flags, ether_dst):
    layer = "###[ IP ]### version = 4 proto = tcp" if version == "4" else "###[ IPv6 ]### version = 6 nh = TCP"
    return (
        f"###[ Ethernet ]### dst = {ether_dst} src = {GATEWAY_MAC} type = IPv{version} "
        f"{layer} src = {GATEWAY[version]} dst = {OWN[version]} "
        f"###[ TCP ]### sport = https dport = {sport} seq = 0 ack = {seq + 1} dataofs = 5 reserved = 0 flags = {flags} window = 0"
    )


def _baseline(version, flags="SA"):
    sport, seq = _sport_seq(version, 0)
    return _reply(version, sport, seq, flags, SCANNER_MAC)


def _neighbor(version, number, flags="SA", ether_dst=None, ack_offset=0):
    sport, seq = _sport_seq(version, number)
    dst = ether_dst if ether_dst is not None else NEIGH_MAC[number - 1]
    return _reply(version, sport, seq + ack_offset, flags, dst)


def _run(version="4", packets=(), neighbor_count=3, write=True, target_codes=None):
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

        probe_file = Path(get_csv_path(f"handshake_spoof_v{version}.csv"))
        time_all_file = Path(get_csv_path("time_all.csv"))
        probe_file.parent.mkdir(parents=True, exist_ok=True)
        if write:
            with open(probe_file, "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["role", "neighbor", "ip", "mac", "target", "port", "sport", "seq"])
                writer.writeheader()
                writer.writerows(_probe_rows(version, neighbor_count))
        elif probe_file.exists():
            probe_file.unlink()
        with open(time_all_file, "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["time", "MAC", "packet"])
            writer.writeheader()
            for packet in packets:
                writer.writerow({"time": "2026-01-01 00:00:00", "MAC": GATEWAY_MAC, "packet": packet})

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
            vuln.store_handshake_spoof_vulnerability_v4()
        else:
            vuln.store_handshake_spoof_vulnerability_v6()

        code = f"PTV-NET-{version}-HANDSHAKE-SPOOF-MISCONF"
        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == code]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get(f"{version}-TCP-HANDSHAKE")
        vulns = ptjsonlib_object.json_object["results"]["vulnerabilities"]
        logs = ptjsonlib_object.json_object["results"].get("log", "")
        return net_rows, result, vulns, logs


def test_returned_synack_for_a_neighbor_is_a_finding():
    for version in ("4", "6"):
        net_rows, result, vulns, _ = _run(version, [_baseline(version), _neighbor(version, 1)])
        assert net_rows and net_rows[0]["Label"] == "1"
        assert [v["vulnCode"] for v in vulns] == [f"PTV-NET-{version}-HANDSHAKE-SPOOF-MISCONF"]
        assert result["label"] == 1
        assert "handshake completed while impersonating" in result["sentence"]
        assert NEIGH[version][0] in json.dumps(vulns[0])


def test_synack_from_the_third_neighbor_is_a_finding():
    net_rows, _, vulns, _ = _run("4", [_baseline("4"), _neighbor("4", 3)])
    assert net_rows[0]["Label"] == "1"
    assert len(vulns) == 1


def test_no_returned_synack_is_not_vulnerable():
    for version in ("4", "6"):
        net_rows, result, vulns, _ = _run(version, [_baseline(version)])
        assert net_rows[0]["Label"] == "0"
        assert vulns == []
        assert result["label"] == 0
        assert "did not deliver handshake replies" in result["sentence"]


def test_reset_on_a_neighbor_is_not_a_finding():
    net_rows, _, vulns, _ = _run("4", [_baseline("4"), _neighbor("4", 1, flags="RA")])
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_reply_to_the_wrong_mac_does_not_count():
    net_rows, _, vulns, _ = _run("4", [_baseline("4"), _neighbor("4", 1, ether_dst=GATEWAY_MAC)])
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_reply_with_a_mismatched_ack_does_not_count():
    net_rows, _, vulns, _ = _run("4", [_baseline("4"), _neighbor("4", 1, ack_offset=5)])
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_baseline_reset_only_is_not_applicable():
    net_rows, result, vulns, _ = _run("4", [_baseline("4", flags="RA"), _neighbor("4", 1)])
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "no open TCP port" in result["sentence"]


def test_no_baseline_response_is_not_applicable():
    net_rows, result, vulns, _ = _run("4", [_neighbor("4", 1)])
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "Gateway did not answer" in result["sentence"]


def test_no_neighbor_is_not_applicable():
    net_rows, result, vulns, _ = _run("4", [_baseline("4")], neighbor_count=0)
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "No live neighbor" in result["sentence"]


def test_missing_probe_data_is_not_applicable():
    net_rows, result, vulns, _ = _run("6", [], write=False)
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "No gateway found" in result["sentence"]


def test_json_with_and_without_finding():
    _, _, vulns, logs = _run("4", [_baseline("4"), _neighbor("4", 1)])
    assert [v["vulnCode"] for v in vulns] == ["PTV-NET-4-HANDSHAKE-SPOOF-MISCONF"]
    assert logs
    _, _, clean, logs = _run("4", [_baseline("4")])
    assert clean == []
    assert logs


def test_unselected_code_writes_no_result():
    net_rows, result, vulns, _ = _run("4", [_baseline("4"), _neighbor("4", 1)], target_codes={"6-TCP-HANDSHAKE"})
    assert net_rows == []
    assert result is None
    assert vulns == []
