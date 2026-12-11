"""Regression tests for report consistency between the terminal and JSON output.

Covers defects where the two views of the same scan disagreed, or where repeated
evaluation passes (several modes in one command) inflated the results.
"""
import csv
import json as _json
from unittest.mock import patch

import pytest

from ptnetinspector.send.send import IPMode


def _write_csv(path, fieldnames, rows):
    with open(path, 'w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _nodes(payload):
    flat = []

    def walk(nodes):
        for node in nodes or []:
            flat.append(node)
            walk(node.get("nodes"))

    walk(payload.get("results", {}).get("nodes"))
    return flat


@pytest.fixture
def report(temp_dir):
    """Render the JSON report from CSVs in a temp scan directory."""
    import ptnetinspector.output.json as JS
    import ptnetinspector.utils.csv_helpers as CH

    csv_path = lambda name, iface=None: temp_dir / name
    with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
         patch.object(CH, 'get_tmp_path', lambda i=None: temp_dir):
        CH.create_csv()

    def render(mode=None):
        with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
             patch('ptnetinspector.utils.ip_utils.get_csv_path', csv_path), \
             patch.object(JS, 'get_csv_path', csv_path):
            return _json.loads(JS.Json.output_object(True, mode, ipver=IPMode(True, True)))

    return temp_dir, render


class TestJsonReportIsRebuiltNotAppended:
    """Building the report twice in one run must not double every node.

    Passive and 802.1x used to emit their own report before the final one, and the
    shared json object appends nodes, so every device and address appeared twice.
    """

    @pytest.fixture(autouse=True)
    def scan_data(self, report):
        temp_dir, _ = report
        _write_csv(temp_dir / "addresses.csv", ['MAC', 'IP'], [
            {'MAC': '00:11:22:00:00:01', 'IP': '192.168.1.10'},
            {'MAC': '00:11:22:00:00:01', 'IP': 'fe80::211:22ff:fe00:1'},
        ])
        _write_csv(temp_dir / "role_node.csv", ['MAC', 'Device_Number', 'Role'], [
            {'MAC': '00:11:22:00:00:01', 'Device_Number': 1, 'Role': 'Host'},
        ])

    def test_single_build(self, report):
        _, render = report
        nodes = _nodes(render())
        assert sum(1 for n in nodes if n["type"] == "Device") == 1
        assert sum(1 for n in nodes if n["type"] == "Address") == 2

    def test_repeated_builds_do_not_accumulate(self, report):
        _, render = report
        render("p")
        nodes = _nodes(render())
        assert sum(1 for n in nodes if n["type"] == "Device") == 1
        assert sum(1 for n in nodes if n["type"] == "Address") == 2


class TestJsonUsesFilteredAddresses:
    """The report must never fall back to the raw capture.

    addresses_unfiltered.csv still holds remote hosts seen in transit; reporting
    them as device addresses contradicted the terminal output, which only ever
    reads addresses.csv.
    """

    def test_raw_capture_is_not_reported(self, report):
        temp_dir, render = report
        _write_csv(temp_dir / "addresses.csv", ['MAC', 'IP'], [])
        _write_csv(temp_dir / "addresses_unfiltered.csv", ['MAC', 'IP'], [
            {'MAC': '00:11:22:00:00:01', 'IP': '192.168.1.10'},
            {'MAC': '00:11:22:00:00:01', 'IP': '160.79.104.10'},
        ])
        _write_csv(temp_dir / "role_node.csv", ['MAC', 'Device_Number', 'Role'], [
            {'MAC': '00:11:22:00:00:01', 'Device_Number': 1, 'Role': 'Host'},
        ])
        assert _nodes(render()) == []


NET_FIELDS = ['ID', 'Mode', 'IPver', 'Code', 'Description', 'Label']


class TestNetworkVulnerabilityDeduplication:
    """Network findings must survive several evaluation passes without piling up."""

    def _vuln(self, temp_dir):
        import ptnetinspector.vulnerability.base as B
        import ptnetinspector.utils.csv_helpers as CH
        from ptnetinspector.vulnerability.base import VulnerabilityBase

        with patch.object(CH, 'get_tmp_path', lambda i=None: temp_dir):
            CH.create_csv()
        with patch.object(B, 'get_csv_path', lambda name, iface=None: temp_dir / name):
            return VulnerabilityBase(
                "eth0", ["a", "a+"], IPMode(True, True), None, None, None, None, None,
                role_file=temp_dir / "role_node.csv",
                time_incoming_file=temp_dir / "time_incoming.csv",
                time_all_file=temp_dir / "time_all.csv",
                vulnerability_file=temp_dir / "vulnerability_mac.csv",
            )

    def _rows(self, temp_dir):
        with open(temp_dir / "vulnerability_net.csv", newline='') as handle:
            return list(csv.DictReader(handle))

    def test_repeated_passes_write_one_row(self, temp_dir):
        vuln = self._vuln(temp_dir)
        row = ("Network", "", "a,a+", "6", "PTV-NET-TEST-X", "Network allows X", "1")
        for _ in range(3):
            new_rows = []
            vuln._add_vuln_if_new(row, vuln._load_existing_rows(), new_rows)
            vuln._write_vulnerabilities(new_rows)
        assert len(self._rows(temp_dir)) == 1

    def test_network_rows_stay_out_of_the_device_file(self, temp_dir):
        """The device file is MAC-scoped; a network finding must not be copied there."""
        vuln = self._vuln(temp_dir)
        row = ("Network", "", "a,a+", "6", "PTV-NET-TEST-X", "Network allows X", "1")
        new_rows = []
        vuln._add_vuln_if_new(row, vuln._load_existing_rows(), new_rows)
        vuln._write_vulnerabilities(new_rows)
        with open(temp_dir / "vulnerability_mac.csv", newline='') as handle:
            assert list(csv.DictReader(handle)) == []

    def test_device_rows_still_deduplicated(self, temp_dir):
        vuln = self._vuln(temp_dir)
        row = ("1", "00:11:22:00:00:01", "a,a+", "6", "PTV-NET-TEST-XDEV", "Device does X", "1")
        for _ in range(3):
            new_rows = []
            vuln._add_vuln_if_new(row, vuln._load_existing_rows(), new_rows)
            vuln._write_vulnerabilities(new_rows)
        with open(temp_dir / "vulnerability_mac.csv", newline='') as handle:
            assert len(list(csv.DictReader(handle))) == 1


class TestNetworkScopedFindingsAreDisplayed:
    """A finding with no device and no IP family still has to reach the output.

    The 802.1x verdict is network-scoped and carries an empty IPver; it was stored
    and returned in JSON while the terminal showed nothing at all.
    """

    @pytest.fixture
    def rendered(self, temp_dir):
        import ptnetinspector.output.non_json as NJ
        import ptnetinspector.utils.csv_helpers as CH
        import io
        import contextlib
        import re

        csv_path = lambda name, iface=None: temp_dir / name
        with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
             patch.object(CH, 'get_tmp_path', lambda i=None: temp_dir):
            CH.create_csv()

        _write_csv(temp_dir / "vulnerability_net.csv", NET_FIELDS, [
            {'ID': 'Network', 'Mode': '802.1x', 'IPver': '',
             'Code': 'PTV-NET-NET-MISCONF-8021X',
             'Description': 'Network does not have 802.1x deployed', 'Label': '1'},
        ])

        def render(ip_mode=IPMode(True, True)):
            from ptnetinspector.output.non_json import Non_json
            with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
                 patch('ptnetinspector.utils.ip_utils.get_csv_path', csv_path), \
                 patch.object(NJ, 'get_csv_path', csv_path):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    Non_json.read_vulnerability_table("802.1x", ip_mode)
                return re.sub(r'\x1b\[[0-9;]*m', '', buf.getvalue())

        return render

    def test_finding_reaches_the_tables(self, rendered):
        assert "PTV-NET-NET-MISCONF-8021X" in rendered()

    def test_verdict_is_not_forced_to_na(self, rendered):
        """802.1x was hardcoded to render N/A, hiding the verdict it had reached."""
        # the legend spans several lines; none of them are cells
        cells = "\n".join(l for l in rendered().splitlines()
                          if "Legend" not in l and " = " not in l)
        assert "✕" in cells, "a stored 'vulnerable' label must render as vulnerable"
        assert "●" not in cells, "nothing here is N/A"

    @pytest.mark.parametrize("ip_mode", [IPMode(True, True), IPMode(True, False), IPMode(False, True)])
    def test_shown_whatever_ip_family_was_selected(self, rendered, ip_mode):
        assert "PTV-NET-NET-MISCONF-8021X" in rendered(ip_mode)


class TestIpVersionSelection:
    """Family-specific findings still have to honour -4 / -6."""

    def test_family_specific_rows_follow_selection(self):
        from ptnetinspector.output.non_json import Non_json

        assert Non_json._ipver_selected('4', IPMode(True, False))
        assert not Non_json._ipver_selected('6', IPMode(True, False))
        assert Non_json._ipver_selected('6', IPMode(False, True))
        assert not Non_json._ipver_selected('4', IPMode(False, True))

    def test_family_agnostic_rows_always_apply(self):
        from ptnetinspector.output.non_json import Non_json

        for ip_mode in (IPMode(True, True), IPMode(True, False), IPMode(False, True)):
            assert Non_json._ipver_selected('', ip_mode)
            assert Non_json._ipver_selected('both', ip_mode)


MAC_FIELDS = ['ID', 'MAC', 'Mode', 'IPver', 'Code', 'Description', 'Label']


class TestMatrixDistinguishesNotApplicable:
    """A cell with no result is not the same as a tested-but-undecided one.

    A network-scoped finding says nothing about an individual device, and a
    device-scoped one says nothing about the network; both used to be rendered
    with the N/A symbol, which claims the entity was tested.
    """

    @pytest.fixture
    def matrix(self, temp_dir):
        import ptnetinspector.output.non_json as NJ
        import ptnetinspector.utils.csv_helpers as CH
        import io
        import contextlib
        import re

        csv_path = lambda name, iface=None: temp_dir / name
        with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
             patch.object(CH, 'get_tmp_path', lambda i=None: temp_dir):
            CH.create_csv()

        _write_csv(temp_dir / "vulnerability_net.csv", NET_FIELDS, [
            {'ID': 'Network', 'Mode': 'a', 'IPver': '4', 'Code': 'PTV-NET-TEST',
             'Description': 'Network allows X', 'Label': '1'},
        ])
        _write_csv(temp_dir / "vulnerability_mac.csv", MAC_FIELDS, [
            {'ID': '1', 'MAC': '00:11:22:00:00:01', 'Mode': 'a', 'IPver': '4',
             'Code': 'PTV-NET-TESTDEV', 'Description': 'Device does X', 'Label': '2'},
        ])

        from ptnetinspector.output.non_json import Non_json
        with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
             patch('ptnetinspector.utils.ip_utils.get_csv_path', csv_path), \
             patch.object(NJ, 'get_csv_path', csv_path):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                Non_json.read_vulnerability_table("a", IPMode(True, True))
        text = re.sub(r'\x1b\[[0-9;]*m', '', buf.getvalue())
        section = text.split("Vulnerability Matrix")[1]
        rows = {line.split('|')[1].strip(): line for line in section.splitlines()
                if line.count('|') > 2 and 'PTV-' in line}
        return rows, section

    def test_device_column_of_a_network_finding_is_not_applicable(self, matrix):
        rows, _ = matrix
        row = rows['PTV-NET-TEST']
        assert '—' in row, "a device cannot hold a network-scoped verdict"
        assert '●' not in row, "that is not the same as tested-without-verdict"

    def test_network_column_of_a_device_finding_is_not_applicable(self, matrix):
        rows, _ = matrix
        row = rows['PTV-NET-TESTDEV']
        assert '—' in row
        assert '●' in row, "the device itself was tested and reached no verdict"

    def test_legend_explains_both_meanings(self, matrix):
        """The legend spans a few short lines so it fits a narrow terminal;
        both meanings must still be stated."""
        _, section = matrix
        lines = section.splitlines()
        start = next(i for i, l in enumerate(lines) if l.strip().startswith("Legend"))
        legend = "\n".join(lines[start:start + 4])
        assert "N/A (tested, no verdict)" in legend
        assert "does not apply to this entity" in legend


class TestBurstDiagnosticsAreNotRepeated:
    """The dynamic burst estimate is constant per interface; log it once per sender."""

    def test_logged_once_per_sender(self):
        from unittest.mock import MagicMock
        from ptnetinspector.utils import burst_control

        burst_control.reset_dynamic_burst_cache()
        logger = MagicMock()
        for _ in range(5):
            burst_control.resolve_burst_limit(
                requested_limit=None, configured_limit=0, interface="lo",
                logger=logger, context="send-ipv6")
        assert logger.debug.call_count == 1

        burst_control.resolve_burst_limit(
            requested_limit=None, configured_limit=0, interface="lo",
            logger=logger, context="send-ipv4")
        assert logger.debug.call_count == 2, "each sender still reports its own limit once"

    def test_value_is_stable_across_calls(self):
        from unittest.mock import MagicMock
        from ptnetinspector.utils import burst_control

        burst_control.reset_dynamic_burst_cache()
        logger = MagicMock()
        limits = {burst_control.resolve_burst_limit(None, 0, "lo", logger, "send-ipv6")
                  for _ in range(3)}
        assert len(limits) == 1

    def test_explicit_limit_bypasses_the_estimate(self):
        from unittest.mock import MagicMock
        from ptnetinspector.utils import burst_control

        burst_control.reset_dynamic_burst_cache()
        logger = MagicMock()
        assert burst_control.resolve_burst_limit(32, 0, "lo", logger, "send-ipv6") == 32
        assert logger.debug.call_count == 0


class TestModeMatching:
    """The Mode column is a list, so 'a' must not be treated as a prefix of 'a+'."""

    def test_exact_entries_only(self):
        from ptnetinspector.utils.output_helpers import mode_matches

        assert mode_matches("a", "a")
        assert mode_matches("a", "a,a+")
        assert mode_matches("a+", "a,a+")
        assert mode_matches("p", "p,a,a+")
        assert not mode_matches("a", "a+"), "aggressive-only findings are not active findings"
        assert not mode_matches("a", "802.1x")
        assert not mode_matches("p", "a,a+")

    def test_no_mode_means_no_filter(self):
        from ptnetinspector.utils.output_helpers import mode_matches

        assert mode_matches(None, "a,a+")
        assert mode_matches(None, "")


class TestPacketTimelineIsRereadPerPass:
    """Each mode appends to the timeline before it is assessed.

    One Vulnerability object evaluates every mode of a run. Caching the timeline for
    its lifetime made every mode after the first assess only the packets captured
    before it ran, which silently lost most findings in multi-mode runs.
    """

    def _vuln(self, temp_dir):
        import ptnetinspector.vulnerability.base as B
        import ptnetinspector.utils.csv_helpers as CH
        from ptnetinspector.vulnerability.base import VulnerabilityBase

        with patch.object(CH, 'get_tmp_path', lambda i=None: temp_dir):
            CH.create_csv()
        with patch.object(B, 'get_csv_path', lambda name, iface=None: temp_dir / name):
            return VulnerabilityBase(
                "eth0", ["a", "a+"], IPMode(True, True), None, None, None, None, None,
                role_file=temp_dir / "role_node.csv",
                time_incoming_file=temp_dir / "time_incoming.csv",
                time_all_file=temp_dir / "time_all.csv",
                vulnerability_file=temp_dir / "vulnerability_mac.csv",
            )

    def _append(self, temp_dir, mac, packet):
        with open(temp_dir / "time_all.csv", 'a', newline='') as handle:
            csv.writer(handle).writerow(["2026-07-31 12:00:00", mac, packet])

    def test_rows_appended_between_passes_are_seen(self, temp_dir):
        vuln = self._vuln(temp_dir)
        self._append(temp_dir, "00:11:22:00:00:01", "first mode packet")
        assert len(vuln._get_time_all_rows()) == 1

        self._append(temp_dir, "00:11:22:00:00:02", "second mode packet")
        assert len(vuln._get_time_all_rows()) == 2, "a later pass must see the new packets"

    def test_unchanged_file_is_not_reread(self, temp_dir):
        vuln = self._vuln(temp_dir)
        self._append(temp_dir, "00:11:22:00:00:01", "packet")
        first = vuln._get_time_all_rows()
        assert vuln._get_time_all_rows() is first, "repeat reads within a pass stay cached"


class TestVulnerabilitySortHandlesEveryFileShape:
    """The dedupe helper is shared by the MAC, IP and network files."""

    def _run(self, temp_dir, rows):
        from ptnetinspector.utils.csv_helpers import sort_and_deduplicate_vul_csv

        path = temp_dir / "vulnerability_net.csv"
        _write_csv(path, NET_FIELDS, rows)
        sort_and_deduplicate_vul_csv(path)
        with open(path, newline='') as handle:
            return list(csv.DictReader(handle))

    def test_network_rows_survive(self, temp_dir):
        """Six-column rows were silently dropped by a length check."""
        rows = self._run(temp_dir, [
            {'ID': 'Network', 'Mode': 'a', 'IPver': '6', 'Code': 'PTV-B',
             'Description': 'b', 'Label': '0'},
            {'ID': 'Network', 'Mode': 'a', 'IPver': '4', 'Code': 'PTV-A',
             'Description': 'a', 'Label': '1'},
        ])
        assert [r['Code'] for r in rows] == ['PTV-A', 'PTV-B']

    def test_identical_rows_collapse(self, temp_dir):
        row = {'ID': 'Network', 'Mode': 'a', 'IPver': '6', 'Code': 'PTV-A',
               'Description': 'a', 'Label': '0'}
        assert len(self._run(temp_dir, [row, dict(row), dict(row)])) == 1

    def test_most_recent_verdict_wins(self, temp_dir):
        """A later pass re-assesses the whole timeline, so its verdict supersedes."""
        row = {'ID': 'Network', 'Mode': 'a', 'IPver': '6', 'Code': 'PTV-A',
               'Description': 'a', 'Label': '2'}
        assert [r['Label'] for r in self._run(temp_dir, [row, {**row, 'Label': '1'}])] == ['1']
        assert [r['Label'] for r in self._run(temp_dir, [{**row, 'Label': '1'}, row])] == ['2']


class TestOwnResultLines:
    """Tests with their own result sentences print one line instead of the tables."""

    @pytest.fixture
    def output(self, temp_dir):
        import ptnetinspector.output.non_json as NJ
        import ptnetinspector.utils.csv_helpers as CH
        import io
        import contextlib
        import re

        csv_path = lambda name, iface=None: temp_dir / name
        with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
             patch.object(CH, 'get_tmp_path', lambda i=None: temp_dir):
            CH.create_csv()

        _write_csv(temp_dir / "vulnerability_net.csv", NET_FIELDS, [
            {'ID': 'Network', 'Mode': 'p', 'IPver': '', 'Code': 'PTV-NET-TRUNK-MISCONF',
             'Description': 'Network delivers 802.1Q tagged frames to the port', 'Label': '1'},
            {'ID': 'Network', 'Mode': 'p', 'IPver': '4', 'Code': 'PTV-NET-4-INVENTORY-IDENT',
             'Description': 'Network reveals IPv4 devices', 'Label': '0'},
        ])
        _write_csv(temp_dir / "vulnerability_mac.csv", MAC_FIELDS, [
            {'ID': '1', 'MAC': '00:11:22:00:00:01', 'Mode': 'p', 'IPver': '4',
             'Code': 'PTV-NET-4-INVENTORY-IDENTDEV', 'Description': 'Device reveals its IPv4 address', 'Label': '1'},
        ])
        (temp_dir / "test_results.json").write_text(_json.dumps({
            "TRUNK": {"mode": "p", "label": 1, "sentence": "802.1Q tagged frames received, the port behaves as a trunk",
                      "details": ["VLAN IDs: 10, 20"], "table": None},
            "4-INVENTORY": {"mode": "p", "label": 0, "sentence": "IPv4 devices NOT observed, the network reveals no addresses",
                            "details": [], "table": {"headers": ["Device", "MAC"], "rows": [["1", "00:11:22:00:00:01"]]}},
            "LOCAL": {"mode": "NULL", "label": 2, "sentence": "Printed only in the NULL mode", "details": [], "table": None},
        }))

        from ptnetinspector.output.non_json import Non_json
        with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
             patch('ptnetinspector.utils.ip_utils.get_csv_path', csv_path), \
             patch.object(NJ, 'get_csv_path', csv_path):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                Non_json.read_vulnerability_table("p", IPMode(True, True))
        return re.sub(r'\x1b\[[0-9;]*m', '', buf.getvalue())

    def test_result_sentences_follow_the_label(self, output):
        assert "[✗] 802.1Q tagged frames received, the port behaves as a trunk" in output
        assert "[✓] IPv4 devices NOT observed, the network reveals no addresses" in output

    def test_details_and_table_follow_the_sentence(self, output):
        assert "VLAN IDs: 10, 20" in output
        assert "00:11:22:00:00:01" in output

    def test_results_of_other_modes_are_not_printed(self, output):
        assert "Printed only in the NULL mode" not in output

    def test_no_codes_counters_or_tables(self, output):
        assert "PTV-" not in output
        assert "[1/" not in output
        assert "Vulnerability Summary" not in output
        assert "Vulnerability Matrix" not in output


class TestBriefResultLines:
    """Without -vv the original tests print one line per vulnerability, like the new tests."""

    def _output(self, temp_dir, brief, target_macs=None, mode="a"):
        import ptnetinspector.output.non_json as NJ
        import ptnetinspector.utils.csv_helpers as CH
        import io
        import contextlib
        import re

        csv_path = lambda name, iface=None: temp_dir / name
        with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
             patch.object(CH, 'get_tmp_path', lambda i=None: temp_dir):
            CH.create_csv()

        _write_csv(temp_dir / "vulnerability_net.csv", NET_FIELDS, [
            {'ID': 'Network', 'Mode': 'a,a+', 'IPver': '6', 'Code': 'PTV-NET-IDENT-6-MDNS-PTR',
             'Description': 'Network allows the delivery of IPv6 MDNS PTR packets', 'Label': '1'},
            {'ID': 'Network', 'Mode': 'a,a+', 'IPver': '6', 'Code': 'PTV-NET-IDENT-6-LLMNR-PTR',
             'Description': 'Network allows the delivery of IPv6 LLMNR PTR packets', 'Label': '0'},
            {'ID': 'Network', 'Mode': 'a,a+', 'IPver': '6', 'Code': 'PTV-NET-IDENT-6-LLMNR',
             'Description': 'Network allows the delivery of IPv6 LLMNR A, AAAA or ANY packets', 'Label': '2'},
            {'ID': 'Network', 'Mode': 'a,a+', 'IPver': '6', 'Code': 'PTV-NET-IDENT-6-WS',
             'Description': 'Network allows devices discovery with IPv6 WS-Discovery', 'Label': '0'},
        ])
        _write_csv(temp_dir / "vulnerability_mac.csv", MAC_FIELDS, [
            {'ID': '4', 'MAC': '00:11:22:00:00:04', 'Mode': 'a', 'IPver': '6',
             'Code': 'PTV-NET-IDENT-6-MDNS-PTRDEV', 'Description': 'Device responds to IPv6 MDNS PTR packets', 'Label': '1'},
            {'ID': '5', 'MAC': '00:11:22:00:00:05', 'Mode': 'a', 'IPver': '6',
             'Code': 'PTV-NET-IDENT-6-MDNS-PTRDEV', 'Description': 'Device responds to IPv6 MDNS PTR packets', 'Label': '0'},
            {'ID': '4', 'MAC': '00:11:22:00:00:04', 'Mode': 'a', 'IPver': '6',
             'Code': 'PTV-NET-IDENT-6-MDNSDEV', 'Description': 'Device responds to IPv6 MDNS A, AAAA or ANY packets', 'Label': '2'},
        ])
        (temp_dir / "test_results.json").write_text(_json.dumps({
            "6-SNOOPING": {"mode": "a", "label": 2, "sentence": "No IPv6 multicast traffic captured, MLD snooping cannot be determined",
                           "details": [], "table": None},
            "LOCAL": {"mode": "a", "label": 2, "sentence": "No DHCP data available, server addresses cannot be checked",
                      "details": ["Local entries of eth0: 1 sockets, 0 neighbours (table: -vv)"],
                      "table": {"headers": ["IP", "Type", "Entry"], "rows": [["IPv4", "Socket", "tcp LISTEN 0.0.0.0:22"]]},
                      "brief_table": False},
        }))

        from ptnetinspector.output.non_json import Non_json
        with patch('ptnetinspector.utils.path.get_tmp_path', lambda i=None: temp_dir), \
             patch('ptnetinspector.utils.ip_utils.get_csv_path', csv_path), \
             patch.object(NJ, 'get_csv_path', csv_path):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                Non_json.read_vulnerability_table(mode, IPMode(False, True), brief=brief, target_macs=target_macs)
        return re.sub(r'\x1b\[[0-9;]*m', '', buf.getvalue())

    def test_one_line_per_test_with_details_and_affected_devices(self, temp_dir):
        output = self._output(temp_dir, brief=True)

        assert output.count("[✗]") == 1
        assert "[✗] Network allows the delivery of IPv6 MDNS PTR packets" in output
        assert "        Device responds to IPv6 MDNS PTR packets\n" not in output
        assert "        Device responds to IPv6 MDNS A, AAAA or ANY packets: cannot be determined" in output
        assert "Finding" in output
        assert "Device responds to IPv6 MDNS PTR packets |" in output
        assert "[✓] Network does NOT allow devices discovery with IPv6 WS-Discovery" in output
        assert "[!] No IPv6 multicast traffic captured" in output
        assert "Tests: 1 vulnerable, 1 not vulnerable, 3 cannot be determined" in output

    def test_a_test_partly_undetermined_and_otherwise_clean_is_undetermined(self, temp_dir):
        """Green means everything was verified: a clean code beside an undetermined one gives [!], not ✓."""
        output = self._output(temp_dir, brief=True)

        assert "[!] Network allows the delivery of IPv6 LLMNR A, AAAA or ANY packets: cannot be determined" in output
        assert "        Network does NOT allow the delivery of IPv6 LLMNR PTR packets" in output
        assert "[✓] Network does NOT allow the delivery of IPv6 LLMNR PTR packets" not in output

    def test_results_about_the_whole_segment_are_left_out_under_target(self, temp_dir):
        """-target hides network findings; the results of the new tests are network results too."""
        for brief in (True, False):
            output = self._output(temp_dir, brief=brief, target_macs={"00:11:22:00:00:04"})

            assert "No IPv6 multicast traffic captured" not in output
            assert "Device responds to IPv6 MDNS PTR packets" in output

    def test_each_test_once_in_each_section_of_an_active_and_aggressive_run(self, temp_dir):
        """-t a a+ prints an active and an aggressive section; each test is listed once per section it belongs to."""
        active = self._output(temp_dir, brief=True, mode="a")
        aggressive = self._output(temp_dir, brief=True, mode="a+")

        assert active.count("Network allows the delivery of IPv6 MDNS PTR packets") == 1
        assert aggressive.count("Network allows the delivery of IPv6 MDNS PTR packets") == 1
        assert active.count("No IPv6 multicast traffic captured") == 1
        assert "No IPv6 multicast traffic captured" not in aggressive

    def test_a_table_kept_for_vv_is_left_out(self, temp_dir):
        assert "tcp LISTEN 0.0.0.0:22" not in self._output(temp_dir, brief=True)
        assert "Local entries of eth0: 1 sockets" in self._output(temp_dir, brief=True)

    def test_every_catalog_description_reads_as_a_clean_result(self):
        """A clean original result never repeats the vulnerable sentence."""
        from ptnetinspector.output.non_json import NEGATED_PREFIXES
        from ptnetinspector.utils.vuln_catalog import load_vuln_catalog

        own_tests = ("TRUNK", "DTP", "DTP-PROBE", "4-INVENTORY", "6-INVENTORY", "LOCAL", "4-SNOOPING", "6-SNOOPING", "4-ISOLATION", "6-ISOLATION", "VOICE-VLAN", "VOICE-VLAN-PROBE", "FHRP", "FHRP-PROBE", "4-MCAST-GROUPS", "6-MCAST-GROUPS", "4-MCAST-GROUPS-PROBE", "6-MCAST-GROUPS-PROBE", "4-DHCP", "6-DHCP", "MAC-FLOODING", "MAC-FLOODING-DOS", "ARP-SCAN", "WOL", "WOL-PROBE", "EAP-METHODS", "PORT-SECURITY", "4-IP-SOURCE-GUARD", "6-IP-SOURCE-GUARD", "4-TCP-HANDSHAKE", "6-TCP-HANDSHAKE", "4-DOUBLE-TAGGING", "6-DOUBLE-TAGGING")
        for entry in load_vuln_catalog().values():
            if entry["Test"].upper() in own_tests:
                continue
            assert any(entry["Description"].startswith(prefix) for prefix, _ in NEGATED_PREFIXES), entry["Description"]

    def test_new_and_original_tests_share_one_order(self, temp_dir):
        output = self._output(temp_dir, brief=True)

        assert output.index("[✗]") < output.index("[!]") < output.index("[✓]")

    def test_no_tables_summary_or_matrix(self, temp_dir):
        output = self._output(temp_dir, brief=True)

        assert "PTV-" not in output
        assert "[1/" not in output
        assert "[*] Vulnerability Summary" not in output
        assert "[*] Vulnerability Matrix" not in output

    def test_vv_keeps_the_original_tables(self, temp_dir):
        output = self._output(temp_dir, brief=False)

        assert "[1/6]" in output
        assert "[*] Vulnerability Summary" in output
        assert "[*] Vulnerability Matrix" in output
