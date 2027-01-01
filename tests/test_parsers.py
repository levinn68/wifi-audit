"""Unit tests for wifi-audit v2.0 parsers, channel analyzer, and security scoring."""

import unittest

from modules.core import classify_security, lookup_vendor, split_nmcli_line
from modules.reporter import evaluate_audit, render_html_report
from modules.scanner import analyze_channels, parse_airport_scan, parse_netsh_scan, parse_nmcli_scan


class TestParsersAndAudit(unittest.TestCase):
    def test_split_nmcli_escaped_colons(self):
        line = r"yes:My\:Home\:WiFi:AA\:BB\:CC\:DD\:EE\:FF:6:82:WPA2"
        parts = split_nmcli_line(line)
        self.assertEqual(parts[0], "yes")
        self.assertEqual(parts[1], "My:Home:WiFi")
        self.assertEqual(parts[2], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(parts[3], "6")
        self.assertEqual(parts[4], "82")
        self.assertEqual(parts[5], "WPA2")

    def test_parse_nmcli_scan(self):
        sample = (
            "yes:RumahKu:00\\:1D\\:0F\\:11\\:22\\:33:6:88:WPA2\n"
            "no:FreeCafe:04\\:95\\:E6\\:44\\:55\\:66:1:45:--\n"
        )
        nets = parse_nmcli_scan(sample)
        self.assertEqual(len(nets), 2)
        self.assertTrue(nets[0].active)
        self.assertEqual(nets[0].bssid, "00:1d:0f:11:22:33")
        self.assertEqual(nets[0].vendor, "TP-Link")
        self.assertEqual(nets[1].risk, "CRITICAL")
        self.assertEqual(nets[1].vendor, "Tenda")

    def test_parse_netsh_scan_preserves_auth_across_bssids(self):
        sample = """
SSID 1 : IndiHome_Test
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 00:19:c6:aa:bb:cc
         Signal             : 90%
         Radio type         : 802.11n
         Channel            : 6
    BSSID 2                 : 00:19:c6:aa:bb:cd
         Signal             : 60%
         Radio type         : 802.11ac
         Channel            : 149
"""
        nets = parse_netsh_scan(sample)
        self.assertEqual(len(nets), 2)
        self.assertEqual(nets[0].security, "WPA2-Personal")
        self.assertEqual(nets[1].security, "WPA2-Personal")
        self.assertEqual(nets[0].band, "2.4GHz")
        self.assertEqual(nets[1].band, "5GHz")
        self.assertEqual(nets[0].vendor, "ZTE")

    def test_parse_airport_scan(self):
        sample = (
            "                            SSID BSSID             RSSI CHANNEL HT CC SECURITY\n"
            "                        Office5G 4c:5e:0c:12:34:56 -52  36,+1   Y  ID WPA2(PSK/AES/AES)\n"
        )
        nets = parse_airport_scan(sample)
        self.assertEqual(len(nets), 1)
        self.assertEqual(nets[0].ssid, "Office5G")
        self.assertEqual(nets[0].channel, 36)
        self.assertEqual(nets[0].vendor, "MikroTik")

    def test_channel_analyzer_and_audit_report(self):
        sample = (
            "yes:CorpWiFi:00\\:1D\\:0F\\:11\\:22\\:33:6:95:WPA2\n"
            "no:CorpWiFi:00\\:1D\\:0F\\:11\\:22\\:34:6:90:--\n"
            "no:Neighbor:04\\:95\\:E6\\:44\\:55\\:66:1:80:WPA2\n"
        )
        nets = parse_nmcli_scan(sample)
        ch = analyze_channels(nets)
        self.assertEqual(ch["best_24"], 11)

        report = evaluate_audit(nets, {"issues": [], "wan_ping": {"reachable": True, "avg_ms": 18}}, [])
        self.assertTrue(any("Evil Twin" in f["title"] for f in report["findings"]))
        html_out = render_html_report(report)
        self.assertIn("wifi-audit", html_out)
        self.assertIn("CorpWiFi", html_out)

    def test_helpers(self):
        self.assertEqual(classify_security("WPA3-SAE")[1], "LOW")
        self.assertEqual(lookup_vendor("DC:A6:32:11:22:33"), "Raspberry Pi")


if __name__ == "__main__":
    unittest.main()
