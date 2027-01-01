"""Full automated Wi-Fi security & health audit with JSON and glassmorphism HTML reports."""

from __future__ import annotations

import datetime
import html
import json
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path

from modules.core import C, OS_HUMAN, VERSION, c, classify_security, head, info, ok, os_family, warn
from modules.diagnostics import run_diagnostics
from modules.scanner import Network, analyze_channels, discover_devices, scan_networks


def evaluate_audit(nets: list[Network], diag: dict, devices: list[dict]) -> dict:
    """Compute security score (0..100), findings, evil-twin heuristics, and recommendations."""
    score = 100
    findings: list[dict] = []

    open_nets = [n for n in nets if n.risk == "CRITICAL"]
    high_nets = [n for n in nets if n.risk == "HIGH"]
    active_net = next((n for n in nets if n.active), None)

    if active_net:
        _, risk, pen = classify_security(active_net.security)
        score -= pen
        if risk in ("CRITICAL", "HIGH"):
            findings.append(
                {
                    "severity": risk,
                    "title": f"Jaringan aktif ({active_net.ssid}) memakai enkripsi lemah ({active_net.security})",
                    "recommendation": "Ganti keamanan router ke WPA2-AES atau WPA3-SAE dan matikan WPS.",
                }
            )
    elif open_nets:
        score -= min(20, len(open_nets) * 5)

    if open_nets:
        findings.append(
            {
                "severity": "HIGH",
                "title": f"{len(open_nets)} jaringan Open/WEP terdeteksi di sekitar",
                "recommendation": "Hindari terhubung ke jaringan tanpa enkripsi tanpa VPN.",
            }
        )
    if high_nets:
        findings.append(
            {
                "severity": "MEDIUM",
                "title": f"{len(high_nets)} jaringan masih memakai WPA1 lama",
                "recommendation": "Upgrade router ke WPA2-AES (CCMP) atau WPA3.",
            }
        )

    # Evil Twin / inconsistent security heuristic: same SSID with mixed security types
    ssid_secs: dict[str, set[str]] = defaultdict(set)
    for n in nets:
        if n.ssid and n.ssid != "<hidden>":
            lbl, _, _ = classify_security(n.security)
            ssid_secs[n.ssid].add(lbl)
    for ssid, secs in ssid_secs.items():
        if len(secs) > 1 and ("OPEN" in secs or "WEP" in secs):
            score -= 15
            findings.append(
                {
                    "severity": "CRITICAL",
                    "title": f"Potensi Evil Twin / Rogue AP pada SSID '{ssid}' ({', '.join(sorted(secs))})",
                    "recommendation": "Verifikasi BSSID resmi router kamu sebelum terhubung.",
                }
            )

    # Diagnostics penalties
    for iss in diag.get("issues", []):
        score -= 8
        findings.append(
            {
                "severity": "MEDIUM",
                "title": iss,
                "recommendation": "Cek kanal Wi-Fi (wifi-audit analyze), posisi router, atau ganti DNS ke 1.1.1.1.",
            }
        )

    score = max(0, min(100, score))
    grade = "A" if score >= 85 else ("B" if score >= 70 else ("C" if score >= 50 else "D"))
    channels = analyze_channels(nets) if nets else {}

    return {
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "tool_version": VERSION,
        "os": OS_HUMAN[os_family()],
        "score": score,
        "grade": grade,
        "summary": {
            "networks_found": len(nets),
            "critical_or_high": len(open_nets) + len(high_nets),
            "lan_devices": len(devices),
            "recommended_ch_24": channels.get("best_24"),
            "recommended_ch_5": channels.get("best_5"),
        },
        "findings": findings,
        "channels": channels,
        "diagnostics": diag,
        "devices": devices,
        "networks": [asdict(n) for n in nets],
    }


def render_html_report(report: dict) -> str:
    """Generate a self-contained dark glassmorphism HTML dashboard (zero external assets)."""
    score = report["score"]
    grade = report["grade"]
    s_col = "#34d399" if score >= 85 else ("#fbbf24" if score >= 60 else "#f87171")

    finding_rows = ""
    for f in report["findings"]:
        sev = html.escape(f["severity"])
        badge_col = "#ef4444" if sev == "CRITICAL" else ("#f97316" if sev == "HIGH" else "#eab308")
        finding_rows += (
            f"<div class='finding'>"
            f"<span class='badge' style='background:{badge_col}22;color:{badge_col};border:1px solid {badge_col}55'>{sev}</span>"
            f"<div><strong>{html.escape(f['title'])}</strong><p>{html.escape(f['recommendation'])}</p></div>"
            f"</div>"
        )
    if not finding_rows:
        finding_rows = "<p class='ok'>Tidak ditemukan masalah keamanan atau performa kritis.</p>"

    net_rows = ""
    for n in report["networks"][:40]:
        net_rows += (
            f"<tr>"
            f"<td>{'★ ' if n['active'] else ''}{html.escape(n['ssid'])}</td>"
            f"<td><code>{html.escape(n['bssid'])}</code></td>"
            f"<td>{n['channel']} ({html.escape(n['band'])})</td>"
            f"<td>{n['signal']}%</td>"
            f"<td>{html.escape(n['security'])}</td>"
            f"<td>{html.escape(n['risk'])}</td>"
            f"<td>{html.escape(n['vendor'])}</td>"
            f"</tr>"
        )

    dev_rows = ""
    for d in report["devices"][:50]:
        dev_rows += (
            f"<tr><td><code>{html.escape(d['ip'])}</code></td>"
            f"<td><code>{html.escape(d['mac'])}</code></td>"
            f"<td>{html.escape(d['vendor'])}</td>"
            f"<td>{html.escape(d['state'])}</td></tr>"
        )

    wan = report["diagnostics"].get("wan_ping") or {}
    gw = report["diagnostics"].get("gateway_ping") or {}
    wan_ms = f"{wan.get('avg_ms', 'N/A')} ms" if wan.get("reachable") else "Unreachable"
    gw_ms = f"{gw.get('avg_ms', 'N/A')} ms" if gw.get("reachable") else "N/A"

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wi-Fi Audit Report — {html.escape(report['generated_at'])}</title>
<style>
  :root {{ --bg:#070b14; --card:rgba(255,255,255,0.05); --border:rgba(255,255,255,0.12); --text:#e2e8f0; --muted:#94a3b8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; background:radial-gradient(circle at 20% 0%,#162447,var(--bg) 55%); color:var(--text); padding:28px; }}
  .wrap {{ max-width:1120px; margin:0 auto; }}
  .hero {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:20px; padding:24px 28px; border-radius:20px; background:var(--card); border:1px solid var(--border); backdrop-filter:blur(16px); }}
  .score {{ font-size:48px; font-weight:800; color:{s_col}; line-height:1; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin:20px 0; }}
  .kpi {{ padding:18px; border-radius:16px; background:var(--card); border:1px solid var(--border); }}
  .kpi .lbl {{ font-size:12px; text-transform:uppercase; color:var(--muted); letter-spacing:.06em; }}
  .kpi .val {{ font-size:24px; font-weight:700; margin-top:6px; }}
  .card {{ padding:22px; border-radius:18px; background:var(--card); border:1px solid var(--border); margin-top:18px; overflow-x:auto; }}
  h2 {{ margin:0 0 14px; font-size:18px; }}
  .finding {{ display:flex; gap:12px; align-items:flex-start; padding:12px; border-radius:12px; background:rgba(255,255,255,0.03); margin-bottom:10px; }}
  .finding p {{ margin:4px 0 0; color:var(--muted); font-size:13px; }}
  .badge {{ font-size:11px; font-weight:700; padding:4px 8px; border-radius:8px; white-space:nowrap; }}
  .ok {{ color:#34d399; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:10px 8px; border-bottom:1px solid rgba(255,255,255,0.07); }}
  th {{ color:var(--muted); font-weight:600; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#93c5fd; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1 style="margin:0;font-size:24px;">wifi-audit v{html.escape(report['tool_version'])} — Security & Health Report</h1>
      <div style="color:var(--muted);margin-top:6px;">{html.escape(report['generated_at'])} · {html.escape(report['os'])}</div>
    </div>
    <div style="text-align:right;">
      <div class="score">{score}<span style="font-size:20px;color:var(--muted)">/100</span></div>
      <div style="color:var(--muted);font-size:13px;">Grade <strong>{grade}</strong></div>
    </div>
  </div>

  <div class="grid">
    <div class="kpi"><div class="lbl">AP Terdeteksi</div><div class="val">{report['summary']['networks_found']}</div></div>
    <div class="kpi"><div class="lbl">Perangkat LAN</div><div class="val">{report['summary']['lan_devices']}</div></div>
    <div class="kpi"><div class="lbl">Gateway / WAN Ping</div><div class="val">{gw_ms} / {wan_ms}</div></div>
    <div class="kpi"><div class="lbl">Kanal Rekomendasi</div><div class="val">CH {report['summary']['recommended_ch_24'] or '-'} / {report['summary']['recommended_ch_5'] or '-'}</div></div>
  </div>

  <div class="card">
    <h2>Temuan & Rekomendasi</h2>
    {finding_rows}
  </div>

  <div class="card">
    <h2>Jaringan Wi-Fi Sekitar</h2>
    <table>
      <thead><tr><th>SSID</th><th>BSSID</th><th>Kanal</th><th>Sinyal</th><th>Keamanan</th><th>Risk</th><th>Vendor</th></tr></thead>
      <tbody>{net_rows or '<tr><td colspan="7">Tidak ada data scan.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Perangkat Aktif di LAN (ARP)</h2>
    <table>
      <thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Status</th></tr></thead>
      <tbody>{dev_rows or '<tr><td colspan="4">Tidak ada perangkat terdeteksi.</td></tr>'}</tbody>
    </table>
  </div>
</div>
</body>
</html>"""


def cmd_audit(args) -> None:
    info("Menjalankan Full Wi-Fi Audit (Scan + Spektrum + Diagnostik + LAN)...")
    nets = scan_networks()
    diag = run_diagnostics(count=4)
    devices = discover_devices()
    report = evaluate_audit(nets, diag, devices)

    s_col = C.G if report["score"] >= 85 else (C.Y if report["score"] >= 60 else C.R)
    head(f"\nSkor Kesehatan & Keamanan Wi-Fi: {c(s_col)}{report['score']}/100 (Grade {report['grade']}){c(C.D)}")
    print(
        f"  AP Terdeteksi : {report['summary']['networks_found']}  |  "
        f"Perangkat LAN : {report['summary']['lan_devices']}  |  "
        f"Rekomendasi Kanal : 2.4GHz CH {report['summary']['recommended_ch_24']} / "
        f"5GHz CH {report['summary']['recommended_ch_5']}"
    )

    if report["findings"]:
        head("\nTemuan Utama:")
        for f in report["findings"]:
            warn(f"[{f['severity']}] {f['title']}")
            print(f"    -> {f['recommendation']}")
    else:
        ok("Tidak ada masalah keamanan/performa kritis ditemukan.")

    if getattr(args, "json", None):
        Path(args.json).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        ok(f"Laporan JSON disimpan: {args.json}")
    if getattr(args, "html", None):
        Path(args.html).write_text(render_html_report(report), encoding="utf-8")
        ok(f"Laporan HTML disimpan: {args.html}")
