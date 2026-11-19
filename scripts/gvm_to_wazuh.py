#!/usr/bin/env python3
"""
Exports the latest completed OpenVAS / Greenbone Vulnerability Management (GVM)
scan report into newline-delimited JSON (NDJSON) format for Wazuh SIEM ingestion.
"""

import json
import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from gvm.connections import TLSConnection, UnixSocketConnection
from gvm.protocols.gmp import Gmp
from gvm.transforms import EtreeTransform

# --- Configuration (Override via Environment Variables) ---
GVM_CONNECTION_TYPE = os.getenv("GVM_CONN_TYPE", "unix")  # "unix" or "tls"
GVM_SOCKET_PATH = os.getenv("GVM_SOCKET_PATH", "/run/gvmd/gvmd.sock")
GVM_HOST = os.getenv("GVM_HOST", "127.0.0.1")
GVM_PORT = int(os.getenv("GVM_PORT", "9390"))

GVM_USERNAME = os.getenv("GVM_USERNAME", "admin")
GVM_PASSWORD = os.getenv("GVM_PASSWORD", "changeme")

WAZUH_OUTPUT_FILE = os.getenv("WAZUH_OUTPUT_FILE", "/var/log/openvas/scan_reports.json")
MIN_CVSS_SCORE = float(os.getenv("MIN_CVSS_SCORE", "4.0"))


def classify_severity(cvss: float) -> str:
    """Maps a numeric CVSS score to a severity label."""
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    if cvss > 0.0:
        return "Low"
    return "Log"


def parse_report_xml(report_xml: ET.Element) -> list[dict]:
    """Extracts vulnerability findings from a GVM XML report into flat dicts."""
    findings = []
    scan_timestamp = datetime.now(timezone.utc).isoformat()

    for result in report_xml.findall(".//results/result"):
        nvt = result.find("nvt")
        if nvt is None:
            continue

        cvss_text = nvt.findtext("cvss_base", default="0.0").strip()
        try:
            cvss_score = float(cvss_text)
        except ValueError:
            cvss_score = 0.0

        if cvss_score < MIN_CVSS_SCORE:
            continue

        cves = [
            ref.get("id")
            for ref in nvt.findall(".//refs/ref[@type='cve']")
            if ref.get("id")
        ]

        host_ip = result.findtext("host", default="unknown").strip()
        hostname = result.findtext("host/hostname", default="").strip()

        event = {
            "scanner": "OpenVAS",
            "timestamp": scan_timestamp,
            "result_id": result.get("id", ""),
            "host": host_ip,
            "hostname": hostname or host_ip,
            "port": result.findtext("port", default="general/tcp").strip(),
            "nvt_oid": nvt.get("oid", ""),
            "nvt_name": nvt.findtext("name", default="Unknown Vulnerability").strip(),
            "family": nvt.findtext("family", default="General").strip(),
            "cvss": cvss_score,
            "severity": classify_severity(cvss_score),
            "cves": cves,
            "description": result.findtext("description", default="").strip()[:500],
        }
        findings.append(event)

    return findings


def fetch_latest_report() -> list[dict]:
    """Authenticates to GVM and fetches the most recent completed report."""
    if GVM_CONNECTION_TYPE.lower() == "tls":
        connection = TLSConnection(hostname=GVM_HOST, port=GVM_PORT)
    else:
        connection = UnixSocketConnection(path=GVM_SOCKET_PATH)

    transform = EtreeTransform()

    with Gmp(connection=connection, transform=transform) as gmp:
        gmp.authenticate(GVM_USERNAME, GVM_PASSWORD)

        reports_xml = gmp.get_reports(filter_string="status=Done sort-reverse=date rows=1")
        report_node = reports_xml.find(".//report")

        if report_node is None:
            print("[!] No completed OpenVAS reports found.")
            return []

        report_id = report_node.get("id")
        print(f"[+] Fetching report ID: {report_id}")

        full_report = gmp.get_report(report_id=report_id, details=True)
        return parse_report_xml(full_report)


def write_to_wazuh_log(events: list[dict], output_path: str) -> None:
    """Appends one JSON object per line for Wazuh's JSON decoder."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "a", encoding="utf-8") as log_file:
        for event in events:
            log_file.write(json.dumps(event) + "\n")
    print(f"[+] Wrote {len(events)} findings to {output_path}")


if __name__ == "__main__":
    try:
        vulnerabilities = fetch_latest_report()
        if vulnerabilities:
            write_to_wazuh_log(vulnerabilities, WAZUH_OUTPUT_FILE)
    except Exception as exc:
        print(f"[ERROR] Failed to export OpenVAS report: {exc}", file=sys.stderr)
        sys.exit(1)
