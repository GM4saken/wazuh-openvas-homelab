## 🛡️ Home SOC & Vulnerability Management Lab (Wazuh + OpenVAS)
 
A home security operations center (SOC) and penetration testing lab built around **Wazuh SIEM**, **OpenVAS/Greenbone**, and **Kali Linux** across two physical laptops and virtualized environments.

## Overview

This project documents a home-lab design for centralized security monitoring and vulnerability assessment. A primary workstation hosts the central SIEM and virtualized testing environments, while a Windows 11 laptop acts as an endpoint for monitoring and testing.

---

## Architecture Components

### 1. Laptop 1: Fedora Workstation (Host OS)
* **Wazuh SIEM Manager**: Runs the core Wazuh Server, Indexer, and Dashboard.
  * **Ports**: `1514` (Agent communication), `1515` (Agent enrollment), `443` (Web Dashboard).
* **Oracle VirtualBox**: Hosts isolated virtual machines connected via a virtual network.
  * **Linux Server VM**: Target Linux endpoint running a **Wazuh Agent** to forward system logs and telemetry to the SIEM Manager.
  * **Kali Linux VM**: Dedicated attacker and testing machine equipped with **OpenVAS / Greenbone** (accessible on Port `9392`) for vulnerability assessments.

### 2. Laptop 2: Personal Laptop (Windows 11)
* **Wazuh Agent**: Collects Windows event logs, security telemetry, and endpoint activity, forwarding them over the local Wi-Fi network to the Wazuh Manager.
* **Norton 360**: Active endpoint antivirus/security suite used to observe defense-in-depth behavior and alert generation alongside Wazuh during simulated attacks.

![Lab Architecture](architecture-diagram.jpeg)

---

## Network & Data Flows

| Source | Destination | Protocol / Ports | Data / Purpose |
| :--- | :--- | :--- | :--- |
| **Linux Server VM** | Wazuh SIEM Manager | Virtual Network (`1514`, `1515`) | System logs & host telemetry |
| **Kali Linux VM** | Wazuh SIEM Manager | Virtual Network (`1514`, `1515`) | Logs & telemetry |
| **Kali Linux VM (OpenVAS)** | Wazuh SIEM Manager | Virtual Network | Vulnerability scan reports (`JSON`) |
| **Kali Linux VM** | Windows 11 Laptop | Local Network / Wi-Fi | Vulnerability scans & simulated attacks |
| **Windows 11 Laptop** | Wazuh SIEM Manager | Local Network / Wi-Fi (`1514`, `1515`) | Windows logs & security telemetry |

---

## Key Objectives & Use Cases

* **Centralized Log Management**: Aggregate logs from both Linux (VM) and Windows (bare-metal) endpoints into a single Wazuh dashboard.
* **Vulnerability Management**: Export a Greenbone/GVM report as JSON, convert its findings to Wazuh JSON-lines events, and have the Wazuh manager monitor the generated log.
* **Attack Detection & Purple Teaming**: The lab design includes simulated-attack detection; this repository does not provide attack tooling or verify detections.

---

## Getting Started (High-Level Setup)

1. **Deploy Wazuh**: Install the Wazuh Server, Indexer, and Dashboard on the Fedora Workstation host and ensure ports `1514`, `1515`, and `443` are permitted through the host firewall.
2. **Configure VirtualBox Networking**: Set up a bridged or host-only/NAT network configuration allowing VMs to communicate with both the Fedora host and the local LAN.
3. **Enroll Agents**: Install and register the Wazuh Agent on the Linux Server VM and the Windows 11 laptop pointing to the Fedora host's IP address.
4. **Configure OpenVAS Integration**: Set up Greenbone/OpenVAS on the Kali Linux VM (`Port 9392`), export a report in JSON, and transfer that export to the machine where the converter runs. The converter outputs newline-delimited JSON for Wazuh ingestion.

### Convert OpenVAS JSON Reports

`scripts/gvm_to_wazuh.py` requires Python 3.10 or later and uses only the Python standard library. It accepts a JSON report export containing findings under `report.results` (or `results`) and converts them to Wazuh-compatible JSON-lines events.

On the Wazuh manager, create `/var/log/openvas` and make it writable by the account running the script (and readable by Wazuh). Copy the GVM JSON export to the machine where the script runs, then write the converted results to the Wazuh monitored path:

```bash
python3 scripts/gvm_to_wazuh.py scan_report.json -o /var/log/openvas/scan_reports.json
```

The input can also be piped on standard input and output can be sent to standard output:

```bash
cat scan_report.json | python3 scripts/gvm_to_wazuh.py
```

The generated file is newline-delimited JSON (one event per line); use `python3 -m json.tool` on the source report to validate its JSON syntax, and check the generated file with `python3 -c 'import json; [json.loads(line) for line in open("/var/log/openvas/scan_reports.json")]'`.

This integration is limited to JSON exports with the documented finding shape; Greenbone report layouts vary by export format and version, so verify that an export matches before processing it. The script should be run against authorized scan exports only.

## Automated Code Checks

The **Daily code checks** GitHub Actions workflow validates the Python tooling automatically:

* Runs daily at 11:00 UTC and can also be started manually with **Run workflow**.
* Checks out the repository and uses Python 3.10.
* Compiles all Python scripts with `python -m compileall -q scripts`.
* Runs the unit tests with `python -m unittest discover -s scripts -p "test_*.py" -v`.

The workflow configuration is available at [`.github/workflows/daily-code-checks.yml`](.github/workflows/daily-code-checks.yml).

## ⚠️ Disclaimer
This project is intended for educational use in an authorized lab environment. Do not run vulnerability assessments or other testing against any system without explicit authorization.

## 📄 License
Distributed under the MIT License. See `LICENSE` for more information.

