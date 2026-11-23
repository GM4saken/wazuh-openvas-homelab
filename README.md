## 🛡️Home Cybersecurity & SIEM Lab Architecture
 
A home security operations center (SOC) and penetration testing lab built around **Wazuh SIEM**, **OpenVAS/Greenbone**, and **Kali Linux** across two physical laptops and virtualized environments.

## Overview

This project demonstrates end-to-end security monitoring, vulnerability scanning, and simulated attack detection. A primary workstation hosts the central SIEM and virtualized testing environments, while a secondary Windows endpoint acts as a monitored target with endpoint protection active.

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
* **Vulnerability Management**: Run automated vulnerability scans from Kali Linux (OpenVAS) against the Windows 11 host and ingest JSON scan reports directly into Wazuh.
* **Attack Detection & Purple Teaming**: Execute simulated attacks from Kali Linux against the Windows 11 machine to analyze how Norton 360 responds and verify rule triggers/alerts inside Wazuh.

---

## Getting Started (High-Level Setup)

1. **Deploy Wazuh**: Install the Wazuh Server, Indexer, and Dashboard on the Fedora Workstation host and ensure ports `1514`, `1515`, and `443` are permitted through the host firewall.
2. **Configure VirtualBox Networking**: Set up a bridged or host-only/NAT network configuration allowing VMs to communicate with both the Fedora host and the local LAN.
3. **Enroll Agents**: Install and register the Wazuh Agent on the Linux Server VM and the Windows 11 laptop pointing to the Fedora host's IP address.
4. **Configure OpenVAS Integration**: Set up Greenbone/OpenVAS on the Kali Linux VM (`Port 9392`) and configure JSON report exports to feed into Wazuh for centralized vulnerability tracking.

### Convert OpenVAS JSON Reports

Convert an exported Greenbone/OpenVAS JSON report to Wazuh JSON-lines format:

```bash
python3 scripts/gvm_to_wazuh.py scan_report.json -o /var/log/openvas/scan_reports.json
```

Standard input and standard output are also supported by omitting the input and output arguments.

## ⚠️ Disclaimer
This project is strictly for educational purposes and demonstrates end-to-end security monitoring, vulnerability scanning, and simulated attack detection.
All testing was conducted exclusively within an isolated, self-owned lab environment consisting of a primary SIEM workstation and a monitored Windows endpoint.
Do not use these techniques against any system without explicit authorization; the author assumes no liability for any misuse.

## 📄 License
Distributed under the MIT License. See `LICENSE` for more information.

