\# 🛡️ Enterprise-Style SOC \& Vulnerability Management Home Lab



!\[Wazuh](https://shields.io)

!\[OpenVAS](https://shields.io)

!\[Fedora](https://shields.io)

!\[VirtualBox](https://shields.io)



\## 📌 Project Overview

This project demonstrates a hybrid, multi-endpoint Security Operations Center (SOC) and Vulnerability Management lab built across physical and virtualized environments. The lab integrates \*\*Wazuh SIEM\*\* for centralized log collection and threat detection with \*\*OpenVAS (Greenbone Vulnerability Management)\*\* for active vulnerability scanning, all tested against simulated attacks from \*\*Kali Linux\*\*.



\---



\## 🏗️ Lab Architecture



!\[Lab Architecture Diagram](docs/architecture-diagram.jpeg)



\### Components Breakdown



| System / Node | Role | Key Services \& Ports |

| :--- | :--- | :--- |

| \*\*Laptop 1 (Fedora Workstation)\*\* | Host OS \& Core Security Stack | • \*\*Wazuh SIEM Manager\*\* (Server, Indexer, Dashboard) — `Ports 1514, 1515, 443`<br>• \*\*OpenVAS / Greenbone\*\* (Greenbone Security Assistant) — `Port 9392` |

| \*\*Linux Server VM\*\* | Monitored Virtual Endpoint | • Hosted on Oracle VirtualBox<br>• \*\*Wazuh Agent\*\* forwarding system logs \& telemetry |

| \*\*Kali Linux VM\*\* | Red Team / Attack Simulation | • Hosted on Oracle VirtualBox<br>• Executes network scans (`Nmap`) and simulated attacks against targets |

| \*\*Laptop 2 (Windows 11)\*\* | External Physical Endpoint | • Connected via Local Network / Wi-Fi (`Ports 1514/1515`)<br>• \*\*Wazuh Agent\*\* + \*\*Norton 360\*\* endpoint protection |



\---



\## 🔄 Data \& Telemetry Flows



1\. \*\*Endpoint Telemetry (Virtual \& Physical):\*\*

&#x20;  \* Both the \*\*Linux Server VM\*\* (over VirtualBox virtual network) and \*\*Windows 11 Laptop\*\* (over local Wi-Fi) stream security events, authentication logs, and file integrity alerts to the Wazuh Manager via \*\*TCP/UDP ports 1514 and 1515\*\*.

2\. \*\*Vulnerability Scanning \& JSON Ingestion:\*\*

&#x20;  \* \*\*OpenVAS\*\* scans both the Linux Server VM and Windows 11 host for known CVEs and misconfigurations.

&#x20;  \* Scan results are exported into \*\*JSON format\*\* and ingested into the \*\*Wazuh Manager\*\*, allowing vulnerability data to be correlated alongside real-time host telemetry on a single dashboard.

3\. \*\*Adversary Simulation \& Detection:\*\*

&#x20;  \* \*\*Kali Linux\*\* conducts active reconnaissance and simulated attacks against the Windows 11 and Linux Server targets.

&#x20;  \* Defensive detections are validated across \*\*Wazuh SIEM\*\* (brute-force alerts, port scan detection, anomaly rules) and \*\*Norton 360\*\* on Windows.



\---



\## 🛠️ Key Configurations Included



\* \*\*`/wazuh-config/ossec.conf.snippet`\*\*: Configures Wazuh's `localfile` log collector to monitor OpenVAS JSON report outputs.

\* \*\*`/wazuh-config/local\_rules.xml`\*\*: Custom XML rules to trigger high-severity alerts when OpenVAS detects critical CVEs (`CVSS >= 7.0`).

\* \*\*`/scripts/gvm\_to\_wazuh.py`\*\*: Python script utilizing `python-gvm` to automate pulling scan reports and formatting them as single-line JSON events for Wazuh ingestion.



\---



\## 🚀 Future Improvements

\* \[ ] Automate OpenVAS-to-Wazuh report ingestion via a scheduled `systemd` timer.

\* \[ ] Configure Wazuh Active Response to automatically block Kali Linux's IP upon detecting SSH brute-force attempts.

\* \[ ] Add Sysmon on the Windows 11 laptop for deeper process-creation visibility.



