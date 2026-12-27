# Cyberion-ThreatShield

## SOC Threat Detection and Incident Response Project

Cyberion-ThreatShield is a hands-on cybersecurity project focused on Security Operations Center (SOC) activities, including security log analysis, threat hunting, incident investigation, detection engineering, and incident response documentation.

The project demonstrates practical approaches to identifying suspicious activities, analyzing attack patterns, and developing structured response playbooks.

## Project Objectives

- Investigate suspicious security events and attack behaviors.
- Analyze security logs and indicators of compromise (IOCs).
- Map detected activities to the MITRE ATT&CK framework.
- Develop incident response playbooks.
- Document investigation findings and remediation recommendations.
- Understand detection tuning and false-positive reduction.

## Technologies and Tools

- Python
- Jupyter Notebook
- Windows Event Logs (EVTX)
- MITRE ATT&CK
- Sigma detection concepts
- Git and GitHub
- Markdown documentation

## Key Project Components

### 1. Security Log Analysis

- Analyze Windows Event Log metadata.
- Investigate suspicious authentication and endpoint activity.
- Identify potential attack indicators.
- Document investigation evidence.

### 2. Incident Investigations

Investigations follow a structured approach:

1. Alert trigger
2. Evidence collection
3. Log analysis
4. Threat investigation
5. Incident conclusion
6. Remediation recommendations

### 3. Incident Response Playbooks

The project includes playbooks for scenarios such as:

- PowerShell credential collection
- Suspicious credential collection
- LSASS credential dumping
- RDP tunneling and remote access

### 4. Threat Intelligence and IOC Research

- Research suspicious indicators.
- Analyze potential attack behaviors.
- Map techniques to MITRE ATT&CK.
- Document relevant threat intelligence.

### 5. Detection Engineering

- Study security event correlation.
- Document detection logic.
- Identify potential false positives.
- Develop detection tuning recommendations.

## Quick Navigation

- [Executive summary](EXECUTIVE-SUMMARY.md)
- [Investigation methodology](METHODOLOGY.md)
- [Final investigation report](reports/FINAL-REPORT.md)
- [IOC research](IOC-RESEARCH.md)
- [Detection tuning](DETECTION-TUNING.md)
- [Correlation rules](correlations/CORRELATION-RULES.md)
- [EVTX metadata notebook](EVTX_Metadata.ipynb)

## Repository Structure

```text
Cyberion-ThreatShield/
├── correlations/
│   └── CORRELATION-RULES.md
├── reports/
│   └── FINAL-REPORT.md
├── EVTX_Metadata.ipynb
├── DETECTION-TUNING.md
├── IOC-RESEARCH.md
├── METHODOLOGY.md
├── EXECUTIVE-SUMMARY.md
└── README.md
```

Additional incident response playbooks and investigation files are available throughout the repository.

## Skills Demonstrated

- SOC alert triage
- Security log analysis
- Windows event log investigation
- Threat hunting
- MITRE ATT&CK mapping
- Incident response
- Detection engineering
- Technical report writing
- Python-based security analysis

## Key Learning Outcomes

This project provides practical exposure to the SOC investigation lifecycle, from identifying suspicious activity to documenting evidence, analyzing potential threats, and recommending remediation actions.

## Final Project Report

For detailed investigations, findings, and recommendations, refer to:

[Final Investigation Report](reports/FINAL-REPORT.md)

## Disclaimer

This project is intended for educational and defensive cybersecurity purposes. Investigations and security analysis are performed using authorized or simulated environments.

## Author

**Cybersecurity and SOC Analyst Aspirant**
> A practical SOC portfolio demonstrating Windows security log analysis, threat hunting, MITRE ATT&CK mapping, incident response playbooks and detection engineering.
[GitHub Profile](https://github.com/bhanutejabatchu)
