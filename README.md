# UnifonicHackathon_25
This repo is made for implementing an automated cyber threat intelligence using AI 
## Project Overview
This project deploys **TheHive 5** using Docker as a threat intelligence and incident response platform.  
It supports case creation, IOC (observable) management, and investigation workflows, forming the foundation for AI-assisted threat analysis and automated security operations.

## Current Status
- TheHive 5 deployed via Docker
- SOC analyst workflow initialized
- Test case created
- Malicious domain IOC ingested and tagged
## Next Steps
- Integrate real-time or near-real-time security data sources (e.g., authentication logs, Suricata or Zeek outputs).
- Implement an AI layer to automatically extract Indicators of Compromise (IOCs) from logs and threat reports.
- Enrich extracted IOCs using external threat intelligence sources (e.g., reputation checks, known threat feeds).
- Automatically create or update cases in TheHive based on detected threats.
- Correlate observables across cases to identify recurring infrastructure or attack patterns.
- Enhance visualization and reporting to support faster analyst decision-making.
