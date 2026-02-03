# UnifonicHackathon_25
This repo is made for implementing an automated cyber threat intelligence using AI 
## Project Overview
This project deploys **TheHive 5** using Docker as a threat intelligence and incident response platform.  
It supports case creation, IOC (observable) management, and investigation workflows, forming the foundation for AI-assisted threat analysis and automated security operations.

## Current Status
Deployed TheHive 5 using Docker as the central case management and threat intelligence platform.

Configured authentication, role-based access control, and SOC analyst workflows.

Created and validated test cases within TheHive.

Ingested and tagged a malicious domain as an IOC (observable).

Validated manual SOC operations through case and IOC creation.

Implemented a Python-based automation pipeline that:

1. Reads simulated authentication/security logs.

2. Extracts Indicators of Compromise (IPs and malicious domains).

3. Automatically creates investigation cases in TheHive using its REST API.

4. Attaches extracted IOCs as observables with appropriate metadata.

5. Verified successful end-to-end execution from log ingestion to automated case creation.
## Next Steps
Integrate real-time or near-real-time security data sources, such as live authentication logs or Suricata/Zeek outputs.

Extend the existing parsing logic with an AI-assisted analysis layer to improve IOC extraction and classification from logs and threat reports.

Enrich extracted IOCs using external threat intelligence sources (e.g., IP/domain reputation services and open threat feeds).

Expand automation to update existing cases or create new cases in TheHive dynamically based on incoming threats.

Implement observable correlation across cases to identify recurring malicious infrastructure and campaign patterns.

Enhance visualization and reporting within TheHive to support faster analyst triage and decision-making.
# CTI_unifonic
# CTI_unifonic
# CTI_unifonic
