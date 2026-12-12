# AegisFlow Privacy Policy

**Last Updated:** December 12, 2026  
**Application:** AegisFlow — Zero-Egress SOC War Room & Compliance Autopilot  
**Developer / Support Contact:** Karthik P (`loyolaignatiuskarthik@gmail.com`)  
**Source Repository:** https://github.com/Karthikjr48/aegisflow

---

## 1. Zero External Data Egress Architecture (`Runs on Atlassian`)

AegisFlow is built natively on **Atlassian Forge** (`Runs on Atlassian` eligible) with **no external egress permissions** declared in `manifest.yml`.

- All security incident analysis, blast radius scoring, MITRE ATT&CK classification, Containment Playbook tracking, and Confluence postmortem generation execute entirely inside Atlassian-hosted Forge compute.
- Zero Jira issue contents, Confluence page contents, OAuth/session logs, or user details are transmitted to, stored on, or processed by any third-party external server outside Atlassian's trust boundary.

## 2. Data Accessed & Stored

Within your authorized Atlassian site, AegisFlow accesses only the scopes approved during app installation:

- **Jira & Jira Service Management (`read:jira-work`, `write:jira-work`, `read:jira-user`):** Reads security incident details, creates SLA containment subtasks, posts structured internal RCA comments, and updates workflow transitions when invoked.
- **Confluence (`read:page:confluence`, `write:page:confluence`, `read:space:confluence`, `search:confluence`):** Matches existing security runbooks and creates formatted incident postmortem pages.
- **Atlassian Teamwork Graph (`read:graph:*`):** Resolves related work items and recommended incident responders strictly within the tenant boundary.
- **Atlassian Forge Key-Value Store (`@forge/kvs`, `storage:app`):** Stores encrypted-at-rest tenant-scoped triage summaries, residual risk states, mitigation checkbox status, and MTTR audit timeline events inside Atlassian Forge Storage.

## 3. Data Retention & Deletion

All stored triage data resides inside your Atlassian site's Forge app storage (`@forge/kvs`) and is automatically isolated per site and environment. Uninstalling the AegisFlow app from your Atlassian site removes future access and allows Atlassian's standard Forge storage lifecycle to govern stored keys.

## 4. Contact

For questions, security disclosures, or support requests, contact **Karthik P** at `loyolaignatiuskarthik@gmail.com` or open an issue at https://github.com/Karthikjr48/aegisflow/issues.
