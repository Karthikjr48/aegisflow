# AegisFlow — Codegeist 2026 Submission & Demo Guide

Complete Devpost copy, judge testing instructions, and a 2.5-minute video demo script for **AegisFlow — Zero-Egress SOC War Room & Compliance Autopilot**.

---

## 1. Devpost Submission Copy (Ready to Paste)

### Project Name
`AegisFlow: Zero-Egress SOC War Room & Compliance Autopilot`

### Short Tagline (Elevator Pitch)
Zero-egress AI SOC War Room built natively on Atlassian Forge (`Runs on Atlassian`) — turning Jira, Confluence, Teamwork Graph & Rovo MCP into an autonomous security operations center.

### Built With (Tags)
`atlassian-forge` `rovo` `jira` `jira-service-management` `confluence` `teamwork-graph` `forge-llm` `ui-kit-2` `mcp` `typescript` `runs-on-atlassian`

### Inspiration
Security Operations Center (SOC) teams face alert fatigue across Jira Service Management queues while strict compliance rules (`SOC2`, `ISO 27001`, `NIST SP 800-61`) prohibit sending sensitive OAuth tokens, breach telemetry, and customer incident details to third-party external LLM endpoints. **AegisFlow** keeps 100% of security reasoning, blast radius scoring, runbook correlation, and compliance reporting strictly inside Atlassian's trust boundary (`Runs on Atlassian` — zero external data egress).

### What It Does
- **Autonomous Jira Incident Triage (`avi:jira:created:issue`):** Automatically detects incoming security incidents (while safely skipping containment subtasks), scores **Blast Radius (0–100)**, classifies **MITRE ATT&CK** tactics/techniques and compliance controls, and posts an executive ADF RCA comment (with JSM `sd.public.comment` internal visibility).
- **Native UI Kit 2 Threat Panel (`jira:issuePanel`):**
  - Live **Residual Blast Radius** progress gauge backed by interactive **Containment Mitigation Checkboxes** persisted in `@forge/kvs` — checking off controls recalculates residual risk in real time and advances the **NIST SP 800-61 `ProgressTracker`**.
  - **1-Click Closed-Loop Automation:** Spawn SLA-ranked containment Jira subtasks, post structured RCA notes & transition ticket status, and publish formatted **Confluence REST v2 Postmortem pages** linked back to Jira.
  - **Teamwork Graph & Confluence Runbook Matching:** Correlates recommended responders via `requestTeamworkGraph` / `requestGraph` alongside matched Confluence SOP pages.
  - **Audit & CISO Brief Tab:** Displays zero-egress boundary telemetry (`0 Outbound Network Calls`), immutable MTTR lifecycle events, and a copy-ready Markdown CISO status brief.
- **Full-Screen SOC War Room (`jira:projectPage`):**
  - Real-time KPI tiles, **Severity Distribution `DonutChart`**, **Blast Radius `BarChart`**, **MITRE ATT&CK Tactic Posture `BarChart`**, and filterable `DynamicTable`.
  - **1-Click SIEM Threat Simulator (`Simulate Threat` modal):** Lets evaluators launch realistic scenarios (OAuth Token Replay, Ransomware Lateral Movement, S3 Data Exfiltration, SQL Injection) directly into Jira with instant automated triage.
  - **Incident Forensics Drill-Down Modal (`Inspect`):** Inspect blast radius, MITRE mapping, commander, runbooks, and execute playbooks without leaving the War Room.
- **Rovo AI Agent & Atlassian MCP Server (`rovo:agent` + `rovo:mcp` + `SKILL.md`):** Exposes 6 security workflow actions (`list-incidents-action`, `analyze-incident-action`, `search-runbooks-action`, `update-jira-action`, `spawn-subtasks-action`, `publish-postmortem-action`).

### How We Built It
- **Platform:** Atlassian Forge (`nodejs22.x`), Native UI Kit 2 (`@forge/react`, `@forge/bridge`), **Zero External Egress (`Runs on Atlassian` eligible)**.
- **AI & Failover Engine:** Atlassian-hosted Claude (`@forge/llm` `llm` module) paired with our built-in deterministic Zero-Egress Security Core fallback (`src/services/aiEngine.ts`), ensuring uninterrupted triage even on workspaces without active LLM billing.
- **Data & Graph Integration:** Jira REST API v3, Confluence REST API v2 (`/wiki/api/v2/pages` Storage XHTML & SOP indexing), `@forge/kvs` persistence, and `api.asUser().requestTeamworkGraph(...)` / `requestGraph(...)`.

### Challenges We Ran Into
1. **Confluence Runbook Retrieval Across Spaces:** Handling permission/CQL variance across v1 search vs REST v2 `/wiki/api/v2/pages?body-format=storage` plus normalizing duplicate `/wiki/wiki/` URL prefixes via a shared `buildConfluenceWebUrl()` helper.
2. **JSM Internal Note & Trigger Recursion Safety:** Ensuring automated RCA notes render cleanly as internal agent notes in Jira Service Management (`sd.public.comment`), and guarding the `avi:jira:created:issue` trigger against recursing on AegisFlow-spawned containment subtasks.
3. **100% Native UI Kit 2 Architecture:** Migrating UI surfaces to `@forge/react` (`render: native`) with ADS design tokens, `ModalTransition`, `ProgressTracker`, `DynamicTable`, `DonutChart`, and `BarChart`.

### Accomplishments We Are Proud Of
- Verified **`Runs on Atlassian`** eligibility with zero outbound network permissions in `manifest.yml`.
- End-to-end live closed-loop execution verified across Jira, JSM, and Confluence (`SOC-2` mitigation check persistence, `SOC-3..SOC-6` containment subtasks, Confluence Postmortem page publishing, and `SOC-7` SIEM threat simulation).

---

## 2. Testing Instructions for Judges (Include in Devpost)

1. Install AegisFlow into a Jira / JSM project (plus Confluence on the same site) using the installation link.
2. Open the project sidebar -> **Apps -> AegisFlow SOC Command Center**.
3. Click **Simulate Threat** -> choose **Cloud IAM Key Leak & S3 Data Exfiltration** (or any preset) -> click **Launch Simulated Incident** to watch a real Jira incident get created and triaged automatically.
4. Click **Inspect** on the newly created incident row to review Blast Radius, NIST stage, MITRE ATT&CK tags, Teamwork Graph responder, and matched Confluence SOPs inside the Forensics modal.
5. Open the Jira ticket directly and expand **AegisFlow Threat Panel**:
   - Open **Containment Plan**, toggle mitigation checkboxes ON, and watch **Residual Blast Radius** drop and persist across page reloads.
   - Click **Spawn Containment Subtasks**, **Publish Confluence Postmortem**, and **Post RCA & Move to In Progress**, then inspect **Audit & CISO Brief**.

---

## 3. 2m30s Demo Video Recording Script

- **[0:00 – 0:25] Problem & SOC Command Center (`Runs on Atlassian`):**
  > "SOC teams cannot paste customer breach logs or OAuth alerts into public external AI APIs. Meet **AegisFlow** — a Zero-Egress Security War Room running 100% inside Atlassian Forge. Here inside our **SOC Command Center**, teams get live incident telemetry, Severity Distribution, Blast Radius scores, and MITRE ATT&CK tactic breakdowns."
- **[0:25 – 1:05] 1-Click Threat Simulation & Forensics Modal:**
  > "Let's test live detection in one click using **Simulate Threat**. I'll launch a Cloud IAM & S3 Exfiltration alert... Instantly AegisFlow creates a live Jira incident, computes Blast Radius, matches Confluence runbooks, posts an internal RCA comment, and updates the queue. Clicking **Inspect** opens the full Incident Forensics modal right inside the War Room."
- **[1:05 – 1:55] Interactive Threat Panel, Mitigation & Confluence Postmortem:**
  > "Opening the incident in Jira Service Management shows the **AegisFlow Threat Panel**. Watch what happens in **Containment Plan**: as responders verify controls like revoking OAuth tokens and blocking offending IPs at the WAF, our **Residual Blast Radius** drops live (`99` down to `57`) and persists in Forge KVS while advancing the NIST lifecycle stage. Next, one click spawns SLA containment subtasks, transitions Jira to Work in Progress, and publishes a formatted NIST/SOC2 postmortem directly to Confluence."
- **[1:55 – 2:30] Audit Brief, Teamwork Graph & Rovo MCP Close:**
  > "For CISOs and auditors, the **Audit & CISO Brief** tab provides an immutable MTTR timeline proving **0 Outbound Network Calls** alongside a copy-ready executive brief — while our Teamwork Graph correlation, Rovo Agent, and **6-tool Atlassian MCP server** let engineers run the exact same workflows from Rovo or their IDE. Zero egress. Full closed-loop SOC automation. Built with Atlassian Forge."

---

## 4. Verified Submission Links & Checklist
- **Demo Video (YouTube):** `https://youtu.be/7xxC03JcP4o`
- **GitHub Public Repository:** `https://github.com/Karthikjr48/aegisflow`
- **Privacy Policy:** `https://github.com/Karthikjr48/aegisflow/blob/main/PRIVACY.md`
- **Atlassian Rovo MCP Endpoint:** `https://mcp.atlassian.com/forge/0ef8bf11-6d45-4fb3-80c4-5dd870fb291a`
- **Public Judge Installation Link (`Sharing with anyone` · Jira + Confluence):**
  - **Short TinyURL (for Devpost "Try it out" 255-char limit):** `https://tinyurl.com/2b5a7b96`
  ```text
  https://developer.atlassian.com/console/install/0ef8bf11-6d45-4fb3-80c4-5dd870fb291a?signature=AYABeIx%2B03MhUzDyb6uwoz4JJmkAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB8r5lbSFaKWYu7dsaSS4JtwAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDNEA193%2Fzv3l6fRRwAIBEIA7EdsJIKGElMpZCIM6oZ88z9gTsqKeWmHHYIy8YNVHF4sQCho73io3Zr54qNNfGzvzRaUNnrQK5154Y4UAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHblbOYODCSsxsoJLHUAIqRAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMZIzw79DXSK2S8jWwAgEQgDs0WH%2F3GE5qUjyPducstSuRbRM9be%2BBCuPEFXJ3M%2B3TN2zjAbGoUV4pct%2By9XDBz1fGWbKeuhUw30WjDgAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAfdmmpczO5NYQxBaQj6uXXYAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAxAyrhH2JU6mUoURuACARCAO7VZSi1bRB0d0oQ8YCvm0q2Pd%2FqUhnurBVz0PUsWWJjkEtteLyxwNCOimi9MF3Fh2jjGmAaCnbKnpjpAAgAAAAAMAAAQAAAAAAAAAAAAAAAAANWxis%2FdALdhF1c323T%2FLq%2F%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADL%2BIB1%2FpXvsRAGibZkGzqAQMObzs9W9me6f3zTxoZj0M67WOSS5LvXyal3MMd8JwcXqHXU6P%2FNJ8FFg2ekXvwBjAog%3D&product=confluence&product=jira
  ```

- [x] Deployed to `production` (`v2.0.0`) & verified `Runs on Atlassian` eligibility
- [x] Enabled **Distribution (`Sharing with anyone`)** in Atlassian Developer Console (`0ef8bf11-6d45-4fb3-80c4-5dd870fb291a`)
- [x] Published `PRIVACY.md` & clean public GitHub repository (`https://github.com/Karthikjr48/aegisflow`)
- [x] Uploaded 1080p demo video & cover thumbnail to YouTube (`https://youtu.be/7xxC03JcP4o`)
- [x] Submitted Devpost form (`Apps for Software Teams` + `Best app with Atlassian MCP` bonus prize, confirmed Dec 12, 2026)
