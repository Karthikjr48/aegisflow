<p align="center">
  <img src="./assets/aegisflow-arch.svg" width="100%" alt="AegisFlow — Zero-Egress Atlassian Forge SOC Architecture" />
</p>

# AegisFlow — Zero-Egress SOC War Room & Compliance Autopilot

> **Codegeist 2026 Entry** | Built on Atlassian Forge (`Runs on Atlassian` Eligible • Zero External Data Egress)

**AegisFlow** transforms Jira + Confluence + Teamwork Graph into an autonomous **Security Operations & Compliance War Room** running 100% inside Atlassian's trust boundary. Sensitive auth traces, breach telemetry, and vulnerability details never leave Atlassian infrastructure.

---

## Why AegisFlow?

- **Zero External Data Egress (`@forge/llm` + Built-In Security Core):** Primary reasoning uses Atlassian-hosted Claude via `@forge/llm`, with an automatic zero-egress deterministic security engine fallback (`Blast Radius 0–100`, MITRE ATT&CK, NIST SP 800-61, SOC2 / ISO 27001 controls).
- **Autonomous Event Trigger (`avi:jira:created:issue`):** New security tickets in Jira are automatically triaged in the background, cached in `@forge/kvs`, and annotated with a structured ADF RCA brief.
- **Interactive Jira War Room (`jira:issuePanel` + `jira:projectPage`, Native UI Kit):**
  - **AegisFlow Threat Panel:** Blast Radius risk meter, NIST phase tracking, MITRE ATT&CK & compliance tags, Teamwork Graph responder correlation, matched Confluence runbooks, and **one-click closed-loop actions**.
  - **AegisFlow SOC Command Center:** Executive KPIs, filterable incident queue, inline triage inspector, runbook library, and Atlassian MCP setup guidance.
- **1-Click Closed-Loop Automation:**
  - Automatically **spawn Jira containment subtasks** (detecting project subtask issue types dynamically).
  - Automatically **publish NIST SP 800-61 & SOC2 postmortems** via Confluence REST API v2 (`/wiki/api/v2/pages`) and attach a Jira remote link.
- **Teamwork Graph + Atlassian MCP (`rovo:mcp` + `SKILL.md`) + Rovo Agent (`rovo:agent`):**
  - Queries Teamwork Graph (`read:graph:*`), correlates historical responders, and exposes 6 tools at `https://mcp.atlassian.com/forge/0ef8bf11-6d45-4fb3-80c4-5dd870fb291a`.

---

## Project Architecture

```text
soc-incident-autopilot/
├── manifest.yml                      # Forge app manifest (LLM, UI Kit, Trigger, Rovo, MCP)
├── SKILL.md                          # Agent Skill instructions for Cursor / Claude / Antigravity
├── package.json                      # @forge/api, @forge/llm, @forge/kvs, @forge/react, @forge/resolver
├── tsconfig.json
└── src/
    ├── index.ts                      # Exported Forge handlers
    ├── types/aegis.ts                # Domain interfaces
    ├── frontend/                     # Native Forge UI Kit (@forge/react)
    │   ├── index.tsx                 # Issue Panel & Project Page entrypoints
    │   ├── ThreatPanel.tsx           # Per-issue Threat & RCA Panel
    │   ├── CommandCenter.tsx         # Project-wide SOC War Room dashboard
    │   ├── uiHelpers.ts
    │   └── types.ts
    ├── services/
    │   ├── atlassianClient.ts        # Jira v3 & Confluence v1/v2 REST helpers + Space discovery
    │   ├── aiEngine.ts               # @forge/llm Claude + Zero-Egress fallback + ADF/XHTML builders
    │   ├── teamworkGraphService.ts   # Teamwork Graph queries & responder correlation
    │   ├── storageService.ts         # @forge/kvs incident cache & dashboard index
    │   └── incidentWorkflows.ts      # Shared closed-loop orchestration
    └── handlers/
        ├── rovoActions.ts            # 6 Rovo & MCP tool handlers
        ├── triggers.ts               # avi:jira:created:issue autonomous triage handler
        └── resolver.ts               # UI Kit @forge/resolver bridge
```

---

## Quick Start

```powershell
# 1. Install dependencies
npm install

# 2. Verify TypeScript & Forge manifest/code
npm run typecheck
forge lint

# 3. Deploy & install/upgrade on your Atlassian site
forge deploy --non-interactive
forge install --upgrade --non-interactive --confirm-scopes
forge eligibility
```

See [SKILL.md](./SKILL.md) for connecting Cursor, Claude Code, or Antigravity to AegisFlow's Atlassian MCP Server.
