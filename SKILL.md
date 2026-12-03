---
name: aegisflow-soc-autopilot
description: Zero-Egress Atlassian Forge SOC War Room skill. Connects Cursor, Claude Code, and Antigravity to AegisFlow via Atlassian MCP (`rovo:mcp`) to inspect live Jira security incidents, fetch Confluence runbooks, compute Blast Radius & MITRE ATT&CK mappings, spawn Jira containment subtasks, and publish NIST SP 800-61 / SOC2 Confluence postmortems.
compatibility: ">=v2"
endpoint: https://mcp.atlassian.com/forge/0ef8bf11-6d45-4fb3-80c4-5dd870fb291a
allowed-tools:
  - list-incidents-action
  - analyze-incident-action
  - search-runbooks-action
  - spawn-subtasks-action
  - publish-postmortem-action
  - update-jira-action
---

# AegisFlow — Zero-Egress SOC Autopilot Skill

## Overview
AegisFlow runs 100% inside Atlassian Forge (`Runs on Atlassian` eligible with zero external data egress). Use this skill inside your AI IDE to triage live security incidents, correlate Confluence runbooks and Teamwork Graph responders, and execute closed-loop remediation without copying sensitive security telemetry to third-party servers.

## MCP Server Configuration

Add the AegisFlow Forge MCP server to Cursor (`.cursor/mcp.json`), Claude Code, or Antigravity MCP settings:

```json
{
  "mcpServers": {
    "aegisflow": {
      "url": "https://mcp.atlassian.com/forge/0ef8bf11-6d45-4fb3-80c4-5dd870fb291a"
    }
  }
}
```

## Standard Incident Triage & Code-Fix Workflow

1. **Discover Open Security Incidents:**
   - Call `list-incidents-action` (optionally pass `projectKey: "SOC"` or `severity: "CRITICAL"`) to list open incidents and cached Blast Radius scores.
2. **Deep Zero-Egress Threat Analysis:**
   - Call `analyze-incident-action` with `issueKey` (e.g., `"SOC-1"`).
   - Inspect `analysis.blastRadiusScore`, `analysis.mitreTactic`, `analysis.mitreTechnique`, `analysis.complianceImpact`, `analysis.containmentActions`, and `teamworkContext.recommendedResponder`.
3. **Pull Full Confluence Runbook Guidance:**
   - Call `search-runbooks-action` with relevant keywords (e.g., `"OAuth token replay"` or `"WAF containment"`) if additional mitigation steps are needed before patching code.
4. **Apply Fix in Repository & Close the Loop in Atlassian:**
   - Implement the code/config fix locally using the incident telemetry and runbook requirements.
   - Call `spawn-subtasks-action` with `issueKey` to track containment tasks with SLAs in Jira.
   - Call `update-jira-action` to post the structured RCA brief and transition the incident to `In Progress`.
   - Call `publish-postmortem-action` once verified to generate a formal NIST SP 800-61 / SOC2 Confluence page linked to the Jira ticket.
