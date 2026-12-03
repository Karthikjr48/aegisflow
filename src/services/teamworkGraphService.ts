import api, { getAppContext } from '@forge/api';
import {
  JiraIssue,
  RelatedWorkItem,
  ResponderSuggestion,
  RunbookMatch,
  TeamworkGraphContext,
} from '../types/aegis';
import { getSiteBaseUrl, jiraSearch } from './atlassianClient';

interface GraphItemResult {
  jiraWorkItem?: {
    id?: string;
    key?: string;
    summary?: string;
    status?: { name?: string };
    assignee?: { accountId?: string; name?: string };
    reporter?: { accountId?: string; name?: string };
    webUrl?: string;
  } | null;
}

interface GraphPageResult {
  confluencePage?: {
    id?: string;
    title?: string;
    author?: { accountId?: string; name?: string };
    webUrl?: string;
  } | null;
}

interface PlatformGraphResult {
  tenantContexts?: Array<{ cloudId?: string; orgId?: string }>;
  teamSearchV2?: {
    edges?: Array<{ node?: { id?: string; displayName?: string; description?: string } }>;
  };
}

export function resolveCloudId(explicitCloudId?: string): string | undefined {
  if (explicitCloudId) return explicitCloudId;
  try {
    const appCtx = getAppContext();
    const firstCtx = appCtx.installation?.contexts?.[0];
    return firstCtx?.cloudId;
  } catch {
    return undefined;
  }
}

async function queryTeamworkGraphIssue(issueAri: string): Promise<GraphItemResult['jiraWorkItem'] | null> {
  const query = `
    query aegisflow_getJiraWorkItem($issueAri: ID!) {
      jiraWorkItem(id: $issueAri) {
        id
        key
        summary
        status { name }
        assignee { accountId name }
        reporter { accountId name }
        webUrl
      }
    }
  `;

  try {
    const resp = await api.asUser().requestTeamworkGraph(query, { issueAri }, 'aegisflow_getJiraWorkItem');
    if (!resp.ok) return null;
    const json = (await resp.json()) as { data?: GraphItemResult };
    return json.data?.jiraWorkItem || null;
  } catch {
    return null;
  }
}

async function queryTeamworkGraphPage(pageAri: string): Promise<GraphPageResult['confluencePage'] | null> {
  const query = `
    query aegisflow_getConfluencePage($pageAri: ID!) {
      confluencePage(id: $pageAri) {
        id
        title
        author { accountId name }
        webUrl
      }
    }
  `;

  try {
    const resp = await api.asUser().requestTeamworkGraph(query, { pageAri }, 'aegisflow_getConfluencePage');
    if (!resp.ok) return null;
    const json = (await resp.json()) as { data?: GraphPageResult };
    return json.data?.confluencePage || null;
  } catch {
    return null;
  }
}

async function queryPlatformGraphContext(
  cloudId: string,
  useUserContext: boolean
): Promise<{ orgId?: string; teamName?: string }> {
  const query = `
    query aegisflow_getTenantAndTeams($cloudIds: [ID!]!) {
      tenantContexts(cloudIds: $cloudIds) {
        cloudId
        orgId
      }
    }
  `;

  try {
    const client = useUserContext ? api.asUser() : api.asApp();
    const resp = await client.requestGraph(query, { cloudIds: [cloudId] });
    if (!resp.ok) return {};
    const json = (await resp.json()) as { data?: PlatformGraphResult };
    const orgId = json.data?.tenantContexts?.[0]?.orgId;

    if (!useUserContext) {
      return { orgId };
    }

    const teamQuery = `
      query aegisflow_searchSecTeams {
        teamSearchV2(filter: { query: "Security" }) {
          edges {
            node {
              id
              displayName
            }
          }
        }
      }
    `;
    try {
      const teamResp = await api.asUser().requestGraph(teamQuery);
      if (teamResp.ok) {
        const teamJson = (await teamResp.json()) as { data?: PlatformGraphResult };
        const teamName = teamJson.data?.teamSearchV2?.edges?.[0]?.node?.displayName;
        return { orgId, teamName };
      }
    } catch {
      // Optional directory search; ignore if tenant has no Atlassian Teams created.
    }

    return { orgId };
  } catch {
    return {};
  }
}

async function fetchRelatedProjectIssues(issue: JiraIssue, baseUrl: string): Promise<{
  relatedIssues: RelatedWorkItem[];
  historicalResponder?: ResponderSuggestion;
}> {
  const projectKey = issue.fields.project?.key || issue.key.split('-')[0];
  try {
    const jql = `project = "${projectKey}" AND key != "${issue.key}" AND issuetype not in subtaskIssueTypes() ORDER BY updated DESC`;
    const search = await jiraSearch(jql, ['summary', 'status', 'priority', 'assignee'], 6);
    const issues = search.issues || [];

    const relatedIssues: RelatedWorkItem[] = issues.slice(0, 4).map((item) => ({
      key: item.key,
      summary: item.fields.summary || item.key,
      status: item.fields.status?.name || 'Open',
      priority: item.fields.priority?.name || 'Medium',
      url: baseUrl ? `${baseUrl}/browse/${item.key}` : undefined,
    }));

    const assigneeCounts = new Map<string, { displayName: string; accountId?: string; count: number }>();
    for (const item of issues) {
      const assignee = item.fields.assignee;
      if (assignee?.displayName) {
        const key = assignee.accountId || assignee.displayName;
        const curr = assigneeCounts.get(key) || {
          displayName: assignee.displayName,
          accountId: assignee.accountId,
          count: 0,
        };
        curr.count += 1;
        assigneeCounts.set(key, curr);
      }
    }

    const topAssignee = Array.from(assigneeCounts.values()).sort((a, b) => b.count - a.count)[0];
    const historicalResponder: ResponderSuggestion | undefined = topAssignee
      ? {
          displayName: topAssignee.displayName,
          accountId: topAssignee.accountId,
          role: `${projectKey} Incident Responder`,
          rationale: `Handled ${topAssignee.count} recent incident(s) in project ${projectKey}`,
          source: 'jira-history',
        }
      : undefined;

    return { relatedIssues, historicalResponder };
  } catch {
    return { relatedIssues: [] };
  }
}

export async function gatherTeamworkGraphContext(
  issue: JiraIssue,
  runbooks: RunbookMatch[],
  options?: { cloudId?: string; useUserGraph?: boolean }
): Promise<TeamworkGraphContext> {
  const useUserGraph = options?.useUserGraph !== false;
  const cloudId = resolveCloudId(options?.cloudId);
  const baseUrl = await getSiteBaseUrl();
  const issueAri = cloudId ? `ari:cloud:jira:${cloudId}:issue/${issue.id}` : undefined;

  const [graphIssue, graphTopPage, platformMeta, projectHistory] = await Promise.all([
    useUserGraph && issueAri ? queryTeamworkGraphIssue(issueAri) : Promise.resolve(null),
    useUserGraph && cloudId && runbooks[0]?.id
      ? queryTeamworkGraphPage(`ari:cloud:confluence:${cloudId}:page/${runbooks[0].id}`)
      : Promise.resolve(null),
    cloudId ? queryPlatformGraphContext(cloudId, useUserGraph) : Promise.resolve<{ orgId?: string; teamName?: string }>({}),
    fetchRelatedProjectIssues(issue, baseUrl),
  ]);

  const relatedDocAris = runbooks.slice(0, 4).map((r) => ({
    id: r.id,
    title: r.title,
    ari: cloudId ? `ari:cloud:confluence:${cloudId}:page/${r.id}` : undefined,
    url: r.url,
  }));

  const graphSignals: string[] = [];
  if (graphIssue?.id) {
    graphSignals.push(`Teamwork Graph verified node ${graphIssue.key || issue.key}`);
  }
  if (graphTopPage?.id) {
    graphSignals.push(`Teamwork Graph linked Confluence runbook "${graphTopPage.title || runbooks[0]?.title}"`);
  }
  if (platformMeta.orgId) {
    graphSignals.push(`Atlassian Org Context resolved (${platformMeta.orgId.slice(0, 14)}...)`);
  }
  if (projectHistory.relatedIssues.length > 0) {
    graphSignals.push(`${projectHistory.relatedIssues.length} sibling issue(s) correlated in ${issue.fields.project?.key || 'project'}`);
  }
  if (relatedDocAris.length > 0) {
    graphSignals.push(`${relatedDocAris.length} Confluence knowledge node(s) indexed`);
  }

  let recommendedResponder: ResponderSuggestion;
  if (graphIssue?.assignee?.name) {
    recommendedResponder = {
      displayName: graphIssue.assignee.name,
      accountId: graphIssue.assignee.accountId,
      role: 'Assigned Incident Owner',
      rationale: 'Resolved directly via Atlassian Teamwork Graph jiraWorkItem node',
      source: 'teamwork-graph',
    };
  } else if (issue.fields.assignee?.displayName) {
    recommendedResponder = {
      displayName: issue.fields.assignee.displayName,
      accountId: issue.fields.assignee.accountId,
      role: 'Assigned Incident Owner',
      rationale: 'Current Jira issue assignee',
      source: 'jira-history',
    };
  } else if (projectHistory.historicalResponder) {
    recommendedResponder = projectHistory.historicalResponder;
  } else if (graphTopPage?.author?.name) {
    recommendedResponder = {
      displayName: graphTopPage.author.name,
      accountId: graphTopPage.author.accountId,
      role: 'Runbook Subject-Matter Expert',
      rationale: `Authored primary Confluence runbook "${runbooks[0]?.title || 'Security Runbook'}" (via Teamwork Graph)`,
      source: 'confluence-author',
    };
  } else if (issue.fields.reporter?.displayName) {
    recommendedResponder = {
      displayName: issue.fields.reporter.displayName,
      accountId: issue.fields.reporter.accountId,
      role: 'Incident Reporter / Triage Contact',
      rationale: 'Initial ticket reporter (no assignee configured yet)',
      source: 'jira-history',
    };
  } else {
    recommendedResponder = {
      displayName: 'SOC On-Call Rotation',
      role: 'Security Operations Lead',
      rationale: 'Assign an engineer from Risk & Compliance / Security Ops',
      source: 'unassigned-fallback',
    };
  }

  const usedLiveGraph = Boolean(graphIssue || graphTopPage);

  return {
    source: usedLiveGraph ? 'teamwork-graph' : 'jira-confluence-correlated',
    cloudId,
    orgId: platformMeta.orgId,
    issueAri,
    teamName: platformMeta.teamName || 'SOC Operations & Compliance',
    recommendedResponder,
    relatedIssues: projectHistory.relatedIssues,
    relatedDocAris,
    graphSignals,
  };
}
