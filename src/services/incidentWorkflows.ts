import {
  AuditTimelineEvent,
  ConfluencePage,
  IncidentListEntry,
  JiraIssue,
  NistPhase,
  TeamworkGraphContext,
  ThreatAnalysis,
} from '../types/aegis';
import {
  addJiraCommentAdf,
  buildConfluenceWebUrl,
  confluenceSearch,
  createConfluencePageV2,
  createJiraIncidentIssue,
  createJiraSubtasks,
  extractText,
  fetchJiraIssue,
  getSiteBaseUrl,
  jiraSearch,
  linkConfluencePageToJira,
  stripHtml,
  transitionJiraToInProgress,
} from './atlassianClient';
import {
  analyzeIncidentIntelligence,
  buildPostmortemStorageXhtml,
  buildRCACommentAdf,
} from './aiEngine';
import {
  getAnalysisIndex,
  getStoredAnalysis,
  saveStoredAnalysis,
} from './storageService';
import { gatherTeamworkGraphContext } from './teamworkGraphService';

const SECURITY_LABELS = [
  'security',
  'incident',
  'soc',
  'breach',
  'vulnerability',
  'critical',
  'alert',
  'P0',
  'P1',
  'aegisflow',
];

const THREAT_SIMULATION_SCENARIOS: Record<
  string,
  {
    label: string;
    summary: string;
    description: string;
    priority: string;
    labels: string[];
  }
> = {
  'oauth-replay': {
    label: 'OAuth Token Replay & Gateway Brute Force',
    summary: 'Anomalous OAuth Token Replay & Credential Stuffing on Auth Gateway',
    description:
      'Automated SIEM correlation detected 412 anomalous OAuth 2.0 refresh token replay attempts from unauthorized ASNs targeting the enterprise SSO / Auth Gateway.',
    priority: 'Highest',
    labels: ['aegisflow', 'security', 'oauth', 'simulated-siem'],
  },
  'ransomware-lateral': {
    label: 'Ransomware Lateral Movement & SMB Encryption',
    summary: 'Suspicious Ransomware Lateral Movement & Volume Shadow Copy Deletion Detected',
    description:
      'EDR telemetry flagged anomalous SMB lateral movement, vssadmin shadow copy deletion attempts, and rapid file encryption behavior on internal finance jump hosts.',
    priority: 'Highest',
    labels: ['aegisflow', 'security', 'ransomware', 'simulated-siem'],
  },
  's3-exfiltration': {
    label: 'Cloud IAM Key Leak & S3 Data Exfiltration',
    summary: 'High-Volume S3 Customer Bucket Exfiltration via Compromised IAM Role',
    description:
      'CloudTrail & GuardDuty detected anomalous GetObject bursts and unauthorized cross-account STS AssumeRole calls targeting regulated PII storage buckets.',
    priority: 'High',
    labels: ['aegisflow', 'security', 'exfiltration', 'simulated-siem'],
  },
  'sqli-credential': {
    label: 'SQL Injection Attack Against Identity Store',
    summary: 'WAF Critical Alert: Union-Based SQL Injection Targeting User Auth Endpoints',
    description:
      'Edge WAF blocked repeated SQL injection payloads probing identity tables and password hash columns on public login API routes.',
    priority: 'High',
    labels: ['aegisflow', 'security', 'sqli', 'simulated-siem'],
  },
};

function appendAuditEvent(
  events: AuditTimelineEvent[] | undefined,
  stage: string,
  detail: string
): AuditTimelineEvent[] {
  const entry: AuditTimelineEvent = {
    stage,
    timestamp: new Date().toISOString(),
    detail,
  };
  return [...(events || []), entry].slice(-20);
}

function computeResidualBlastRadius(
  baseScore: number,
  completedCount: number,
  totalCount: number
): number {
  if (totalCount <= 0 || completedCount <= 0) return baseScore;
  const ratio = Math.min(1, completedCount / totalCount);
  const floorScore = Math.max(12, Math.round(baseScore * 0.15));
  return Math.max(floorScore, Math.round(baseScore - (baseScore - floorScore) * ratio));
}

function deriveNistPhase(
  analysis: ThreatAnalysis,
  completedCount: number,
  totalCount: number,
  fallbackPhase: NistPhase
): NistPhase {
  if (analysis.postmortemUrl) return 'Post-Incident Activity';
  if (totalCount > 0 && completedCount >= totalCount) return 'Eradication & Recovery';
  if (completedCount > 0 || (analysis.subtasksCreated && analysis.subtasksCreated.length > 0)) {
    return 'Containment';
  }
  return fallbackPhase;
}

function buildRunbookQuery(issue: JiraIssue): string {
  const stopWords = new Set([
    'the',
    'and',
    'for',
    'with',
    'from',
    'that',
    'this',
    'detected',
    'alert',
    'issue',
    'error',
    'security',
  ]);
  const summary = issue.fields.summary || '';
  const labels = issue.fields.labels || [];
  const tokens = summary
    .replace(/[^a-zA-Z0-9\s-]/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length > 3 && !stopWords.has(w.toLowerCase()))
    .slice(0, 5);

  const combined = Array.from(new Set([...tokens, ...labels.slice(0, 2), 'runbook', 'containment']));
  return combined.join(' OR ');
}

async function searchRelevantRunbooks(issue: JiraIssue): Promise<{
  pages: ConfluencePage[];
  baseUrl: string;
}> {
  const primaryQuery = buildRunbookQuery(issue);
  let { pages, baseUrl } = await confluenceSearch(primaryQuery, 6);

  if (pages.length === 0) {
    const broad = await confluenceSearch('security OR incident OR containment OR runbook', 6);
    pages = broad.pages;
    baseUrl = broad.baseUrl;
  }
  if (pages.length === 0) {
    const recent = await confluenceSearch('', 5);
    pages = recent.pages;
    baseUrl = recent.baseUrl;
  }

  return { pages, baseUrl };
}

export async function runIncidentAnalysis(
  issueKey: string,
  options?: { forceRefresh?: boolean; useUserGraph?: boolean; cloudId?: string }
): Promise<{
  issue: JiraIssue;
  analysis: ThreatAnalysis;
  teamworkContext: TeamworkGraphContext;
  issueUrl: string;
}> {
  const normalizedKey = issueKey.trim().toUpperCase();
  const [issue, siteBaseUrl] = await Promise.all([fetchJiraIssue(normalizedKey), getSiteBaseUrl()]);

  let analysis: ThreatAnalysis | undefined;
  if (!options?.forceRefresh) {
    analysis = await getStoredAnalysis(normalizedKey);
    if (analysis) {
      // Refresh live Jira fields onto cached analysis so status/subtasks never look stale.
      analysis = {
        ...analysis,
        status: issue.fields.status?.name || analysis.status,
        priority: issue.fields.priority?.name || analysis.priority,
        summary: issue.fields.summary || analysis.summary,
        postmortemUrl: analysis.postmortemUrl
          ? analysis.postmortemUrl.replace('/wiki/wiki/', '/wiki/')
          : analysis.postmortemUrl,
        runbookMatches: analysis.runbookMatches.map((rb) => ({
          ...rb,
          url: rb.url ? rb.url.replace('/wiki/wiki/', '/wiki/') : rb.url,
        })),
      };
    }
  }

  if (!analysis) {
    const { pages, baseUrl } = await searchRelevantRunbooks(issue);
    const resolvedBase = baseUrl || siteBaseUrl;
    const fresh = await analyzeIncidentIntelligence(issue, pages, resolvedBase);
    const existing = await getStoredAnalysis(normalizedKey);
    const completedIds = (existing?.completedContainmentIds || []).filter((id) =>
      fresh.containmentActions.some((a) => a.id === id)
    );
    const baseScore = fresh.blastRadiusScore;
    const residualScore = computeResidualBlastRadius(
      baseScore,
      completedIds.length,
      fresh.containmentActions.length
    );
    const baseEvents = existing?.mttrEvents?.length
      ? existing.mttrEvents
      : [
          {
            stage: 'Threat Triage Completed',
            timestamp: fresh.analyzedAt,
            detail: `Engine: ${fresh.modelUsed} | Initial Blast Radius ${baseScore}/100 | Matched ${fresh.runbookMatches.length} runbook(s)`,
          },
        ];

    analysis = {
      ...fresh,
      baseBlastRadiusScore: baseScore,
      blastRadiusScore: residualScore,
      completedContainmentIds: completedIds,
      subtasksCreated: existing?.subtasksCreated,
      postmortemUrl: existing?.postmortemUrl?.replace('/wiki/wiki/', '/wiki/'),
      postmortemPageId: existing?.postmortemPageId,
      lastRcaCommentId: existing?.lastRcaCommentId,
      mttrEvents: existing?.mttrEvents
        ? appendAuditEvent(baseEvents, 'Threat Re-Analysis Completed', `Residual risk ${residualScore}/100`)
        : baseEvents,
    };
    analysis.nistPhase = deriveNistPhase(
      analysis,
      completedIds.length,
      analysis.containmentActions.length,
      fresh.nistPhase
    );
    await saveStoredAnalysis(analysis);
  }

  const teamworkContext = await gatherTeamworkGraphContext(issue, analysis.runbookMatches, {
    cloudId: options?.cloudId,
    useUserGraph: options?.useUserGraph,
  });

  const issueUrl = siteBaseUrl ? `${siteBaseUrl}/browse/${normalizedKey}` : '';
  return { issue, analysis, teamworkContext, issueUrl };
}

export async function runListIncidents(options?: {
  projectKey?: string;
  severity?: string;
  maxResults?: number;
}): Promise<{
  total: number;
  filterMode: 'security-incidents' | 'recent-open-issues';
  incidents: IncidentListEntry[];
}> {
  const projectKey = options?.projectKey?.trim().toUpperCase() || '';
  const maxResults = Math.min(Math.max(Number(options?.maxResults) || 20, 1), 50);
  const severity = options?.severity?.trim().toUpperCase() || '';

  const labelClause = SECURITY_LABELS.map((l) => `labels = "${l}"`).join(' OR ');
  const keywordClause =
    'summary ~ "security" OR summary ~ "incident" OR summary ~ "breach" OR summary ~ "alert" OR summary ~ "vulnerability" OR summary ~ "oauth" OR summary ~ "token"';

  const clauses: string[] = [
    `(${labelClause} OR ${keywordClause})`,
    'issuetype not in subtaskIssueTypes()',
    'statusCategory != Done',
  ];

  if (projectKey) {
    clauses.unshift(`project = "${projectKey.replace(/"/g, '')}"`);
  }
  if (severity) {
    const priorityMap: Record<string, string> = {
      CRITICAL: 'Highest',
      HIGH: 'High',
      MEDIUM: 'Medium',
      LOW: 'Low',
    };
    const mapped = priorityMap[severity];
    if (mapped) {
      clauses.push(`priority = "${mapped}"`);
    }
  }

  const fields = ['summary', 'status', 'priority', 'assignee', 'created', 'updated', 'labels', 'subtasks'];
  let data = await jiraSearch(`${clauses.join(' AND ')} ORDER BY created DESC`, fields, maxResults);
  let filterMode: 'security-incidents' | 'recent-open-issues' = 'security-incidents';

  if (!data.issues || data.issues.length === 0) {
    const openClauses = ['issuetype not in subtaskIssueTypes()', 'statusCategory != Done'];
    if (projectKey) openClauses.unshift(`project = "${projectKey.replace(/"/g, '')}"`);
    data = await jiraSearch(`${openClauses.join(' AND ')} ORDER BY updated DESC`, fields, maxResults);
    filterMode = 'recent-open-issues';
  }

  const index = await getAnalysisIndex();
  const indexMap = new Map(index.map((item) => [item.issueKey, item]));

  const incidents: IncidentListEntry[] = (data.issues || []).map((issue) => {
    const cached = indexMap.get(issue.key);
    return {
      key: issue.key,
      id: String(issue.id),
      summary: issue.fields.summary || 'Untitled',
      priority: issue.fields.priority?.name || 'Medium',
      status: issue.fields.status?.name || 'Open',
      assignee: issue.fields.assignee?.displayName || 'Unassigned',
      created: issue.fields.created || '',
      updated: issue.fields.updated || '',
      labels: issue.fields.labels || [],
      cachedSeverity: cached?.severity,
      cachedBlastRadius: cached?.blastRadiusScore,
      cachedCategory: cached?.threatCategory,
      cachedTactic: cached?.mitreTactic,
      hasPostmortem: Boolean(cached?.postmortemUrl),
      subtaskCount: issue.fields.subtasks?.length || cached?.subtasksCreatedCount || 0,
      completedControls: cached?.completedControls || 0,
      totalControls: cached?.totalControls || 0,
    };
  });

  return {
    total: incidents.length,
    filterMode,
    incidents,
  };
}

export async function runSearchRunbooks(query: string, limit = 5): Promise<{
  query: string;
  fallbackUsed: boolean;
  count: number;
  runbooks: Array<{ id: string; title: string; url: string; excerpt: string }>;
}> {
  const cleanQuery = query.trim() || 'security incident runbook';
  const safeLimit = Math.min(Math.max(Number(limit) || 5, 1), 20);
  let { pages, baseUrl } = await confluenceSearch(cleanQuery, safeLimit);
  let fallbackUsed = false;

  if (pages.length === 0) {
    const fallback = await confluenceSearch('', safeLimit);
    pages = fallback.pages;
    baseUrl = fallback.baseUrl;
    fallbackUsed = true;
  }

  const resolvedBase = baseUrl || (await getSiteBaseUrl());

  return {
    query: cleanQuery,
    fallbackUsed,
    count: pages.length,
    runbooks: pages.map((p) => {
      return {
        id: String(p.id),
        title: p.title,
        url: buildConfluenceWebUrl(p._links?.base || resolvedBase, p._links?.webui),
        excerpt: stripHtml(p.body?.storage?.value || p.excerpt || '').slice(0, 420),
      };
    }),
  };
}

export async function runSpawnContainmentSubtasks(
  issueKey: string,
  cloudId?: string
): Promise<{
  issueKey: string;
  createdKeys: string[];
  skippedReason?: string;
  analysis: ThreatAnalysis;
}> {
  const { issue, analysis } = await runIncidentAnalysis(issueKey, {
    forceRefresh: false,
    useUserGraph: false,
    cloudId,
  });

  const { createdKeys, skippedReason } = await createJiraSubtasks(issue, analysis.containmentActions);
  const mergedKeys = Array.from(new Set([...(analysis.subtasksCreated || []), ...createdKeys]));

  const updated: ThreatAnalysis = {
    ...analysis,
    subtasksCreated: mergedKeys,
    nistPhase: analysis.postmortemUrl ? 'Post-Incident Activity' : 'Containment',
    mttrEvents: appendAuditEvent(
      analysis.mttrEvents,
      'Containment Subtasks Spawned',
      createdKeys.length > 0
        ? `Created ${createdKeys.join(', ')}`
        : skippedReason || 'Verified existing containment subtasks'
    ),
  };
  await saveStoredAnalysis(updated);

  return {
    issueKey: updated.issueKey,
    createdKeys,
    skippedReason,
    analysis: updated,
  };
}

export async function runPublishPostmortem(
  issueKey: string,
  options?: { cloudId?: string; useUserGraph?: boolean }
): Promise<{
  issueKey: string;
  pageId: string;
  title: string;
  webUrl: string;
  spaceId: string;
  analysis: ThreatAnalysis;
}> {
  const { analysis, teamworkContext } = await runIncidentAnalysis(issueKey, {
    forceRefresh: false,
    useUserGraph: options?.useUserGraph ?? false,
    cloudId: options?.cloudId,
  });

  const timestampTag = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const pageTitle = `[AegisFlow Postmortem] ${analysis.issueKey}: ${analysis.summary.slice(0, 80)} (${timestampTag} UTC)`;
  const storageHtml = buildPostmortemStorageXhtml(analysis, teamworkContext);

  const created = await createConfluencePageV2(pageTitle, storageHtml);
  await linkConfluencePageToJira(analysis.issueKey, created.webUrl, created.title, created.id);

  const updated: ThreatAnalysis = {
    ...analysis,
    postmortemUrl: created.webUrl,
    postmortemPageId: created.id,
    nistPhase: 'Post-Incident Activity',
    mttrEvents: appendAuditEvent(
      analysis.mttrEvents,
      'Confluence Postmortem Published',
      `Page #${created.id}: ${created.title}`
    ),
  };
  await saveStoredAnalysis(updated);

  return {
    issueKey: updated.issueKey,
    pageId: created.id,
    title: created.title,
    webUrl: created.webUrl,
    spaceId: created.spaceId,
    analysis: updated,
  };
}

export async function runPostRcaToJira(options: {
  issueKey: string;
  rootCause?: string;
  remediation?: string;
  severity?: string;
  transitionToInProgress?: boolean;
  cloudId?: string;
}): Promise<{
  issueKey: string;
  commentId: string;
  severity: string;
  transitioned: boolean;
  status: string;
  analysis: ThreatAnalysis;
}> {
  const { analysis } = await runIncidentAnalysis(options.issueKey, {
    forceRefresh: false,
    useUserGraph: false,
    cloudId: options.cloudId,
  });

  const adjusted: ThreatAnalysis = {
    ...analysis,
    ...(options.severity?.trim()
      ? { severity: options.severity.trim().toUpperCase() as ThreatAnalysis['severity'] }
      : {}),
  };

  const adfBody = buildRCACommentAdf(adjusted, options.rootCause, options.remediation);
  const commentId = await addJiraCommentAdf(adjusted.issueKey, adfBody);

  let transitioned = false;
  let newStatus = adjusted.status;
  if (options.transitionToInProgress !== false) {
    const tr = await transitionJiraToInProgress(adjusted.issueKey, adjusted.status);
    transitioned = tr.transitioned;
    newStatus = tr.status;
  }

  const saved: ThreatAnalysis = {
    ...adjusted,
    status: newStatus,
    lastRcaCommentId: commentId,
    mttrEvents: appendAuditEvent(
      adjusted.mttrEvents,
      'Executive RCA Posted to Jira',
      transitioned ? `Comment #${commentId}; moved to ${newStatus}` : `Comment #${commentId}`
    ),
  };
  await saveStoredAnalysis(saved);

  return {
    issueKey: saved.issueKey,
    commentId,
    severity: saved.severity,
    transitioned,
    status: newStatus,
    analysis: saved,
  };
}

export function hasSecuritySignals(issue: JiraIssue): boolean {
  const projectKey = (issue.fields.project?.key || issue.key.split('-')[0]).toUpperCase();
  if (['SOC', 'SEC', 'CSIRT', 'IR', 'INFOSEC'].includes(projectKey)) {
    return true;
  }
  const labels = (issue.fields.labels || []).map((l) => l.toLowerCase());
  if (labels.some((l) => SECURITY_LABELS.includes(l))) {
    return true;
  }
  const text = `${issue.fields.summary || ''} ${extractText(issue.fields.description)}`.toLowerCase();
  return /security|incident|breach|brute|oauth|token|exploit|phish|malware|ransom|iam|vulnerability|ddos|cve/.test(
    text
  );
}

export async function runToggleContainmentAction(
  issueKey: string,
  actionId: string,
  completed: boolean
): Promise<{ analysis: ThreatAnalysis }> {
  const { analysis } = await runIncidentAnalysis(issueKey, {
    forceRefresh: false,
    useUserGraph: false,
  });

  const baseScore = analysis.baseBlastRadiusScore ?? analysis.blastRadiusScore;
  const currentSet = new Set(analysis.completedContainmentIds || []);
  if (completed) {
    currentSet.add(actionId);
  } else {
    currentSet.delete(actionId);
  }
  const completedIds = Array.from(currentSet);
  const residualScore = computeResidualBlastRadius(
    baseScore,
    completedIds.length,
    analysis.containmentActions.length
  );
  const targetAction = analysis.containmentActions.find((a) => a.id === actionId);
  const nextPhase = deriveNistPhase(
    analysis,
    completedIds.length,
    analysis.containmentActions.length,
    'Detection & Analysis'
  );

  const updated: ThreatAnalysis = {
    ...analysis,
    baseBlastRadiusScore: baseScore,
    blastRadiusScore: residualScore,
    completedContainmentIds: completedIds,
    nistPhase: nextPhase,
    mttrEvents: appendAuditEvent(
      analysis.mttrEvents,
      completed ? 'Containment Control Mitigated' : 'Containment Control Reopened',
      `${targetAction?.title || actionId} -> Residual Blast Radius ${residualScore}/100`
    ),
  };
  await saveStoredAnalysis(updated);
  return { analysis: updated };
}

export async function runSimulateThreatIncident(
  projectKey: string,
  scenarioId: string,
  cloudId?: string
): Promise<{
  issueKey: string;
  scenarioLabel: string;
  analysis: ThreatAnalysis;
}> {
  const scenario = THREAT_SIMULATION_SCENARIOS[scenarioId] || THREAT_SIMULATION_SCENARIOS['oauth-replay'];
  const created = await createJiraIncidentIssue({
    projectKey: projectKey.trim().toUpperCase() || 'SOC',
    summary: scenario.summary,
    descriptionText: scenario.description,
    priorityName: scenario.priority,
    labels: scenario.labels,
  });

  const { analysis } = await runIncidentAnalysis(created.key, {
    forceRefresh: true,
    useUserGraph: true,
    cloudId,
  });

  const adfComment = buildRCACommentAdf(analysis);
  const commentId = await addJiraCommentAdf(created.key, adfComment);

  const saved: ThreatAnalysis = {
    ...analysis,
    lastRcaCommentId: commentId,
    mttrEvents: [
      {
        stage: 'Simulated SIEM Alert Ingested',
        timestamp: new Date().toISOString(),
        detail: `Scenario: ${scenario.label} -> Created ${created.key}`,
      },
      ...(analysis.mttrEvents || []),
      {
        stage: 'Autonomous RCA Posted',
        timestamp: new Date().toISOString(),
        detail: `Internal Jira comment #${commentId} posted`,
      },
    ],
  };
  await saveStoredAnalysis(saved);

  return {
    issueKey: created.key,
    scenarioLabel: scenario.label,
    analysis: saved,
  };
}

export async function runGetCommandCenterData(projectKey?: string): Promise<{
  projectKey: string;
  siteBaseUrl: string;
  mcpEndpoint: string;
  kpis: {
    activeIncidents: number;
    criticalCount: number;
    highCount: number;
    avgBlastRadius: number;
    postmortemsPublished: number;
    runbooksIndexed: number;
    aiAnalyzedCount: number;
    claudeActiveCount: number;
    mitigatedControlsCount: number;
  };
  tacticBreakdown: Array<{ tactic: string; count: number }>;
  incidents: IncidentListEntry[];
  runbooks: Array<{ id: string; title: string; url: string; excerpt: string }>;
}> {
  const [incidentsResult, runbookResult, index, siteBaseUrl] = await Promise.all([
    runListIncidents({ projectKey, maxResults: 25 }),
    runSearchRunbooks('security incident runbook containment', 8),
    getAnalysisIndex(),
    getSiteBaseUrl(),
  ]);

  const filteredIndex = projectKey
    ? index.filter((item) => item.projectKey.toUpperCase() === projectKey.toUpperCase())
    : index;

  const criticalCount = incidentsResult.incidents.filter(
    (i) => i.cachedSeverity === 'CRITICAL' || ['Highest', 'Critical', 'Blocker'].includes(i.priority)
  ).length;
  const highCount = incidentsResult.incidents.filter(
    (i) => i.cachedSeverity === 'HIGH' || i.priority === 'High'
  ).length;

  const scoredItems = incidentsResult.incidents.filter((i) => typeof i.cachedBlastRadius === 'number');
  const avgBlastRadius =
    scoredItems.length > 0
      ? Math.round(
          scoredItems.reduce((sum, item) => sum + (item.cachedBlastRadius || 0), 0) / scoredItems.length
        )
      : 0;

  const tacticMap = new Map<string, number>();
  for (const item of incidentsResult.incidents) {
    const rawTactic = (item.cachedTactic || 'Unclassified').split('—')[0].trim();
    tacticMap.set(rawTactic, (tacticMap.get(rawTactic) || 0) + 1);
  }
  const tacticBreakdown = Array.from(tacticMap.entries()).map(([tactic, count]) => ({
    tactic,
    count,
  }));

  return {
    projectKey: projectKey || 'ALL',
    siteBaseUrl,
    mcpEndpoint: 'https://mcp.atlassian.com/forge/0ef8bf11-6d45-4fb3-80c4-5dd870fb291a',
    kpis: {
      activeIncidents: incidentsResult.total,
      criticalCount,
      highCount,
      avgBlastRadius,
      postmortemsPublished: filteredIndex.filter((i) => Boolean(i.postmortemUrl)).length,
      runbooksIndexed: runbookResult.count,
      aiAnalyzedCount: filteredIndex.length,
      claudeActiveCount: filteredIndex.filter((i) => i.engineMode === 'forge-llm-claude').length,
      mitigatedControlsCount: filteredIndex.reduce((sum, i) => sum + (i.completedControls || 0), 0),
    },
    tacticBreakdown,
    incidents: incidentsResult.incidents,
    runbooks: runbookResult.runbooks,
  };
}
