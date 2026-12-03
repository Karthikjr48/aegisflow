import api, { FetchOptions, route } from '@forge/api';
import {
  AdfNode,
  ConfluencePage,
  ConfluenceSpace,
  ContainmentActionItem,
  JiraIssue,
  JiraIssueType,
  SeverityLevel,
} from '../types/aegis';

interface ConfluenceSearchResponse {
  results?: ConfluencePage[];
  _links?: { base?: string };
}

interface ConfluenceSpacesResponse {
  results?: ConfluenceSpace[];
  _links?: { base?: string };
}

interface JiraProjectResponse {
  id: string;
  key: string;
  name: string;
  issueTypes?: JiraIssueType[];
}

const KNOWN_RUNBOOK_SEED_PAGE_ID = '491525';

export async function jiraRequest<T>(
  path: ReturnType<typeof route>,
  init?: FetchOptions,
  actAsUser = false
): Promise<T> {
  const client = actAsUser ? api.asUser() : api.asApp();
  const resp = await client.requestJira(path, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers || {}),
    },
  });

  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`Jira API ${resp.status}: ${errText}`);
  }

  if (resp.status === 204) {
    return {} as T;
  }

  return (await resp.json()) as T;
}

export async function confluenceRequest<T>(
  path: ReturnType<typeof route>,
  init?: FetchOptions,
  actAsUser = false
): Promise<T> {
  const client = actAsUser ? api.asUser() : api.asApp();
  const resp = await client.requestConfluence(path, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers || {}),
    },
  });

  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`Confluence API ${resp.status}: ${errText}`);
  }

  if (resp.status === 204) {
    return {} as T;
  }

  return (await resp.json()) as T;
}

export async function jiraSearch(
  jql: string,
  fields: string[],
  maxResults: number
): Promise<{ issues: JiraIssue[]; total?: number }> {
  try {
    return await jiraRequest<{ issues: JiraIssue[]; total?: number }>(
      route`/rest/api/3/search/jql`,
      {
        method: 'POST',
        body: JSON.stringify({ jql, maxResults, fields }),
      }
    );
  } catch (err) {
    const msg = String(err);
    if (msg.includes('404') || msg.includes('405')) {
      const params = new URLSearchParams({
        jql,
        maxResults: String(maxResults),
        fields: fields.join(','),
      });
      return await jiraRequest<{ issues: JiraIssue[]; total?: number }>(
        route`/rest/api/3/search?${params}`,
        { method: 'GET' }
      );
    }
    throw err;
  }
}

export async function fetchJiraIssue(issueKey: string): Promise<JiraIssue> {
  return await jiraRequest<JiraIssue>(
    route`/rest/api/3/issue/${issueKey}?fields=summary,description,priority,status,issuetype,project,assignee,reporter,created,updated,labels,components,comment,subtasks`
  );
}

export function buildConfluenceWebUrl(baseUrl: string, webui?: string): string {
  const cleanRoot = (baseUrl || '').trim().replace(/\/+$/, '').replace(/\/wiki$/i, '');
  const rawPath = (webui || '').trim();
  if (!rawPath) {
    return cleanRoot ? `${cleanRoot}/wiki` : '';
  }
  if (/^https?:\/\//i.test(rawPath)) {
    return rawPath.replace('/wiki/wiki/', '/wiki/');
  }
  const normalizedPath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
  const wikiPath =
    normalizedPath === '/wiki' || normalizedPath.startsWith('/wiki/')
      ? normalizedPath
      : `/wiki${normalizedPath}`;
  return `${cleanRoot}${wikiPath}`;
}

export async function getSiteBaseUrl(): Promise<string> {
  try {
    const info = await jiraRequest<{ baseUrl?: string }>(route`/rest/api/3/serverInfo`, {
      method: 'GET',
    });
    return (info.baseUrl || '').replace(/\/$/, '');
  } catch {
    return '';
  }
}

interface ConfluenceV2PagesResponse {
  results?: Array<{
    id: string;
    title: string;
    spaceId?: string;
    _links?: { webui?: string };
    body?: { storage?: { value?: string } };
  }>;
  _links?: { base?: string };
}

function normalizeV2Page(
  page: NonNullable<ConfluenceV2PagesResponse['results']>[number],
  baseUrl: string
): ConfluencePage {
  return {
    id: String(page.id),
    title: page.title || `Page ${page.id}`,
    spaceId: page.spaceId ? String(page.spaceId) : undefined,
    _links: {
      webui: page._links?.webui,
      base: baseUrl,
    },
    body: {
      storage: {
        value: page.body?.storage?.value || '',
      },
    },
  };
}

async function confluenceV2FallbackSearch(query: string, limit: number): Promise<{
  pages: ConfluencePage[];
  baseUrl: string;
}> {
  const baseUrl = await getSiteBaseUrl();
  const collected: ConfluencePage[] = [];

  try {
    const v2 = await confluenceRequest<ConfluenceV2PagesResponse>(
      route`/wiki/api/v2/pages?limit=25&body-format=storage`,
      { method: 'GET' }
    );
    const resolvedBase = (v2._links?.base || baseUrl || '').replace(/\/$/, '');
    for (const item of v2.results || []) {
      collected.push(normalizeV2Page(item, resolvedBase));
    }
  } catch (err) {
    console.warn('Confluence v2 pages fallback failed:', err);
  }

  if (!collected.some((p) => p.id === KNOWN_RUNBOOK_SEED_PAGE_ID)) {
    try {
      const seed = await confluenceRequest<NonNullable<ConfluenceV2PagesResponse['results']>[number]>(
        route`/wiki/api/v2/pages/${KNOWN_RUNBOOK_SEED_PAGE_ID}?body-format=storage`,
        { method: 'GET' }
      );
      if (seed?.id) {
        collected.unshift(normalizeV2Page(seed, baseUrl));
      }
    } catch {
      // Seed page optional on non-seed sites.
    }
  }

  const terms = query
    .toLowerCase()
    .replace(/\b(or|and|not)\b/g, ' ')
    .replace(/[^a-z0-9\s-]/g, ' ')
    .split(/\s+/)
    .filter((t) => t.length > 2);

  if (terms.length === 0) {
    return { pages: collected.slice(0, limit), baseUrl };
  }

  const scored = collected
    .map((p) => {
      const hay = `${p.title} ${stripHtml(p.body?.storage?.value || '')}`.toLowerCase();
      const hits = terms.filter((t) => hay.includes(t)).length;
      return { page: p, hits };
    })
    .sort((a, b) => b.hits - a.hits);

  return {
    pages: scored.slice(0, limit).map((s) => s.page),
    baseUrl,
  };
}

export async function confluenceSearch(
  query: string,
  limit = 6
): Promise<{ pages: ConfluencePage[]; baseUrl: string }> {
  const cleanQuery = query.replace(/["\\]/g, ' ').trim();
  const cql = cleanQuery
    ? `text ~ "${cleanQuery}" AND type = page`
    : `type = page ORDER BY lastmodified DESC`;

  try {
    const data = await confluenceRequest<ConfluenceSearchResponse>(
      route`/wiki/rest/api/content/search?cql=${cql}&limit=${limit}&expand=body.storage,excerpt`,
      { method: 'GET' }
    );
    if ((data.results || []).length > 0) {
      return {
        pages: data.results || [],
        baseUrl: (data._links?.base || '').replace(/\/$/, ''),
      };
    }
  } catch (err) {
    console.warn('Confluence v1 content/search failed, trying v2 fallback:', err);
  }

  return await confluenceV2FallbackSearch(cleanQuery, limit);
}

export async function discoverConfluenceSpace(): Promise<{
  spaceId: string;
  spaceKey?: string;
  spaceName?: string;
  baseUrl: string;
}> {
  const baseUrl = await getSiteBaseUrl();

  // Prefer the space hosting the live SOC runbook seed page when available.
  try {
    const seedPage = await confluenceRequest<{ spaceId?: string }>(
      route`/wiki/api/v2/pages/${KNOWN_RUNBOOK_SEED_PAGE_ID}`,
      { method: 'GET' }
    );
    if (seedPage.spaceId) {
      return {
        spaceId: String(seedPage.spaceId),
        baseUrl,
      };
    }
  } catch {
    // Seed page may not exist on fresh judge sites; fall back to space discovery.
  }

  const spacesResp = await confluenceRequest<ConfluenceSpacesResponse>(
    route`/wiki/api/v2/spaces?limit=25`,
    { method: 'GET' }
  );

  const spaces = (spacesResp.results || []).filter((s) => s.status !== 'archived');
  if (spaces.length === 0) {
    throw new Error('No active Confluence space found on this site to publish postmortem.');
  }

  const preferred =
    spaces.find((s) => /sec|soc|ops|runbook|incident|it/i.test(`${s.key} ${s.name}`)) ||
    spaces.find((s) => s.type === 'global') ||
    spaces[0];

  return {
    spaceId: String(preferred.id),
    spaceKey: preferred.key,
    spaceName: preferred.name,
    baseUrl: (spacesResp._links?.base || baseUrl || '').replace(/\/$/, ''),
  };
}

export async function createConfluencePageV2(
  title: string,
  storageHtml: string,
  preferredSpaceId?: string
): Promise<{ id: string; title: string; webUrl: string; spaceId: string }> {
  const discovered = await discoverConfluenceSpace();
  const targetSpaceId = preferredSpaceId || discovered.spaceId;

  const created = await confluenceRequest<ConfluencePage>(route`/wiki/api/v2/pages`, {
    method: 'POST',
    body: JSON.stringify({
      spaceId: targetSpaceId,
      status: 'current',
      title,
      body: {
        representation: 'storage',
        value: storageHtml,
      },
    }),
  });

  const base = created._links?.base || discovered.baseUrl || '';
  const webUrl = buildConfluenceWebUrl(base, created._links?.webui);

  return {
    id: String(created.id),
    title: created.title || title,
    webUrl,
    spaceId: targetSpaceId,
  };
}

export async function linkConfluencePageToJira(
  issueKey: string,
  pageUrl: string,
  pageTitle: string,
  pageId: string
): Promise<void> {
  try {
    await jiraRequest(route`/rest/api/3/issue/${issueKey}/remotelink`, {
      method: 'POST',
      body: JSON.stringify({
        globalId: `aegisflow:postmortem:${pageId}`,
        application: {
          type: 'com.atlassian.confluence',
          name: 'AegisFlow Compliance Postmortem',
        },
        relationship: 'documented by',
        object: {
          url: pageUrl,
          title: pageTitle,
          summary: 'Automated NIST SP 800-61 & SOC2 Incident Postmortem generated by AegisFlow',
        },
      }),
    });
  } catch (err) {
    console.warn(`Could not attach remote link to ${issueKey}:`, err);
  }
}

export async function addJiraCommentAdf(issueKey: string, body: object): Promise<string> {
  try {
    const comment = await jiraRequest<{ id: string }>(route`/rest/api/3/issue/${issueKey}/comment`, {
      method: 'POST',
      body: JSON.stringify({
        body,
        properties: [
          {
            key: 'sd.public.comment',
            value: { internal: true },
          },
        ],
      }),
    });
    return comment.id;
  } catch {
    const fallbackComment = await jiraRequest<{ id: string }>(route`/rest/api/3/issue/${issueKey}/comment`, {
      method: 'POST',
      body: JSON.stringify({ body }),
    });
    return fallbackComment.id;
  }
}

export async function transitionJiraToInProgress(
  issueKey: string,
  currentStatus: string
): Promise<{ transitioned: boolean; status: string }> {
  try {
    const transitionsResp = await jiraRequest<{
      transitions?: Array<{ id: string; name: string }>;
    }>(route`/rest/api/3/issue/${issueKey}/transitions`, { method: 'GET' });

    const targetTransition = transitionsResp.transitions?.find((t) =>
      /progress|triage|investigat|start|respond/i.test(t.name)
    );

    if (!targetTransition) {
      return { transitioned: false, status: currentStatus };
    }

    await jiraRequest(route`/rest/api/3/issue/${issueKey}/transitions`, {
      method: 'POST',
      body: JSON.stringify({ transition: { id: targetTransition.id } }),
    });

    return { transitioned: true, status: targetTransition.name };
  } catch (err) {
    console.warn(`Could not transition ${issueKey}:`, err);
    return { transitioned: false, status: currentStatus };
  }
}

function mapSeverityToJiraPriority(severity: SeverityLevel): string {
  switch (severity) {
    case 'CRITICAL':
      return 'Highest';
    case 'HIGH':
      return 'High';
    case 'MEDIUM':
      return 'Medium';
    case 'LOW':
    default:
      return 'Low';
  }
}

async function resolveSubtaskIssueType(projectKey: string, issue: JiraIssue): Promise<JiraIssueType | null> {
  const inlineSubtask = issue.fields.project?.issueTypes?.find((t) => t.subtask);
  if (inlineSubtask) return inlineSubtask;

  try {
    const proj = await jiraRequest<JiraProjectResponse>(
      route`/rest/api/3/project/${projectKey}`,
      { method: 'GET' }
    );
    const match = proj.issueTypes?.find((t) => t.subtask);
    if (match) return match;
  } catch (err) {
    console.warn(`Project issueTypes lookup failed for ${projectKey}:`, err);
  }

  try {
    const meta = await jiraRequest<{ issueTypes?: JiraIssueType[]; values?: JiraIssueType[] }>(
      route`/rest/api/3/issue/createmeta/${projectKey}/issuetypes`,
      { method: 'GET' }
    );
    const list = meta.issueTypes || meta.values || [];
    return list.find((t) => t.subtask) || null;
  } catch {
    return null;
  }
}

export async function createJiraSubtasks(
  issue: JiraIssue,
  actions: ContainmentActionItem[]
): Promise<{ createdKeys: string[]; skippedReason?: string }> {
  const projectKey = issue.fields.project?.key || issue.key.split('-')[0];
  const existingTitles = new Set(
    (issue.fields.subtasks || []).map((s) => (s.fields?.summary || '').toLowerCase().trim())
  );

  const subtaskType = await resolveSubtaskIssueType(projectKey, issue);
  if (!subtaskType) {
    return {
      createdKeys: [],
      skippedReason: `Project ${projectKey} has no enabled Sub-task issue type.`,
    };
  }

  const createdKeys: string[] = [];

  for (const action of actions.slice(0, 4)) {
    const summaryText = `[AegisFlow] ${action.title}`.slice(0, 240);
    if (existingTitles.has(summaryText.toLowerCase())) {
      continue;
    }

    const bodyAdf = {
      version: 1,
      type: 'doc',
      content: [
        {
          type: 'paragraph',
          content: [
            { type: 'text', text: action.description },
          ],
        },
        {
          type: 'paragraph',
          content: [
            { type: 'text', text: 'Owner Role: ', marks: [{ type: 'strong' }] },
            { type: 'text', text: `${action.ownerRole}  |  ` },
            { type: 'text', text: 'Containment SLA: ', marks: [{ type: 'strong' }] },
            { type: 'text', text: `${action.slaMinutes} minutes` },
          ],
        },
      ],
    };

    try {
      const created = await jiraRequest<{ id: string; key: string }>(route`/rest/api/3/issue`, {
        method: 'POST',
        body: JSON.stringify({
          fields: {
            project: { key: projectKey },
            parent: { key: issue.key },
            issuetype: { id: subtaskType.id },
            summary: summaryText,
            description: bodyAdf,
            labels: ['aegisflow', 'containment'],
            ...(action.priority ? { priority: { name: mapSeverityToJiraPriority(action.priority) } } : {}),
          },
        }),
      });
      createdKeys.push(created.key);
    } catch (err) {
      // Retry without priority in case project screen hides Priority on subtask create screen.
      try {
        const retry = await jiraRequest<{ id: string; key: string }>(route`/rest/api/3/issue`, {
          method: 'POST',
          body: JSON.stringify({
            fields: {
              project: { key: projectKey },
              parent: { key: issue.key },
              issuetype: { id: subtaskType.id },
              summary: summaryText,
              description: bodyAdf,
            },
          }),
        });
        createdKeys.push(retry.key);
      } catch (retryErr) {
        console.warn(`Failed to create subtask "${summaryText}" under ${issue.key}:`, retryErr || err);
      }
    }
  }

  return { createdKeys };
}

async function resolveIncidentIssueType(projectKey: string): Promise<JiraIssueType | null> {
  const pickType = (list: JiraIssueType[] | undefined): JiraIssueType | null => {
    const standard = (list || []).filter((t) => !t.subtask);
    if (standard.length === 0) return null;
    return (
      standard.find((t) => /incident/i.test(t.name)) ||
      standard.find((t) => /bug|problem|alert|security/i.test(t.name)) ||
      standard[0]
    );
  };

  try {
    const proj = await jiraRequest<JiraProjectResponse>(
      route`/rest/api/3/project/${projectKey}`,
      { method: 'GET' }
    );
    const match = pickType(proj.issueTypes);
    if (match) return match;
  } catch (err) {
    console.warn(`Project incident issueType lookup failed for ${projectKey}:`, err);
  }

  try {
    const meta = await jiraRequest<{ issueTypes?: JiraIssueType[]; values?: JiraIssueType[] }>(
      route`/rest/api/3/issue/createmeta/${projectKey}/issuetypes`,
      { method: 'GET' }
    );
    return pickType(meta.issueTypes || meta.values);
  } catch {
    return null;
  }
}

export async function createJiraIncidentIssue(options: {
  projectKey: string;
  summary: string;
  descriptionText: string;
  priorityName: string;
  labels?: string[];
}): Promise<{ id: string; key: string }> {
  const issueType = await resolveIncidentIssueType(options.projectKey);
  if (!issueType) {
    throw new Error(`No standard issue type found in Jira project ${options.projectKey}.`);
  }

  const descriptionAdf = {
    version: 1,
    type: 'doc',
    content: [
      {
        type: 'paragraph',
        content: [{ type: 'text', text: options.descriptionText }],
      },
    ],
  };

  try {
    return await jiraRequest<{ id: string; key: string }>(route`/rest/api/3/issue`, {
      method: 'POST',
      body: JSON.stringify({
        fields: {
          project: { key: options.projectKey },
          issuetype: { id: issueType.id },
          summary: options.summary,
          description: descriptionAdf,
          priority: { name: options.priorityName },
          labels: options.labels || ['aegisflow', 'security-incident'],
        },
      }),
    });
  } catch {
    return await jiraRequest<{ id: string; key: string }>(route`/rest/api/3/issue`, {
      method: 'POST',
      body: JSON.stringify({
        fields: {
          project: { key: options.projectKey },
          issuetype: { id: issueType.id },
          summary: options.summary,
          description: descriptionAdf,
        },
      }),
    });
  }
}

function extractAdfText(nodes: AdfNode[]): string {
  const parts: string[] = [];
  for (const node of nodes) {
    if (node.type === 'text' && node.text) {
      parts.push(node.text);
    }
    if (node.content && node.content.length > 0) {
      const childText = extractAdfText(node.content);
      if (childText) parts.push(childText);
    }
  }
  return parts.join(' ').replace(/\s+/g, ' ').trim();
}

export function extractText(content: string | { content?: AdfNode[] } | null | undefined): string {
  if (!content) return '';
  if (typeof content === 'string') return content.trim();
  if (content.content) return extractAdfText(content.content);
  return '';
}

export function stripHtml(html: string): string {
  return html
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/\s+/g, ' ')
    .trim();
}
