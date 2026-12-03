import { ActionContext } from '../types/aegis';
import {
  runIncidentAnalysis,
  runListIncidents,
  runPostRcaToJira,
  runPublishPostmortem,
  runSearchRunbooks,
  runSpawnContainmentSubtasks,
} from '../services/incidentWorkflows';

interface WrappedPayload<T> {
  payload?: T;
}

function unwrapPayload<T extends object>(raw: (T & WrappedPayload<T>) | undefined): T {
  if (!raw) return {} as T;
  if (raw.payload && typeof raw.payload === 'object') {
    return raw.payload;
  }
  return raw;
}

function resolveIssueKey(
  explicitKey: string | undefined,
  context?: ActionContext
): string {
  return (explicitKey || context?.context?.jira?.issueKey || '').trim().toUpperCase();
}

export async function listIncidents(
  rawPayload: { projectKey?: string; maxResults?: number; severity?: string } & WrappedPayload<{
    projectKey?: string;
    maxResults?: number;
    severity?: string;
  }>,
  context?: ActionContext
): Promise<unknown> {
  const payload = unwrapPayload(rawPayload);
  try {
    const result = await runListIncidents({
      projectKey: payload.projectKey || context?.context?.jira?.projectKey,
      maxResults: payload.maxResults,
      severity: payload.severity,
    });
    return { success: true, ...result };
  } catch (error) {
    return { success: false, error: String(error) };
  }
}

export async function searchRunbooks(
  rawPayload: { query?: string; limit?: number } & WrappedPayload<{ query?: string; limit?: number }>
): Promise<unknown> {
  const payload = unwrapPayload(rawPayload);
  try {
    const result = await runSearchRunbooks(payload.query || 'security incident runbook', payload.limit);
    return { success: true, ...result };
  } catch (error) {
    return { success: false, error: String(error) };
  }
}

export async function analyzeIncident(
  rawPayload: { issueKey?: string; forceRefresh?: boolean } & WrappedPayload<{
    issueKey?: string;
    forceRefresh?: boolean;
  }>,
  context?: ActionContext
): Promise<unknown> {
  const payload = unwrapPayload(rawPayload);
  const issueKey = resolveIssueKey(payload.issueKey, context);

  if (!issueKey) {
    return { success: false, error: 'issueKey is required (e.g., SOC-1).' };
  }

  try {
    const { analysis, teamworkContext, issueUrl } = await runIncidentAnalysis(issueKey, {
      forceRefresh: payload.forceRefresh,
      useUserGraph: true,
      cloudId: context?.context?.cloudId,
    });
    return {
      success: true,
      issueKey,
      issueUrl,
      analysis,
      teamworkContext,
    };
  } catch (error) {
    return { success: false, error: String(error) };
  }
}

export async function updateJiraWithRCA(
  rawPayload: {
    issueKey?: string;
    rootCause?: string;
    remediation?: string;
    severity?: string;
    transitionToInProgress?: boolean;
  } & WrappedPayload<{
    issueKey?: string;
    rootCause?: string;
    remediation?: string;
    severity?: string;
    transitionToInProgress?: boolean;
  }>,
  context?: ActionContext
): Promise<unknown> {
  const payload = unwrapPayload(rawPayload);
  const issueKey = resolveIssueKey(payload.issueKey, context);

  if (!issueKey) {
    return { success: false, error: 'issueKey is required (e.g., SOC-1).' };
  }

  try {
    const res = await runPostRcaToJira({
      issueKey,
      rootCause: payload.rootCause,
      remediation: payload.remediation,
      severity: payload.severity,
      transitionToInProgress: payload.transitionToInProgress,
      cloudId: context?.context?.cloudId,
    });
    return {
      success: true,
      issueKey: res.issueKey,
      commentId: res.commentId,
      severity: res.severity,
      transitioned: res.transitioned,
      status: res.status,
      message: `AegisFlow RCA posted to ${res.issueKey} (Comment ID: ${res.commentId})${
        res.transitioned ? ` and moved to "${res.status}"` : ''
      }.`,
    };
  } catch (error) {
    return { success: false, error: String(error) };
  }
}

export async function spawnContainmentSubtasks(
  rawPayload: { issueKey?: string } & WrappedPayload<{ issueKey?: string }>,
  context?: ActionContext
): Promise<unknown> {
  const payload = unwrapPayload(rawPayload);
  const issueKey = resolveIssueKey(payload.issueKey, context);

  if (!issueKey) {
    return { success: false, error: 'issueKey is required (e.g., SOC-1).' };
  }

  try {
    const res = await runSpawnContainmentSubtasks(issueKey, context?.context?.cloudId);
    return {
      success: true,
      issueKey: res.issueKey,
      createdCount: res.createdKeys.length,
      createdKeys: res.createdKeys,
      skippedReason: res.skippedReason,
      message:
        res.createdKeys.length > 0
          ? `Created ${res.createdKeys.length} containment subtask(s): ${res.createdKeys.join(', ')}`
          : res.skippedReason || 'Containment subtasks already exist for this incident.',
    };
  } catch (error) {
    return { success: false, error: String(error) };
  }
}

export async function publishPostmortem(
  rawPayload: { issueKey?: string } & WrappedPayload<{ issueKey?: string }>,
  context?: ActionContext
): Promise<unknown> {
  const payload = unwrapPayload(rawPayload);
  const issueKey = resolveIssueKey(payload.issueKey, context);

  if (!issueKey) {
    return { success: false, error: 'issueKey is required (e.g., SOC-1).' };
  }

  try {
    const res = await runPublishPostmortem(issueKey, {
      cloudId: context?.context?.cloudId,
      useUserGraph: true,
    });
    return {
      success: true,
      issueKey: res.issueKey,
      pageId: res.pageId,
      title: res.title,
      webUrl: res.webUrl,
      spaceId: res.spaceId,
      message: `Published NIST/SOC2 postmortem "${res.title}" in Confluence (Space ID: ${res.spaceId}).`,
    };
  } catch (error) {
    return { success: false, error: String(error) };
  }
}
