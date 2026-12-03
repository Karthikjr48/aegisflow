import Resolver from '@forge/resolver';
import {
  runGetCommandCenterData,
  runIncidentAnalysis,
  runPostRcaToJira,
  runPublishPostmortem,
  runSimulateThreatIncident,
  runSpawnContainmentSubtasks,
  runToggleContainmentAction,
} from '../services/incidentWorkflows';

const resolver = new Resolver();

function extractIssueKey(payloadKey: string | undefined, context: Record<string, any>): string {
  const fromContext =
    context?.extension?.issue?.key ||
    context?.extension?.issueKey ||
    context?.jira?.issueKey ||
    '';
  return String(payloadKey || fromContext).trim().toUpperCase();
}

function extractProjectKey(payloadProject: string | undefined, context: Record<string, any>): string {
  const fromContext =
    context?.extension?.project?.key ||
    context?.extension?.projectKey ||
    context?.jira?.projectKey ||
    '';
  return String(payloadProject || fromContext).trim().toUpperCase();
}

resolver.define('getIssuePanelData', async ({ payload, context }) => {
  const issueKey = extractIssueKey(payload?.issueKey, context);
  if (!issueKey) {
    return { success: false, error: 'Unable to determine Jira issue key from panel context.' };
  }
  const data = await runIncidentAnalysis(issueKey, {
    forceRefresh: false,
    useUserGraph: true,
    cloudId: context?.cloudId,
  });
  return { success: true, ...data };
});

resolver.define('reanalyzeIssue', async ({ payload, context }) => {
  const issueKey = extractIssueKey(payload?.issueKey, context);
  if (!issueKey) {
    return { success: false, error: 'issueKey is required.' };
  }
  const data = await runIncidentAnalysis(issueKey, {
    forceRefresh: true,
    useUserGraph: true,
    cloudId: context?.cloudId,
  });
  return { success: true, ...data };
});

resolver.define('spawnSubtasks', async ({ payload, context }) => {
  const issueKey = extractIssueKey(payload?.issueKey, context);
  if (!issueKey) {
    return { success: false, error: 'issueKey is required.' };
  }
  const res = await runSpawnContainmentSubtasks(issueKey, context?.cloudId);
  return { success: true, ...res };
});

resolver.define('publishPostmortem', async ({ payload, context }) => {
  const issueKey = extractIssueKey(payload?.issueKey, context);
  if (!issueKey) {
    return { success: false, error: 'issueKey is required.' };
  }
  const res = await runPublishPostmortem(issueKey, {
    cloudId: context?.cloudId,
    useUserGraph: true,
  });
  return { success: true, ...res };
});

resolver.define('postRcaToJira', async ({ payload, context }) => {
  const issueKey = extractIssueKey(payload?.issueKey, context);
  if (!issueKey) {
    return { success: false, error: 'issueKey is required.' };
  }
  const res = await runPostRcaToJira({
    issueKey,
    transitionToInProgress: payload?.transitionToInProgress !== false,
    cloudId: context?.cloudId,
  });
  return { success: true, ...res };
});

resolver.define('getCommandCenterData', async ({ payload, context }) => {
  const projectKey = extractProjectKey(payload?.projectKey, context);
  const data = await runGetCommandCenterData(projectKey || undefined);
  return { success: true, ...data };
});

resolver.define('toggleContainmentAction', async ({ payload, context }) => {
  const issueKey = extractIssueKey(payload?.issueKey, context);
  const actionId = String(payload?.actionId || '').trim();
  const completed = Boolean(payload?.completed);
  if (!issueKey || !actionId) {
    return { success: false, error: 'issueKey and actionId are required.' };
  }
  const res = await runToggleContainmentAction(issueKey, actionId, completed);
  return { success: true, ...res };
});

resolver.define('simulateThreatIncident', async ({ payload, context }) => {
  const projectKey = extractProjectKey(payload?.projectKey, context) || 'SOC';
  const scenarioId = String(payload?.scenarioId || 'oauth-replay').trim();
  const res = await runSimulateThreatIncident(projectKey, scenarioId, context?.cloudId);
  return { success: true, ...res };
});

export const resolverHandler = resolver.getDefinitions();
