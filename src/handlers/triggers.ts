import { JiraIssue } from '../types/aegis';
import { addJiraCommentAdf, fetchJiraIssue } from '../services/atlassianClient';
import { buildRCACommentAdf } from '../services/aiEngine';
import { hasSecuritySignals, runIncidentAnalysis } from '../services/incidentWorkflows';
import { getStoredAnalysis, saveStoredAnalysis } from '../services/storageService';

interface IssueCreatedEvent {
  issue?: {
    id?: string;
    key?: string;
    fields?: JiraIssue['fields'];
  };
  atlassianId?: string;
}

export async function onIssueCreated(event: IssueCreatedEvent): Promise<void> {
  const issueKey = event?.issue?.key?.trim().toUpperCase();
  if (!issueKey) {
    console.warn('AegisFlow trigger skipped: missing issue.key in payload.');
    return;
  }

  try {
    const issue = await fetchJiraIssue(issueKey);

    // Never recurse on containment subtasks spawned by AegisFlow or analysts.
    if (issue.fields.issuetype?.subtask) {
      console.log(`AegisFlow trigger skipped subtask ${issueKey}.`);
      return;
    }

    if (!hasSecuritySignals(issue)) {
      console.log(`AegisFlow trigger skipped non-security issue ${issueKey}.`);
      return;
    }

    const existing = await getStoredAnalysis(issueKey);
    if (existing?.lastRcaCommentId) {
      console.log(`AegisFlow trigger skipped already-triaged issue ${issueKey}.`);
      return;
    }

    console.log(`AegisFlow autonomous triage started for ${issueKey}...`);
    const { analysis } = await runIncidentAnalysis(issueKey, {
      forceRefresh: true,
      useUserGraph: false,
    });

    const adfComment = buildRCACommentAdf(analysis);
    const commentId = await addJiraCommentAdf(issueKey, adfComment);
    await saveStoredAnalysis({
      ...analysis,
      lastRcaCommentId: commentId,
      mttrEvents: [
        ...(analysis.mttrEvents || []),
        {
          stage: 'Autonomous RCA Posted',
          timestamp: new Date().toISOString(),
          detail: `Triggered on Jira issue creation; posted internal comment #${commentId}`,
        },
      ],
    });
    console.log(
      `AegisFlow autonomous triage completed for ${issueKey}: ${analysis.severity} (Blast Radius ${analysis.blastRadiusScore}/100, Engine: ${analysis.modelUsed}).`
    );
  } catch (err) {
    console.error(`AegisFlow trigger error on ${issueKey}:`, err);
  }
}
