import React, { useCallback, useEffect, useState } from 'react';
import type { FullContext } from '@forge/bridge';
import {
  Badge,
  Box,
  Button,
  ButtonGroup,
  Checkbox,
  CodeBlock,
  Heading,
  Inline,
  Link,
  LinkButton,
  List,
  ListItem,
  Lozenge,
  ProgressBar,
  ProgressTracker,
  SectionMessage,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Tag,
  TagGroup,
  Text,
  User,
} from '@forge/react';
import {
  IssuePanelResponse,
  PostRcaResponse,
  PublishPostmortemResponse,
  SpawnSubtasksResponse,
  TeamworkGraphContext,
  ThreatAnalysis,
  ToggleContainmentResponse,
} from './types';
import {
  buildCisoBriefMarkdown,
  buildNistTrackerItems,
  callResolver,
  cardSurfaceStyle,
  computeMttrSummary,
  criticalBannerStyle,
  formatTimestamp,
  infoCardStyle,
  severityLozengeAppearance,
  severityTagColor,
  successCardStyle,
  sunkenCardStyle,
} from './uiHelpers';

interface ThreatPanelProps {
  context?: FullContext;
}

export const ThreatPanel: React.FC<ThreatPanelProps> = ({ context }) => {
  const issueKeyFromCtx = String(
    context?.extension?.issue?.key || context?.extension?.issueKey || ''
  ).trim();

  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<ThreatAnalysis | null>(null);
  const [teamworkContext, setTeamworkContext] = useState<TeamworkGraphContext | null>(null);
  const [issueUrl, setIssueUrl] = useState<string>('');
  const [statusNotice, setStatusNotice] = useState<{
    appearance: 'information' | 'success' | 'warning' | 'error';
    title: string;
    body: string;
    linkUrl?: string;
    linkLabel?: string;
  } | null>(null);

  const loadPanel = useCallback(
    async (forceReanalyze = false) => {
      setLoading(true);
      setStatusNotice(null);
      try {
        const fn = forceReanalyze ? 'reanalyzeIssue' : 'getIssuePanelData';
        const res = await callResolver<IssuePanelResponse>(fn, {
          issueKey: issueKeyFromCtx || undefined,
        });
        if (!res.success || !res.analysis) {
          setStatusNotice({
            appearance: 'error',
            title: 'Unable to load threat analysis',
            body: res.error || 'Verify app permissions and try refreshing.',
          });
        } else {
          setAnalysis(res.analysis);
          setTeamworkContext(res.teamworkContext || null);
          setIssueUrl(res.issueUrl || '');
        }
      } catch (err) {
        setStatusNotice({
          appearance: 'error',
          title: 'Resolver Invocation Error',
          body: err instanceof Error ? err.message : String(err),
        });
      } finally {
        setLoading(false);
      }
    },
    [issueKeyFromCtx]
  );

  useEffect(() => {
    void loadPanel(false);
  }, [loadPanel]);

  const handleToggleContainment = async (actionId: string, completed: boolean) => {
    if (!analysis) return;
    setBusyAction(`toggle:${actionId}`);
    try {
      const res = await callResolver<ToggleContainmentResponse>('toggleContainmentAction', {
        issueKey: analysis.issueKey,
        actionId,
        completed,
      });
      if (res.success && res.analysis) {
        setAnalysis(res.analysis);
        setStatusNotice({
          appearance: completed ? 'success' : 'information',
          title: completed ? 'Containment Control Mitigated' : 'Containment Control Reopened',
          body: `Residual Blast Radius recalculated to ${res.analysis.blastRadiusScore}/100 (NIST Stage: ${res.analysis.nistPhase}).`,
        });
      } else {
        setStatusNotice({
          appearance: 'error',
          title: 'Failed Updating Control State',
          body: res.error || 'Unable to persist containment checklist change.',
        });
      }
    } catch (err) {
      setStatusNotice({
        appearance: 'error',
        title: 'Mitigation Update Error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSpawnSubtasks = async () => {
    if (!analysis) return;
    setBusyAction('subtasks');
    try {
      const res = await callResolver<SpawnSubtasksResponse>('spawnSubtasks', {
        issueKey: analysis.issueKey,
      });
      if (res.analysis) setAnalysis(res.analysis);
      if (!res.success) {
        setStatusNotice({
          appearance: 'error',
          title: 'Subtask Creation Failed',
          body: res.error || 'Could not spawn containment subtasks.',
        });
      } else if (res.createdKeys && res.createdKeys.length > 0) {
        setStatusNotice({
          appearance: 'success',
          title: 'Containment Subtasks Spawned',
          body: `Created ${res.createdKeys.length} actionable Jira subtasks: ${res.createdKeys.join(', ')}.`,
        });
      } else {
        setStatusNotice({
          appearance: 'information',
          title: 'Containment Subtasks Already Tracked',
          body: res.skippedReason || 'Existing containment subtasks found on this incident.',
        });
      }
    } catch (err) {
      setStatusNotice({
        appearance: 'error',
        title: 'Subtask Request Error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handlePublishPostmortem = async () => {
    if (!analysis) return;
    setBusyAction('postmortem');
    try {
      const res = await callResolver<PublishPostmortemResponse>('publishPostmortem', {
        issueKey: analysis.issueKey,
      });
      if (res.analysis) setAnalysis(res.analysis);
      if (!res.success) {
        setStatusNotice({
          appearance: 'error',
          title: 'Confluence Publish Failed',
          body: res.error || 'Unable to publish postmortem page.',
        });
      } else {
        setStatusNotice({
          appearance: 'success',
          title: 'Blameless Postmortem Published',
          body: `Created Confluence page "${res.title || analysis.issueKey}" (ID: ${res.pageId || 'new'}).`,
          linkUrl: res.webUrl,
          linkLabel: 'Open Confluence Postmortem',
        });
      }
    } catch (err) {
      setStatusNotice({
        appearance: 'error',
        title: 'Confluence Request Error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handlePostRca = async () => {
    if (!analysis) return;
    setBusyAction('rca');
    try {
      const res = await callResolver<PostRcaResponse>('postRcaToJira', {
        issueKey: analysis.issueKey,
        transitionToInProgress: true,
      });
      if (res.analysis) setAnalysis(res.analysis);
      if (!res.success) {
        setStatusNotice({
          appearance: 'error',
          title: 'RCA Comment Update Failed',
          body: res.error || 'Could not post RCA comment to Jira.',
        });
      } else {
        setStatusNotice({
          appearance: 'success',
          title: 'Executive RCA Posted to Jira Activity',
          body: res.transitioned
            ? `Posted comment #${res.commentId || ''} and transitioned ${analysis.issueKey} to "${res.status || 'In Progress'}".`
            : `Posted internal RCA comment #${res.commentId || ''} to ${analysis.issueKey}.`,
        });
      }
    } catch (err) {
      setStatusNotice({
        appearance: 'error',
        title: 'RCA Update Error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyAction(null);
    }
  };

  if (loading && !analysis) {
    return (
      <Box xcss={cardSurfaceStyle}>
        <Stack space="space.150" alignInline="center">
          <Spinner size="large" label="Loading AegisFlow analysis" />
          <Text weight="semibold">
            Running AegisFlow Security Triage &amp; Teamwork Graph Correlation...
          </Text>
          <Text size="small" color="color.text.subtlest">
            Zero-Egress Atlassian-hosted execution (Runs on Atlassian)
          </Text>
        </Stack>
      </Box>
    );
  }

  if (!analysis) {
    return (
      <Stack space="space.150">
        {statusNotice && (
          <SectionMessage appearance={statusNotice.appearance} title={statusNotice.title}>
            <Text>{statusNotice.body}</Text>
          </SectionMessage>
        )}
        <Button appearance="primary" onClick={() => void loadPanel(true)}>
          Retry Threat Analysis
        </Button>
      </Stack>
    );
  }

  const blastFraction = Math.min(1, Math.max(0, analysis.blastRadiusScore / 100));
  const baseBlast = analysis.baseBlastRadiusScore ?? analysis.blastRadiusScore;
  const completedIds = new Set(analysis.completedContainmentIds || []);
  const totalActions = analysis.containmentActions.length;
  const mitigatedCount = analysis.containmentActions.filter((a) => completedIds.has(a.id)).length;
  const mitigationFraction = totalActions > 0 ? mitigatedCount / totalActions : 0;
  const isClaude = analysis.engineMode === 'forge-llm-claude';

  return (
    <Stack space="space.200">
      <Box xcss={analysis.severity === 'CRITICAL' && mitigatedCount < totalActions ? criticalBannerStyle : cardSurfaceStyle}>
        <Stack space="space.150">
          <Inline spread="space-between" alignBlock="center" shouldWrap rowSpace="space.100">
            <Inline space="space.100" alignBlock="center" shouldWrap>
              <Heading size="medium">AegisFlow Threat Intelligence</Heading>
              <Lozenge appearance={severityLozengeAppearance(analysis.severity)} isBold>
                {analysis.severity}
              </Lozenge>
              <Lozenge appearance={isClaude ? 'discovery' : 'inprogress'}>
                {isClaude ? 'Forge LLM · Claude' : 'Zero-Egress Engine'}
              </Lozenge>
              <Lozenge appearance="success">Runs on Atlassian</Lozenge>
            </Inline>
            <Button
              appearance="subtle"
              iconBefore="refresh"
              isDisabled={loading || busyAction !== null}
              onClick={() => void loadPanel(true)}
            >
              Re-analyze
            </Button>
          </Inline>

          <Inline spread="space-between" alignBlock="center" shouldWrap rowSpace="space.075">
            <Text weight="medium">
              {analysis.issueKey} · {analysis.threatCategory}
            </Text>
            <Text size="small" color="color.text.subtlest">
              Confidence: {analysis.confidencePct}% · Analyzed {formatTimestamp(analysis.analyzedAt)}
            </Text>
          </Inline>

          <Stack space="space.075">
            <Inline spread="space-between" alignBlock="center" shouldWrap>
              <Text size="small" weight="bold">
                {mitigatedCount > 0 ? 'Residual Blast Radius Risk' : 'Blast Radius Risk Score'}
                {mitigatedCount > 0 && baseBlast !== analysis.blastRadiusScore
                  ? ` (Reduced from ${baseBlast}/100 · ${mitigatedCount}/${totalActions} Mitigated)`
                  : ''}
              </Text>
              <Badge appearance={analysis.blastRadiusScore >= 75 ? 'important' : 'primary'}>
                {analysis.blastRadiusScore} / 100
              </Badge>
            </Inline>
            <ProgressBar
              value={blastFraction}
              appearance={analysis.blastRadiusScore <= 45 ? 'success' : 'default'}
              ariaLabel={`Blast radius score ${analysis.blastRadiusScore} out of 100`}
            />
          </Stack>
        </Stack>
      </Box>

      {analysis.engineNotice && (
        <SectionMessage appearance="information" title="Hybrid Zero-Egress Engine Status">
          <Text size="small">{analysis.engineNotice}</Text>
        </SectionMessage>
      )}

      {statusNotice && (
        <SectionMessage appearance={statusNotice.appearance} title={statusNotice.title}>
          <Stack space="space.075">
            <Text>{statusNotice.body}</Text>
            {statusNotice.linkUrl && (
              <Link href={statusNotice.linkUrl} openNewTab>
                {statusNotice.linkLabel || 'Open link'}
              </Link>
            )}
          </Stack>
        </SectionMessage>
      )}

      <Box xcss={cardSurfaceStyle}>
        <Stack space="space.100">
          <Text size="small" weight="bold">
            NIST SP 800-61 Response Stage: {analysis.nistPhase}
          </Text>
          <ProgressTracker
            spacing="compact"
            label="NIST incident lifecycle"
            items={buildNistTrackerItems(analysis.nistPhase)}
          />
        </Stack>
      </Box>

      <Inline space="space.100" shouldWrap rowSpace="space.100" alignBlock="center">
        <ButtonGroup label="Incident Response Automation">
          <Button
            appearance="primary"
            iconBefore="subtask"
            isDisabled={busyAction !== null}
            onClick={() => void handleSpawnSubtasks()}
          >
            {busyAction === 'subtasks'
              ? 'Spawning Subtasks...'
              : analysis.subtasksCreated && analysis.subtasksCreated.length > 0
                ? `Subtasks Spawned (${analysis.subtasksCreated.length})`
                : 'Spawn Containment Subtasks'}
          </Button>
          <Button
            appearance="default"
            iconBefore="document"
            isDisabled={busyAction !== null}
            onClick={() => void handlePublishPostmortem()}
          >
            {busyAction === 'postmortem'
              ? 'Publishing Postmortem...'
              : 'Publish Confluence Postmortem'}
          </Button>
          <Button
            appearance="default"
            iconBefore="comment"
            isDisabled={busyAction !== null}
            onClick={() => void handlePostRca()}
          >
            {busyAction === 'rca'
              ? 'Posting RCA...'
              : 'Post RCA & Move to In Progress'}
          </Button>
        </ButtonGroup>

        {analysis.postmortemUrl && (
          <LinkButton href={analysis.postmortemUrl} target="_blank" appearance="subtle">
            Open Postmortem Page
          </LinkButton>
        )}
        {issueUrl && (
          <LinkButton href={issueUrl} target="_blank" appearance="subtle">
            Open Issue
          </LinkButton>
        )}
      </Inline>

      {analysis.subtasksCreated && analysis.subtasksCreated.length > 0 && (
        <Box xcss={sunkenCardStyle}>
          <Stack space="space.075">
            <Text size="small" weight="bold">
              Active Containment Subtasks
            </Text>
            <TagGroup>
              {analysis.subtasksCreated.map((subKey) => (
                <Tag key={subKey} text={subKey} color="teal" appearance="rounded" />
              ))}
            </TagGroup>
          </Stack>
        </Box>
      )}

      <Tabs id="aegisflow-panel-tabs">
        <TabList>
          <Tab>Overview &amp; Blast Radius</Tab>
          <Tab>
            Containment Plan ({mitigatedCount}/{totalActions})
          </Tab>
          <Tab>
            Runbooks &amp; Graph ({analysis.runbookMatches.length})
          </Tab>
          <Tab>Audit &amp; CISO Brief</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <Box xcss={cardSurfaceStyle}>
                <Stack space="space.100">
                  <Heading size="xsmall">MITRE ATT&amp;CK &amp; Regulatory Mapping</Heading>
                  <TagGroup>
                    <Tag
                      text={`Tactic: ${analysis.mitreTactic}`}
                      color={severityTagColor(analysis.severity)}
                      appearance="rounded"
                    />
                    <Tag
                      text={`Technique: ${analysis.mitreTechnique}`}
                      color="purple"
                      appearance="rounded"
                    />
                    {analysis.complianceImpact.map((framework) => (
                      <Tag
                        key={framework}
                        text={framework}
                        color="blue"
                        appearance="rounded"
                      />
                    ))}
                  </TagGroup>
                </Stack>
              </Box>

              <Box xcss={cardSurfaceStyle}>
                <Stack space="space.075">
                  <Heading size="xsmall">Executive Summary</Heading>
                  <Text>{analysis.executiveSummary}</Text>
                </Stack>
              </Box>

              <SectionMessage appearance="warning" title="Root Cause Hypothesis">
                <Text>{analysis.rootCauseHypothesis}</Text>
              </SectionMessage>

              <Box xcss={cardSurfaceStyle}>
                <Stack space="space.100">
                  <Heading size="xsmall">Business Impact &amp; Affected Systems</Heading>
                  <Text>{analysis.impactSummary}</Text>
                  {analysis.affectedSystems.length > 0 && (
                    <TagGroup>
                      {analysis.affectedSystems.map((sys) => (
                        <Tag key={sys} text={sys} color="grey" appearance="rounded" />
                      ))}
                    </TagGroup>
                  )}
                </Stack>
              </Box>

              {analysis.lessonsLearned.length > 0 && (
                <Box xcss={cardSurfaceStyle}>
                  <Stack space="space.075">
                    <Heading size="xsmall">Recommended Hardening Controls</Heading>
                    <List type="unordered">
                      {analysis.lessonsLearned.map((item, idx) => (
                        <ListItem key={`lesson-${idx}`}>{item}</ListItem>
                      ))}
                    </List>
                  </Stack>
                </Box>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <Box xcss={sunkenCardStyle}>
                <Stack space="space.075">
                  <Inline spread="space-between" alignBlock="center">
                    <Text size="small" weight="bold">
                      Interactive Mitigation Progress ({mitigatedCount} of {totalActions} controls mitigated)
                    </Text>
                    <Lozenge appearance={mitigatedCount === totalActions ? 'success' : 'inprogress'}>
                      {Math.round(mitigationFraction * 100)}% Contained
                    </Lozenge>
                  </Inline>
                  <ProgressBar
                    value={mitigationFraction}
                    appearance="success"
                    ariaLabel="Containment playbook mitigation completion"
                  />
                </Stack>
              </Box>

              {analysis.containmentActions.map((action, index) => {
                const isDone = completedIds.has(action.id);
                return (
                  <Box key={action.id || index} xcss={isDone ? successCardStyle : cardSurfaceStyle}>
                    <Stack space="space.100">
                      <Inline spread="space-between" alignBlock="center" shouldWrap rowSpace="space.075">
                        <Text weight="bold">
                          {index + 1}. {action.title}
                        </Text>
                        <Inline space="space.075" alignBlock="center">
                          <Lozenge appearance={severityLozengeAppearance(action.priority)}>
                            {action.priority}
                          </Lozenge>
                          <Lozenge appearance="inprogress">SLA: {action.slaMinutes}m</Lozenge>
                          <Lozenge appearance="default">{action.ownerRole}</Lozenge>
                        </Inline>
                      </Inline>
                      <Text size="small">{action.description}</Text>
                      <Checkbox
                        name={`mitigate-${action.id}`}
                        isChecked={isDone}
                        isDisabled={busyAction !== null}
                        label={
                          isDone
                            ? 'Mitigated (Persisted in Forge KVS · Residual risk reduced)'
                            : 'Mark Control Mitigated'
                        }
                        onChange={(e) =>
                          void handleToggleContainment(action.id, Boolean(e?.target?.checked))
                        }
                      />
                    </Stack>
                  </Box>
                );
              })}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              {teamworkContext && (
                <Box xcss={infoCardStyle}>
                  <Stack space="space.100">
                    <Inline spread="space-between" alignBlock="center" shouldWrap>
                      <Heading size="xsmall">
                        Teamwork Graph · Recommended Incident Commander
                      </Heading>
                      <Lozenge appearance="discovery">
                        {teamworkContext.source === 'teamwork-graph'
                          ? 'Atlassian Teamwork Graph'
                          : 'Jira + Confluence Correlated'}
                      </Lozenge>
                    </Inline>

                    <Inline space="space.150" alignBlock="center" shouldWrap>
                      {teamworkContext.recommendedResponder.accountId ? (
                        <User accountId={teamworkContext.recommendedResponder.accountId} />
                      ) : (
                        <Text weight="bold">
                          {teamworkContext.recommendedResponder.displayName}
                        </Text>
                      )}
                      <Lozenge appearance="inprogress">
                        {teamworkContext.recommendedResponder.role}
                      </Lozenge>
                      {teamworkContext.teamName && (
                        <Lozenge appearance="default">Team: {teamworkContext.teamName}</Lozenge>
                      )}
                    </Inline>

                    <Text size="small">{teamworkContext.recommendedResponder.rationale}</Text>

                    {teamworkContext.graphSignals.length > 0 && (
                      <List type="unordered">
                        {teamworkContext.graphSignals.map((sig, idx) => (
                          <ListItem key={`sig-${idx}`}>{sig}</ListItem>
                        ))}
                      </List>
                    )}
                  </Stack>
                </Box>
              )}

              <Box xcss={cardSurfaceStyle}>
                <Stack space="space.100">
                  <Heading size="xsmall">
                    Matched Confluence Security Runbooks ({analysis.runbookMatches.length})
                  </Heading>
                  {analysis.runbookMatches.length === 0 ? (
                    <Text size="small" color="color.text.subtlest">
                      No matching Confluence runbooks were found for this signature. Publish a postmortem to seed future SOP retrieval.
                    </Text>
                  ) : (
                    <Stack space="space.100">
                      {analysis.runbookMatches.map((rb) => (
                        <Box key={rb.id} xcss={sunkenCardStyle}>
                          <Stack space="space.075">
                            <Inline spread="space-between" alignBlock="center" shouldWrap>
                              <Link href={rb.url} openNewTab>
                                {rb.title}
                              </Link>
                              <Lozenge appearance="success">
                                Relevance {rb.relevanceScore}%
                              </Lozenge>
                            </Inline>
                            {rb.matchedTerms.length > 0 && (
                              <TagGroup>
                                {rb.matchedTerms.map((term) => (
                                  <Tag
                                    key={term}
                                    text={term}
                                    color="teal"
                                    appearance="rounded"
                                  />
                                ))}
                              </TagGroup>
                            )}
                            {rb.excerpt && (
                              <Text size="small" color="color.text.subtlest">
                                {rb.excerpt}
                              </Text>
                            )}
                          </Stack>
                        </Box>
                      ))}
                    </Stack>
                  )}
                </Stack>
              </Box>

              {teamworkContext && teamworkContext.relatedIssues.length > 0 && (
                <Box xcss={cardSurfaceStyle}>
                  <Stack space="space.100">
                    <Heading size="xsmall">Correlated Jira Work Items</Heading>
                    {teamworkContext.relatedIssues.map((rel) => (
                      <Box key={rel.key} xcss={sunkenCardStyle}>
                        <Inline spread="space-between" alignBlock="center" shouldWrap>
                          <Inline space="space.100" alignBlock="center">
                            {rel.url ? (
                              <Link href={rel.url} openNewTab>
                                {rel.key}
                              </Link>
                            ) : (
                              <Text weight="bold">{rel.key}</Text>
                            )}
                            <Text size="small">{rel.summary}</Text>
                          </Inline>
                          <Inline space="space.075">
                            <Lozenge appearance="default">{rel.priority}</Lozenge>
                            <Lozenge appearance="inprogress">{rel.status}</Lozenge>
                          </Inline>
                        </Inline>
                      </Box>
                    ))}
                  </Stack>
                </Box>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <Box xcss={infoCardStyle}>
                <Stack space="space.075">
                  <Inline spread="space-between" alignBlock="center" shouldWrap>
                    <Heading size="xsmall">Zero-Egress Security &amp; MTTR Telemetry</Heading>
                    <Lozenge appearance="success" isBold>
                      0 Outbound Network Calls
                    </Lozenge>
                  </Inline>
                  <Text size="small">
                    Execution Boundary: Atlassian Forge Hosted Compute (`Runs on Atlassian`) · Engine: {analysis.modelUsed}
                  </Text>
                  <Text size="small" weight="semibold">
                    Observed Response Speed: {computeMttrSummary(analysis)}
                  </Text>
                </Stack>
              </Box>

              <Box xcss={cardSurfaceStyle}>
                <Stack space="space.100">
                  <Heading size="xsmall">Immutable Incident Audit Timeline</Heading>
                  {!analysis.mttrEvents || analysis.mttrEvents.length === 0 ? (
                    <Text size="small" color="color.text.subtlest">
                      Initial Threat Analysis recorded at {formatTimestamp(analysis.analyzedAt)}.
                    </Text>
                  ) : (
                    <Stack space="space.075">
                      {analysis.mttrEvents.map((ev, idx) => (
                        <Box key={`mttr-${idx}`} xcss={sunkenCardStyle}>
                          <Inline spread="space-between" alignBlock="center" shouldWrap rowSpace="space.050">
                            <Inline space="space.075" alignBlock="center">
                              <Lozenge appearance="inprogress">{ev.stage}</Lozenge>
                              <Text size="small">{ev.detail}</Text>
                            </Inline>
                            <Text size="small" color="color.text.subtlest">
                              {formatTimestamp(ev.timestamp)}
                            </Text>
                          </Inline>
                        </Box>
                      ))}
                    </Stack>
                  )}
                </Stack>
              </Box>

              <Box xcss={cardSurfaceStyle}>
                <Stack space="space.100">
                  <Heading size="xsmall">Executive CISO &amp; Board Status Brief</Heading>
                  <Text size="small" color="color.text.subtlest">
                    Ready to copy into CISO briefings, Slack incident channels, or SOC2 audit evidence packages:
                  </Text>
                  <CodeBlock
                    language="markdown"
                    text={buildCisoBriefMarkdown(analysis, teamworkContext)}
                    shouldWrapLongLines
                  />
                </Stack>
              </Box>
            </Stack>
          </Box>
        </TabPanel>
      </Tabs>
    </Stack>
  );
};
