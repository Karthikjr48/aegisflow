import React, { useCallback, useEffect, useMemo, useState } from 'react';
import type { FullContext } from '@forge/bridge';
import {
  Badge,
  BarChart,
  Box,
  Button,
  ButtonGroup,
  CodeBlock,
  DonutChart,
  DynamicTable,
  EmptyState,
  Heading,
  Inline,
  Link,
  LinkButton,
  Lozenge,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalTitle,
  ModalTransition,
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
  Textfield,
  User,
} from '@forge/react';
import type { DynamicTableProps } from '@atlaskit/forge-react-types';
import {
  CommandCenterResponse,
  IncidentListEntry,
  IssuePanelResponse,
  PostRcaResponse,
  PublishPostmortemResponse,
  SeverityLevel,
  SimulateThreatResponse,
  SpawnSubtasksResponse,
} from './types';
import {
  buildNistTrackerItems,
  callResolver,
  cardSurfaceStyle,
  chartTileStyle,
  infoCardStyle,
  kpiTileStyle,
  priorityToDefaultBlastRadius,
  priorityToSeverity,
  severityLozengeAppearance,
  severityTagColor,
  sunkenCardStyle,
} from './uiHelpers';

interface CommandCenterProps {
  context?: FullContext;
}

const ROVO_MCP_TOOLS = [
  { key: 'list-incidents-action', desc: 'Real-time SOC queue KPIs, active blast radius telemetry & filterable triage list' },
  { key: 'analyze-incident-action', desc: 'Zero-egress AI threat triage, MITRE ATT&CK, NIST & Teamwork Graph routing' },
  { key: 'search-runbooks-action', desc: 'Confluence security SOP retrieval & relevance scoring across spaces' },
  { key: 'update-jira-action', desc: 'Structured ADF Root Cause Analysis posting & automated status transition' },
  { key: 'spawn-subtasks-action', desc: 'Automated SLA containment subtask creation under parent incident' },
  { key: 'publish-postmortem-action', desc: 'Blameless Confluence incident postmortem publishing with full audit trail' },
];

const SIMULATION_SCENARIOS = [
  {
    id: 'oauth-replay',
    title: 'OAuth Token Replay & Gateway Brute Force',
    severity: 'CRITICAL' as SeverityLevel,
    detail: 'Simulates 412 anomalous OAuth 2.0 refresh token replay attempts hitting the Auth Gateway.',
  },
  {
    id: 'ransomware-lateral',
    title: 'Ransomware Lateral Movement & SMB Encryption',
    severity: 'CRITICAL' as SeverityLevel,
    detail: 'Simulates EDR alert on anomalous SMB lateral movement and vssadmin shadow copy deletion.',
  },
  {
    id: 's3-exfiltration',
    title: 'Cloud IAM Key Leak & S3 Data Exfiltration',
    severity: 'HIGH' as SeverityLevel,
    detail: 'Simulates GuardDuty alert on cross-account STS AssumeRole and abnormal S3 GetObject bursts.',
  },
  {
    id: 'sqli-credential',
    title: 'SQL Injection Attack Against Identity Store',
    severity: 'HIGH' as SeverityLevel,
    detail: 'Simulates Edge WAF critical block on union-based SQL injection payloads probing identity tables.',
  },
];

export const CommandCenter: React.FC<CommandCenterProps> = ({ context }) => {
  const projectKeyFromCtx = String(
    context?.extension?.project?.key || context?.extension?.projectKey || 'SOC'
  ).trim();

  const [loading, setLoading] = useState(true);
  const [busyRowKey, setBusyRowKey] = useState<string | null>(null);
  const [simulatingId, setSimulatingId] = useState<string | null>(null);
  const [showSimModal, setShowSimModal] = useState(false);
  const [inspectedLoading, setInspectedLoading] = useState(false);
  const [inspectedIncident, setInspectedIncident] = useState<IssuePanelResponse | null>(null);
  const [data, setData] = useState<CommandCenterResponse | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | SeverityLevel>('ALL');
  const [banner, setBanner] = useState<{
    appearance: 'information' | 'success' | 'warning' | 'error';
    title: string;
    body: string;
    linkUrl?: string;
    linkLabel?: string;
  } | null>(null);

  const loadCommandCenter = useCallback(async () => {
    setLoading(true);
    try {
      const res = await callResolver<CommandCenterResponse>('getCommandCenterData', {
        projectKey: projectKeyFromCtx || 'SOC',
      });
      if (!res.success) {
        setBanner({
          appearance: 'error',
          title: 'Failed to Load SOC Command Center',
          body: res.error || 'Could not query active Jira incidents or Confluence runbooks.',
        });
      } else {
        setData(res);
      }
    } catch (err) {
      setBanner({
        appearance: 'error',
        title: 'Resolver Connection Error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setLoading(false);
    }
  }, [projectKeyFromCtx]);

  useEffect(() => {
    void loadCommandCenter();
  }, [loadCommandCenter]);

  const handleInspect = async (issueKey: string) => {
    setInspectedLoading(true);
    setInspectedIncident(null);
    try {
      const res = await callResolver<IssuePanelResponse>('getIssuePanelData', { issueKey });
      if (res.success && res.analysis) {
        setInspectedIncident(res);
      } else {
        setBanner({
          appearance: 'error',
          title: `Could Not Inspect ${issueKey}`,
          body: res.error || 'Failed retrieving detailed forensics.',
        });
      }
    } catch (err) {
      setBanner({
        appearance: 'error',
        title: `Inspect Error for ${issueKey}`,
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setInspectedLoading(false);
    }
  };

  const handleSimulateThreat = async (scenarioId: string) => {
    setSimulatingId(scenarioId);
    setBanner(null);
    try {
      const res = await callResolver<SimulateThreatResponse>('simulateThreatIncident', {
        projectKey: data?.projectKey || projectKeyFromCtx || 'SOC',
        scenarioId,
      });
      if (res.success && res.issueKey) {
        setShowSimModal(false);
        setBanner({
          appearance: 'success',
          title: `Simulated SIEM Threat Created: ${res.issueKey}`,
          body: `${res.scenarioLabel || scenarioId} -> Triaged as ${res.analysis?.severity || 'HIGH'} (Blast Radius ${res.analysis?.blastRadiusScore ?? '-'}/100) with autonomous RCA comment posted.`,
          linkUrl: `${data?.siteBaseUrl || ''}/browse/${res.issueKey}`,
          linkLabel: `Open ${res.issueKey}`,
        });
        await loadCommandCenter();
      } else {
        setBanner({
          appearance: 'error',
          title: 'Threat Simulation Failed',
          body: res.error || 'Unable to create simulated security incident.',
        });
      }
    } catch (err) {
      setBanner({
        appearance: 'error',
        title: 'Simulation Request Error',
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setSimulatingId(null);
    }
  };

  const runRowAction = async (
    issueKey: string,
    action: 'analyze' | 'subtasks' | 'postmortem' | 'rca'
  ) => {
    setBusyRowKey(`${issueKey}:${action}`);
    setBanner(null);
    try {
      if (action === 'analyze') {
        const res = await callResolver<IssuePanelResponse>('reanalyzeIssue', { issueKey });
        if (inspectedIncident?.analysis?.issueKey === issueKey && res.analysis) {
          setInspectedIncident(res);
        }
        setBanner({
          appearance: res.success ? 'success' : 'error',
          title: res.success ? `Analyzed ${issueKey}` : `Analysis Failed for ${issueKey}`,
          body: res.success && res.analysis
            ? `Severity: ${res.analysis.severity} · Blast Radius ${res.analysis.blastRadiusScore}/100 · Category: ${res.analysis.threatCategory}.`
            : res.error || 'Unable to complete threat analysis.',
        });
      } else if (action === 'subtasks') {
        const res = await callResolver<SpawnSubtasksResponse>('spawnSubtasks', { issueKey });
        if (inspectedIncident?.analysis?.issueKey === issueKey && res.analysis) {
          setInspectedIncident((prev) => (prev ? { ...prev, analysis: res.analysis } : prev));
        }
        setBanner({
          appearance: res.success ? 'success' : 'error',
          title: res.success ? `Subtasks Processed for ${issueKey}` : `Subtask Failed for ${issueKey}`,
          body: res.success
            ? res.createdKeys && res.createdKeys.length > 0
              ? `Spawned ${res.createdKeys.join(', ')}.`
              : res.skippedReason || 'Subtasks verified.'
            : res.error || 'Failed creating subtasks.',
        });
      } else if (action === 'rca') {
        const res = await callResolver<PostRcaResponse>('postRcaToJira', {
          issueKey,
          transitionToInProgress: true,
        });
        if (inspectedIncident?.analysis?.issueKey === issueKey && res.analysis) {
          setInspectedIncident((prev) => (prev ? { ...prev, analysis: res.analysis } : prev));
        }
        setBanner({
          appearance: res.success ? 'success' : 'error',
          title: res.success ? `RCA Posted to ${issueKey}` : `RCA Failed for ${issueKey}`,
          body: res.success
            ? `Posted comment #${res.commentId || ''} (Status: ${res.status || 'Updated'}).`
            : res.error || 'Failed posting RCA.',
        });
      } else {
        const res = await callResolver<PublishPostmortemResponse>('publishPostmortem', { issueKey });
        if (inspectedIncident?.analysis?.issueKey === issueKey && res.analysis) {
          setInspectedIncident((prev) => (prev ? { ...prev, analysis: res.analysis } : prev));
        }
        setBanner({
          appearance: res.success ? 'success' : 'error',
          title: res.success ? `Postmortem Ready for ${issueKey}` : `Postmortem Failed for ${issueKey}`,
          body: res.success
            ? `Confluence page "${res.title || issueKey}" published.`
            : res.error || 'Failed publishing Confluence postmortem.',
          linkUrl: res.webUrl,
          linkLabel: 'Open Confluence Postmortem',
        });
      }
      await loadCommandCenter();
    } catch (err) {
      setBanner({
        appearance: 'error',
        title: `Action failed on ${issueKey}`,
        body: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyRowKey(null);
    }
  };

  const incidents = useMemo(() => data?.incidents || [], [data]);

  const filteredIncidents = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return incidents.filter((inc) => {
      const sev = inc.cachedSeverity || priorityToSeverity(inc.priority);
      if (severityFilter !== 'ALL' && sev !== severityFilter) return false;
      if (!q) return true;
      return (
        inc.key.toLowerCase().includes(q) ||
        inc.summary.toLowerCase().includes(q) ||
        inc.status.toLowerCase().includes(q) ||
        (inc.cachedCategory || '').toLowerCase().includes(q)
      );
    });
  }, [incidents, searchTerm, severityFilter]);

  const severityChartData = useMemo(() => {
    const counts: Record<SeverityLevel, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };
    for (const inc of incidents) {
      const sev = inc.cachedSeverity || priorityToSeverity(inc.priority);
      counts[sev] += 1;
    }
    return (Object.keys(counts) as SeverityLevel[])
      .filter((k) => counts[k] > 0)
      .map((severity) => ({ severity, count: counts[severity] }));
  }, [incidents]);

  const blastChartData = useMemo(
    () =>
      incidents.slice(0, 8).map((inc) => ({
        key: inc.key,
        score: inc.cachedBlastRadius ?? priorityToDefaultBlastRadius(inc.priority),
        severity: inc.cachedSeverity || priorityToSeverity(inc.priority),
      })),
    [incidents]
  );

  const tableHead: DynamicTableProps['head'] = {
    cells: [
      { key: 'key', content: 'Incident', isSortable: true, width: 10 },
      { key: 'summary', content: 'Summary & Threat Class', isSortable: true, width: 28 },
      { key: 'severity', content: 'Severity', isSortable: true, width: 10 },
      { key: 'blast', content: 'Blast Radius', isSortable: true, width: 10 },
      { key: 'status', content: 'Status', isSortable: true, width: 11 },
      { key: 'artifacts', content: 'Mitigation & Docs', isSortable: false, width: 13 },
      { key: 'actions', content: 'War Room Actions', isSortable: false, width: 18 },
    ],
  };

  const tableRows: DynamicTableProps['rows'] = filteredIncidents.map((inc: IncidentListEntry) => {
    const sev = inc.cachedSeverity || priorityToSeverity(inc.priority);
    const blast = inc.cachedBlastRadius ?? priorityToDefaultBlastRadius(inc.priority);
    const issueHref = `${data?.siteBaseUrl || ''}/browse/${inc.key}`;
    const isRowBusy = busyRowKey?.startsWith(`${inc.key}:`) || false;
    const totalCtrl = inc.totalControls || 0;
    const doneCtrl = inc.completedControls || 0;

    return {
      key: inc.key,
      cells: [
        {
          key: inc.key,
          content: (
            <Link href={issueHref} openNewTab>
              {inc.key}
            </Link>
          ),
        },
        {
          key: inc.summary,
          content: (
            <Stack space="space.025">
              <Text weight="medium">{inc.summary}</Text>
              {inc.cachedCategory && (
                <Text size="small" color="color.text.subtlest">
                  {inc.cachedCategory}
                </Text>
              )}
            </Stack>
          ),
        },
        {
          key: sev,
          content: (
            <Lozenge appearance={severityLozengeAppearance(sev)} isBold>
              {sev}
            </Lozenge>
          ),
        },
        {
          key: blast,
          content: (
            <Badge appearance={blast >= 75 ? 'important' : 'primary'}>
              {blast} / 100
            </Badge>
          ),
        },
        {
          key: inc.status,
          content: <Lozenge appearance="inprogress">{inc.status}</Lozenge>,
        },
        {
          key: `${inc.key}-artifacts`,
          content: (
            <Inline space="space.050" shouldWrap>
              {totalCtrl > 0 && (
                <Lozenge appearance={doneCtrl === totalCtrl ? 'success' : 'default'}>
                  {doneCtrl}/{totalCtrl} mitigated
                </Lozenge>
              )}
              <Lozenge appearance="default">{inc.subtaskCount || 0} subtasks</Lozenge>
              {inc.hasPostmortem && <Lozenge appearance="success">Postmortem</Lozenge>}
            </Inline>
          ),
        },
        {
          key: `${inc.key}-actions`,
          content: (
            <ButtonGroup label={`Quick actions for ${inc.key}`}>
              <Button
                appearance="primary"
                spacing="compact"
                isDisabled={inspectedLoading}
                onClick={() => void handleInspect(inc.key)}
              >
                Inspect
              </Button>
              <Button
                appearance="subtle"
                spacing="compact"
                isDisabled={isRowBusy}
                onClick={() => void runRowAction(inc.key, 'analyze')}
              >
                Analyze
              </Button>
              <Button
                appearance="subtle"
                spacing="compact"
                isDisabled={isRowBusy}
                onClick={() => void runRowAction(inc.key, 'subtasks')}
              >
                Subtasks
              </Button>
              <Button
                appearance="subtle"
                spacing="compact"
                isDisabled={isRowBusy}
                onClick={() => void runRowAction(inc.key, 'postmortem')}
              >
                Postmortem
              </Button>
            </ButtonGroup>
          ),
        },
      ],
    };
  });

  if (loading && !data) {
    return (
      <Box xcss={cardSurfaceStyle} padding="space.400">
        <Stack space="space.150" alignInline="center">
          <Spinner size="large" label="Loading AegisFlow War Room" />
          <Heading size="small">Initializing AegisFlow SOC Command Center...</Heading>
          <Text size="small" color="color.text.subtlest">
            Aggregating Jira incidents, KVS threat caches, Teamwork Graph signals &amp; Confluence SOPs.
          </Text>
        </Stack>
      </Box>
    );
  }

  const kpis = data?.kpis || {
    activeIncidents: 0,
    criticalCount: 0,
    highCount: 0,
    avgBlastRadius: 0,
    postmortemsPublished: 0,
    runbooksIndexed: 0,
    aiAnalyzedCount: 0,
    claudeActiveCount: 0,
    mitigatedControlsCount: 0,
  };

  return (
    <Stack space="space.250">
      <Box xcss={cardSurfaceStyle}>
        <Inline spread="space-between" alignBlock="center" shouldWrap rowSpace="space.150">
          <Stack space="space.075">
            <Inline space="space.100" alignBlock="center" shouldWrap>
              <Heading size="large">AegisFlow · SOC War Room</Heading>
              <Lozenge appearance="success" isBold>
                Runs on Atlassian
              </Lozenge>
              <Lozenge appearance="discovery">Rovo Agent + MCP</Lozenge>
              <Lozenge appearance="inprogress">
                Project: {data?.projectKey || projectKeyFromCtx}
              </Lozenge>
            </Inline>
            <Text color="color.text.subtlest">
              Zero-Egress Security Operations, Automated Blast Radius Triage, Teamwork Graph Routing &amp; Confluence Compliance.
            </Text>
          </Stack>

          <ButtonGroup label="War Room Actions">
            <Button
              appearance="primary"
              iconBefore="warning"
              isDisabled={loading || simulatingId !== null}
              onClick={() => setShowSimModal(true)}
            >
              Simulate Threat
            </Button>
            <Button
              appearance="default"
              iconBefore="refresh"
              isDisabled={loading}
              onClick={() => void loadCommandCenter()}
            >
              Refresh War Room
            </Button>
          </ButtonGroup>
        </Inline>
      </Box>

      {banner && (
        <SectionMessage appearance={banner.appearance} title={banner.title}>
          <Stack space="space.075">
            <Text>{banner.body}</Text>
            {banner.linkUrl && (
              <Link href={banner.linkUrl} openNewTab>
                {banner.linkLabel || 'Open Page'}
              </Link>
            )}
          </Stack>
        </SectionMessage>
      )}

      <Inline space="space.150" grow="fill" shouldWrap rowSpace="space.150">
        <Box xcss={kpiTileStyle}>
          <Stack space="space.050">
            <Text size="small" color="color.text.subtlest" weight="semibold">
              Active Incidents
            </Text>
            <Heading size="xlarge">{kpis.activeIncidents}</Heading>
            <Inline space="space.075">
              <Lozenge appearance="removed">{kpis.criticalCount} Critical</Lozenge>
              <Lozenge appearance="moved">{kpis.highCount} High</Lozenge>
            </Inline>
          </Stack>
        </Box>

        <Box xcss={kpiTileStyle}>
          <Stack space="space.075">
            <Text size="small" color="color.text.subtlest" weight="semibold">
              Avg Residual Blast Radius
            </Text>
            <Heading size="xlarge">{kpis.avgBlastRadius} / 100</Heading>
            <ProgressBar
              value={Math.min(1, Math.max(0, kpis.avgBlastRadius / 100))}
              appearance={kpis.avgBlastRadius <= 45 ? 'success' : 'default'}
              ariaLabel="Average Blast Radius Score"
            />
          </Stack>
        </Box>

        <Box xcss={kpiTileStyle}>
          <Stack space="space.050">
            <Text size="small" color="color.text.subtlest" weight="semibold">
              Confluence &amp; Controls
            </Text>
            <Heading size="xlarge">{kpis.postmortemsPublished}</Heading>
            <Text size="small" color="color.text.subtlest">
              Postmortems · {kpis.runbooksIndexed} Runbooks · {kpis.mitigatedControlsCount || 0} Mitigated
            </Text>
          </Stack>
        </Box>

        <Box xcss={kpiTileStyle}>
          <Stack space="space.050">
            <Text size="small" color="color.text.subtlest" weight="semibold">
              AI Telemetry Coverage
            </Text>
            <Heading size="xlarge">{kpis.aiAnalyzedCount}</Heading>
            <Text size="small" color="color.text.subtlest">
              Triaged · {kpis.claudeActiveCount} Claude Active
            </Text>
          </Stack>
        </Box>
      </Inline>

      {incidents.length > 0 && (
        <Inline space="space.150" grow="fill" shouldWrap rowSpace="space.150">
          <Box xcss={chartTileStyle}>
            <DonutChart
              data={severityChartData}
              colorAccessor="severity"
              valueAccessor="count"
              labelAccessor="severity"
              title="Severity Distribution"
              subtitle="Live security incidents grouped by severity tier"
              height={240}
              showMarkLabels
            />
          </Box>
          <Box xcss={chartTileStyle}>
            <BarChart
              data={blastChartData}
              xAccessor="key"
              yAccessor="score"
              colorAccessor="severity"
              title="Blast Radius Score by Incident"
              subtitle="Computed 0–100 enterprise exposure index"
              height={240}
            />
          </Box>
        </Inline>
      )}

      <Tabs id="aegisflow-cc-tabs">
        <TabList>
          <Tab>Live Incident Queue ({filteredIncidents.length})</Tab>
          <Tab>Confluence Runbooks ({data?.runbooks?.length || 0})</Tab>
          <Tab>Rovo MCP &amp; Zero-Egress Architecture</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <Inline spread="space-between" alignBlock="center" shouldWrap rowSpace="space.100">
                <Box xcss={sunkenCardStyle}>
                  <Textfield
                    name="incident-search"
                    placeholder="Filter by key, summary, status, or threat class..."
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(String(e?.target?.value ?? ''))}
                  />
                </Box>

                <ButtonGroup label="Filter by Severity">
                  {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((tier) => (
                    <Button
                      key={tier}
                      appearance={severityFilter === tier ? 'primary' : 'default'}
                      onClick={() => setSeverityFilter(tier)}
                    >
                      {tier}
                    </Button>
                  ))}
                </ButtonGroup>
              </Inline>

              <Box xcss={cardSurfaceStyle}>
                <DynamicTable
                  head={tableHead}
                  rows={tableRows}
                  rowsPerPage={10}
                  defaultPage={1}
                  isLoading={loading}
                  emptyView={
                    <EmptyState
                      header="No matching security incidents"
                      description="Click Simulate Threat above or create an Incident issue in Jira to watch AegisFlow triage it automatically."
                    />
                  }
                />
              </Box>
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              {!data?.runbooks || data.runbooks.length === 0 ? (
                <EmptyState
                  header="No Confluence Security Runbooks Indexed"
                  description="Publish a postmortem or create a Confluence security playbook page with terms like Incident, OAuth, Ransomware, or Firewall."
                />
              ) : (
                data.runbooks.map((rb) => (
                  <Box key={rb.id} xcss={cardSurfaceStyle}>
                    <Stack space="space.075">
                      <Inline spread="space-between" alignBlock="center" shouldWrap>
                        <Link href={rb.url} openNewTab>
                          {rb.title}
                        </Link>
                        <Tag text={`Page ID: ${rb.id}`} color="teal" appearance="rounded" />
                      </Inline>
                      <Text size="small" color="color.text.subtlest">
                        {rb.excerpt || 'Indexed Atlassian Confluence Security Runbook'}
                      </Text>
                    </Stack>
                  </Box>
                ))
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.150">
            <Stack space="space.150">
              <Box xcss={infoCardStyle}>
                <Stack space="space.100">
                  <Heading size="small">
                    Zero-Egress Security Architecture (Runs on Atlassian)
                  </Heading>
                  <Text>
                    Every security log, incident summary, root-cause hypothesis, Confluence SOP match, and Teamwork Graph signal remains 100% inside Atlassian Forge hosted compute, Forge KVS, and native Atlassian AI (Forge LLM Claude with deterministic failover).
                  </Text>
                  <TagGroup>
                    <Tag text="Zero External Egress" color="green" appearance="rounded" />
                    <Tag text="@forge/llm Claude + Failover" color="purple" appearance="rounded" />
                    <Tag text="Atlassian Teamwork Graph" color="blue" appearance="rounded" />
                    <Tag text="UI Kit 2 Native Rendering" color="teal" appearance="rounded" />
                  </TagGroup>
                </Stack>
              </Box>

              {data?.tacticBreakdown && data.tacticBreakdown.length > 0 && (
                <Box xcss={cardSurfaceStyle}>
                  <BarChart
                    data={data.tacticBreakdown}
                    xAccessor="tactic"
                    yAccessor="count"
                    colorAccessor="tactic"
                    title="MITRE ATT&CK Tactic Posture"
                    subtitle="Active incident frequency grouped by MITRE ATT&CK tactic"
                    height={220}
                  />
                </Box>
              )}

              <Box xcss={cardSurfaceStyle}>
                <Stack space="space.100">
                  <Heading size="xsmall">Registered Rovo MCP Server Endpoint</Heading>
                  <Text size="small" color="color.text.subtlest">
                    Connect Rovo Chat or any MCP-compatible security agent directly to AegisFlow tools using this Forge MCP URL:
                  </Text>
                  <CodeBlock
                    language="text"
                    text={
                      data?.mcpEndpoint ||
                      'https://mcp.atlassian.com/forge/0ef8bf11-6d45-4fb3-80c4-5dd870fb291a'
                    }
                    shouldWrapLongLines
                  />
                </Stack>
              </Box>

              <Box xcss={cardSurfaceStyle}>
                <Stack space="space.100">
                  <Heading size="xsmall">Available Rovo &amp; MCP Capabilities (6 Actions)</Heading>
                  {ROVO_MCP_TOOLS.map((tool) => (
                    <Box key={tool.key} xcss={sunkenCardStyle}>
                      <Inline spread="space-between" alignBlock="center" shouldWrap rowSpace="space.050">
                        <Tag text={tool.key} color="purple" appearance="rounded" />
                        <Text size="small">{tool.desc}</Text>
                      </Inline>
                    </Box>
                  ))}
                </Stack>
              </Box>
            </Stack>
          </Box>
        </TabPanel>
      </Tabs>

      <ModalTransition>
        {showSimModal && (
          <Modal width="medium" onClose={() => setShowSimModal(false)}>
            <ModalHeader>
              <ModalTitle>Simulate SIEM Security Alert (Live Jira Demo)</ModalTitle>
            </ModalHeader>
            <ModalBody>
              <Stack space="space.150">
                <Text size="small">
                  Launch a realistic enterprise security incident directly into Project {data?.projectKey || projectKeyFromCtx}. AegisFlow will immediately compute Blast Radius, match Confluence SOPs, correlate Teamwork Graph responders, and post an internal RCA brief.
                </Text>
                {SIMULATION_SCENARIOS.map((sc) => (
                  <Box key={sc.id} xcss={sunkenCardStyle}>
                    <Stack space="space.075">
                      <Inline spread="space-between" alignBlock="center" shouldWrap>
                        <Text weight="bold">{sc.title}</Text>
                        <Lozenge appearance={severityLozengeAppearance(sc.severity)} isBold>
                          {sc.severity}
                        </Lozenge>
                      </Inline>
                      <Text size="small" color="color.text.subtlest">
                        {sc.detail}
                      </Text>
                      <Button
                        appearance="primary"
                        spacing="compact"
                        isDisabled={simulatingId !== null}
                        onClick={() => void handleSimulateThreat(sc.id)}
                      >
                        {simulatingId === sc.id
                          ? 'Ingesting & Triaging...'
                          : 'Launch Simulated Incident'}
                      </Button>
                    </Stack>
                  </Box>
                ))}
              </Stack>
            </ModalBody>
            <ModalFooter>
              <Button appearance="subtle" onClick={() => setShowSimModal(false)}>
                Close
              </Button>
            </ModalFooter>
          </Modal>
        )}
      </ModalTransition>

      <ModalTransition>
        {inspectedIncident?.analysis && (
          <Modal width="large" onClose={() => setInspectedIncident(null)}>
            <ModalHeader>
              <ModalTitle>
                Incident Forensics · {inspectedIncident.analysis.issueKey}
              </ModalTitle>
            </ModalHeader>
            <ModalBody>
              <Stack space="space.150">
                <Inline space="space.100" alignBlock="center" shouldWrap>
                  <Lozenge
                    appearance={severityLozengeAppearance(inspectedIncident.analysis.severity)}
                    isBold
                  >
                    {inspectedIncident.analysis.severity}
                  </Lozenge>
                  <Lozenge appearance="inprogress">{inspectedIncident.analysis.status}</Lozenge>
                  <Badge
                    appearance={
                      inspectedIncident.analysis.blastRadiusScore >= 75 ? 'important' : 'primary'
                    }
                  >
                    Blast Radius {inspectedIncident.analysis.blastRadiusScore} / 100
                  </Badge>
                </Inline>

                <Text weight="bold">{inspectedIncident.analysis.summary}</Text>

                <ProgressBar
                  value={Math.min(
                    1,
                    Math.max(0, inspectedIncident.analysis.blastRadiusScore / 100)
                  )}
                  appearance={
                    inspectedIncident.analysis.blastRadiusScore <= 45 ? 'success' : 'default'
                  }
                  ariaLabel="Inspected incident blast radius"
                />

                <ProgressTracker
                  spacing="compact"
                  label="NIST incident stage"
                  items={buildNistTrackerItems(inspectedIncident.analysis.nistPhase)}
                />

                <TagGroup>
                  <Tag
                    text={inspectedIncident.analysis.mitreTactic}
                    color={severityTagColor(inspectedIncident.analysis.severity)}
                    appearance="rounded"
                  />
                  <Tag
                    text={inspectedIncident.analysis.mitreTechnique}
                    color="purple"
                    appearance="rounded"
                  />
                  {inspectedIncident.analysis.complianceImpact.map((c) => (
                    <Tag key={c} text={c} color="blue" appearance="rounded" />
                  ))}
                </TagGroup>

                <Box xcss={sunkenCardStyle}>
                  <Stack space="space.050">
                    <Text size="small" weight="bold">
                      Executive Summary
                    </Text>
                    <Text size="small">{inspectedIncident.analysis.executiveSummary}</Text>
                  </Stack>
                </Box>

                <SectionMessage appearance="warning" title="Root Cause Hypothesis">
                  <Text size="small">{inspectedIncident.analysis.rootCauseHypothesis}</Text>
                </SectionMessage>

                {inspectedIncident.teamworkContext && (
                  <Box xcss={infoCardStyle}>
                    <Inline space="space.100" alignBlock="center" shouldWrap>
                      <Text size="small" weight="bold">
                        Recommended Commander:
                      </Text>
                      {inspectedIncident.teamworkContext.recommendedResponder.accountId ? (
                        <User
                          accountId={
                            inspectedIncident.teamworkContext.recommendedResponder.accountId
                          }
                        />
                      ) : (
                        <Text size="small">
                          {inspectedIncident.teamworkContext.recommendedResponder.displayName}
                        </Text>
                      )}
                      <Lozenge appearance="default">
                        {inspectedIncident.teamworkContext.recommendedResponder.role}
                      </Lozenge>
                    </Inline>
                  </Box>
                )}

                {inspectedIncident.analysis.runbookMatches.length > 0 && (
                  <Box xcss={sunkenCardStyle}>
                    <Stack space="space.050">
                      <Text size="small" weight="bold">
                        Matched Confluence Runbooks
                      </Text>
                      {inspectedIncident.analysis.runbookMatches.map((rb) => (
                        <Inline key={rb.id} spread="space-between" alignBlock="center">
                          <Link href={rb.url} openNewTab>
                            {rb.title}
                          </Link>
                          <Lozenge appearance="success">{rb.relevanceScore}% match</Lozenge>
                        </Inline>
                      ))}
                    </Stack>
                  </Box>
                )}
              </Stack>
            </ModalBody>
            <ModalFooter>
              <ButtonGroup label="Inspected Incident Actions">
                <Button
                  appearance="subtle"
                  isDisabled={busyRowKey !== null}
                  onClick={() =>
                    void runRowAction(inspectedIncident.analysis!.issueKey, 'subtasks')
                  }
                >
                  Spawn Subtasks
                </Button>
                <Button
                  appearance="subtle"
                  isDisabled={busyRowKey !== null}
                  onClick={() =>
                    void runRowAction(inspectedIncident.analysis!.issueKey, 'postmortem')
                  }
                >
                  Publish Postmortem
                </Button>
                <Button
                  appearance="subtle"
                  isDisabled={busyRowKey !== null}
                  onClick={() => void runRowAction(inspectedIncident.analysis!.issueKey, 'rca')}
                >
                  Post RCA
                </Button>
                {inspectedIncident.issueUrl && (
                  <LinkButton
                    href={inspectedIncident.issueUrl}
                    target="_blank"
                    appearance="primary"
                  >
                    Open in Jira
                  </LinkButton>
                )}
                <Button appearance="default" onClick={() => setInspectedIncident(null)}>
                  Close
                </Button>
              </ButtonGroup>
            </ModalFooter>
          </Modal>
        )}
      </ModalTransition>
    </Stack>
  );
};
