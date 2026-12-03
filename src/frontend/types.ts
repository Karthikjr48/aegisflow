export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type NistPhase =
  | 'Detection & Analysis'
  | 'Containment'
  | 'Eradication & Recovery'
  | 'Post-Incident Activity';

export type EngineMode = 'forge-llm-claude' | 'zero-egress-heuristic';

export interface ContainmentActionItem {
  id: string;
  title: string;
  description: string;
  ownerRole: string;
  priority: SeverityLevel;
  slaMinutes: number;
}

export interface RunbookMatch {
  id: string;
  title: string;
  url: string;
  excerpt: string;
  relevanceScore: number;
  matchedTerms: string[];
}

export interface ResponderSuggestion {
  displayName: string;
  accountId?: string;
  role: string;
  rationale: string;
  source: 'teamwork-graph' | 'jira-history' | 'confluence-author' | 'unassigned-fallback';
}

export interface RelatedWorkItem {
  key: string;
  summary: string;
  status: string;
  priority: string;
  url?: string;
}

export interface TeamworkGraphContext {
  source: 'teamwork-graph' | 'jira-confluence-correlated';
  cloudId?: string;
  orgId?: string;
  issueAri?: string;
  teamName?: string;
  recommendedResponder: ResponderSuggestion;
  relatedIssues: RelatedWorkItem[];
  relatedDocAris: Array<{ id: string; title: string; ari?: string; url: string }>;
  graphSignals: string[];
}

export interface AuditTimelineEvent {
  stage: string;
  timestamp: string;
  detail: string;
}

export interface ThreatAnalysis {
  issueKey: string;
  issueId: string;
  projectKey: string;
  summary: string;
  status: string;
  priority: string;
  severity: SeverityLevel;
  blastRadiusScore: number;
  baseBlastRadiusScore?: number;
  confidencePct: number;
  threatCategory: string;
  mitreTactic: string;
  mitreTechnique: string;
  nistPhase: NistPhase;
  complianceImpact: string[];
  affectedSystems: string[];
  executiveSummary: string;
  rootCauseHypothesis: string;
  impactSummary: string;
  containmentActions: ContainmentActionItem[];
  completedContainmentIds?: string[];
  runbookMatches: RunbookMatch[];
  lessonsLearned: string[];
  engineMode: EngineMode;
  modelUsed: string;
  engineNotice?: string;
  analyzedAt: string;
  tokenUsage?: { inputTokens: number; outputTokens: number; totalTokens: number };
  subtasksCreated?: string[];
  postmortemUrl?: string;
  postmortemPageId?: string;
  lastRcaCommentId?: string;
  mttrEvents?: AuditTimelineEvent[];
}

export interface IssuePanelResponse {
  success: boolean;
  error?: string;
  issueUrl?: string;
  analysis?: ThreatAnalysis;
  teamworkContext?: TeamworkGraphContext;
}

export interface SpawnSubtasksResponse {
  success: boolean;
  error?: string;
  issueKey?: string;
  createdKeys?: string[];
  skippedReason?: string;
  analysis?: ThreatAnalysis;
}

export interface PublishPostmortemResponse {
  success: boolean;
  error?: string;
  issueKey?: string;
  pageId?: string;
  title?: string;
  webUrl?: string;
  spaceId?: string;
  analysis?: ThreatAnalysis;
}

export interface PostRcaResponse {
  success: boolean;
  error?: string;
  issueKey?: string;
  commentId?: string;
  severity?: SeverityLevel;
  transitioned?: boolean;
  status?: string;
  analysis?: ThreatAnalysis;
}

export interface ToggleContainmentResponse {
  success: boolean;
  error?: string;
  analysis?: ThreatAnalysis;
}

export interface SimulateThreatResponse {
  success: boolean;
  error?: string;
  issueKey?: string;
  scenarioLabel?: string;
  analysis?: ThreatAnalysis;
}

export interface IncidentListEntry {
  key: string;
  id: string;
  summary: string;
  priority: string;
  status: string;
  assignee: string;
  created: string;
  updated: string;
  labels: string[];
  cachedSeverity?: SeverityLevel;
  cachedBlastRadius?: number;
  cachedCategory?: string;
  cachedTactic?: string;
  hasPostmortem?: boolean;
  subtaskCount?: number;
  completedControls?: number;
  totalControls?: number;
}

export interface CommandCenterResponse {
  success: boolean;
  error?: string;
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
    mitigatedControlsCount?: number;
  };
  tacticBreakdown?: Array<{ tactic: string; count: number }>;
  incidents: IncidentListEntry[];
  runbooks: Array<{ id: string; title: string; url: string; excerpt: string }>;
}
