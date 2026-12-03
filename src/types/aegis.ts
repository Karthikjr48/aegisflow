export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type NistPhase =
  | 'Detection & Analysis'
  | 'Containment'
  | 'Eradication & Recovery'
  | 'Post-Incident Activity';

export type EngineMode = 'forge-llm-claude' | 'zero-egress-heuristic';

export interface AdfMark {
  type: string;
  attrs?: Record<string, unknown>;
}

export interface AdfNode {
  type: string;
  content?: AdfNode[];
  text?: string;
  marks?: AdfMark[];
  attrs?: Record<string, unknown>;
}

export interface JiraComment {
  id: string;
  author?: { displayName?: string; accountId?: string };
  body?: string | { content?: AdfNode[] };
  created?: string;
}

export interface JiraIssueType {
  id: string;
  name: string;
  subtask?: boolean;
}

export interface JiraIssue {
  id: string;
  key: string;
  self?: string;
  fields: {
    summary?: string;
    description?: string | { content?: AdfNode[] } | null;
    priority?: { name?: string };
    status?: { name?: string; statusCategory?: { key?: string; name?: string } };
    issuetype?: JiraIssueType;
    project?: { id?: string; key?: string; name?: string; issueTypes?: JiraIssueType[] };
    assignee?: { displayName?: string; accountId?: string } | null;
    reporter?: { displayName?: string; accountId?: string } | null;
    created?: string;
    updated?: string;
    labels?: string[];
    components?: Array<{ name?: string }>;
    comment?: { comments?: JiraComment[] };
    subtasks?: Array<{ id: string; key: string; fields?: { summary?: string; status?: { name?: string } } }>;
  };
}

export interface ConfluencePage {
  id: string;
  title: string;
  spaceId?: string;
  _links?: { webui?: string; base?: string };
  body?: { storage?: { value?: string } };
  excerpt?: string;
  version?: { number?: number; createdAt?: string; authorId?: string };
}

export interface ConfluenceSpace {
  id: string;
  key: string;
  name: string;
  type?: string;
  status?: string;
}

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

export interface TokenUsage {
  inputTokens: number;
  outputTokens: number;
  totalTokens: number;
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
  tokenUsage?: TokenUsage;
  subtasksCreated?: string[];
  postmortemUrl?: string;
  postmortemPageId?: string;
  lastRcaCommentId?: string;
  mttrEvents?: AuditTimelineEvent[];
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

export interface ActionContext {
  context?: {
    cloudId?: string;
    jira?: { issueKey?: string; projectKey?: string };
    confluence?: { contentId?: string };
  };
}
