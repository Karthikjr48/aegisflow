import { chat, list } from '@forge/llm';
import {
  ConfluencePage,
  ContainmentActionItem,
  JiraIssue,
  NistPhase,
  RunbookMatch,
  SeverityLevel,
  TeamworkGraphContext,
  ThreatAnalysis,
  TokenUsage,
} from '../types/aegis';
import { buildConfluenceWebUrl, extractText, stripHtml } from './atlassianClient';

interface ThreatProfile {
  category: string;
  mitreTactic: string;
  mitreTechnique: string;
  nistPhase: NistPhase;
  complianceImpact: string[];
  baseBlastRadius: number;
  defaultActions: Array<Omit<ContainmentActionItem, 'id'>>;
}

interface LlmStructuredResponse {
  severity?: string;
  blastRadiusScore?: number;
  confidencePct?: number;
  threatCategory?: string;
  mitreTactic?: string;
  mitreTechnique?: string;
  nistPhase?: string;
  complianceImpact?: string[];
  affectedSystems?: string[];
  executiveSummary?: string;
  rootCauseHypothesis?: string;
  impactSummary?: string;
  containmentActions?: Array<{
    title?: string;
    description?: string;
    ownerRole?: string;
    priority?: string;
    slaMinutes?: number;
  }>;
  lessonsLearned?: string[];
}

const THREAT_PROFILES: Array<{ keywords: string[]; profile: ThreatProfile }> = [
  {
    keywords: ['brute', 'credential', 'password', 'login', 'mfa', 'auth', 'token', 'oauth', 'session', 'sso', 'replay'],
    profile: {
      category: 'Credential Access / Identity Abuse',
      mitreTactic: 'TA0006 — Credential Access',
      mitreTechnique: 'T1110 Brute Force / T1550.001 Application Access Token',
      nistPhase: 'Containment',
      complianceImpact: ['SOC2 CC6.1 (Access Controls)', 'SOC2 CC6.2 (MFA & Auth)', 'ISO 27001 A.9.4', 'NIST PR.AC-7'],
      baseBlastRadius: 72,
      defaultActions: [
        {
          title: 'Revoke Compromised OAuth Tokens & Active Sessions',
          description: 'Invalidate all active refresh/access tokens and force session logout for impacted identities across SSO.',
          ownerRole: 'Identity & IAM Engineer',
          priority: 'CRITICAL',
          slaMinutes: 10,
        },
        {
          title: 'Block Offending Source IPs & ASNs at WAF',
          description: 'Apply immediate rate-limiting and IP/ASN block rules at edge WAF and identity gateway.',
          ownerRole: 'SecOps / Cloud Edge',
          priority: 'HIGH',
          slaMinutes: 15,
        },
        {
          title: 'Enforce Step-Up MFA & Rotate Credentials',
          description: 'Trigger mandatory password reset and FIDO2/hardware MFA re-enrollment for targeted accounts.',
          ownerRole: 'SOC Analyst Tier 2',
          priority: 'HIGH',
          slaMinutes: 20,
        },
        {
          title: 'Audit Cross-App SSO & API Token Telemetry',
          description: 'Inspect Atlassian Cloud, AWS/GCP, and Git audit logs for post-auth lateral movement.',
          ownerRole: 'Threat Hunter',
          priority: 'MEDIUM',
          slaMinutes: 45,
        },
      ],
    },
  },
  {
    keywords: ['sql', 'xss', 'rce', 'injection', 'api', 'endpoint', 'csrf', 'ssrf', 'exploit', 'waf', 'cve', 'bypass'],
    profile: {
      category: 'Application & API Exploitation',
      mitreTactic: 'TA0001 — Initial Access',
      mitreTechnique: 'T1190 Exploit Public-Facing Application',
      nistPhase: 'Containment',
      complianceImpact: ['SOC2 CC7.1 (Vulnerability Mgmt)', 'OWASP API Top 10', 'ISO 27001 A.12.6', 'PCI-DSS 6.4'],
      baseBlastRadius: 78,
      defaultActions: [
        {
          title: 'Deploy Emergency WAF Virtual Patch Rule',
          description: 'Enable strict signature/schema validation on the vulnerable endpoint to block active exploit payloads.',
          ownerRole: 'AppSec / Edge Ops',
          priority: 'CRITICAL',
          slaMinutes: 10,
        },
        {
          title: 'Quarantine Vulnerable Service & Roll Out Hotfix',
          description: 'Patch input sanitization / parameterized queries and deploy via emergency CI/CD fast-track.',
          ownerRole: 'Backend Engineering',
          priority: 'HIGH',
          slaMinutes: 30,
        },
        {
          title: 'Rotate Downstream DB & Service Secrets',
          description: 'Rotate connection strings, signing secrets, and API credentials accessible from the impacted runtime.',
          ownerRole: 'Platform Security',
          priority: 'HIGH',
          slaMinutes: 30,
        },
      ],
    },
  },
  {
    keywords: ['iam', 's3', 'bucket', 'cloud', 'aws', 'gcp', 'azure', 'role', 'key', 'secret', 'leak', 'exfiltrat'],
    profile: {
      category: 'Cloud IAM & Secret Exposure',
      mitreTactic: 'TA0004 — Privilege Escalation / TA0010 — Exfiltration',
      mitreTechnique: 'T1552 Unsecured Credentials / T1078 Valid Accounts',
      nistPhase: 'Containment',
      complianceImpact: ['SOC2 CC6.7 (Transmission & Secrets)', 'ISO 27001 A.9.2', 'NIST PR.DS-5'],
      baseBlastRadius: 80,
      defaultActions: [
        {
          title: 'Revoke Exposed IAM Keys & Service Tokens',
          description: 'Immediately deactivate compromised access keys, PATs, and temporary STS credentials.',
          ownerRole: 'Cloud Security',
          priority: 'CRITICAL',
          slaMinutes: 5,
        },
        {
          title: 'Lock Public Storage ACLs & Enforce Least Privilege',
          description: 'Block public access policies on affected buckets/secrets vaults and audit IAM trust policies.',
          ownerRole: 'Cloud Infra',
          priority: 'HIGH',
          slaMinutes: 15,
        },
        {
          title: 'Audit CloudTrail / Object Access Window',
          description: 'Quantify exact exposure window and verify whether customer or PII objects were read.',
          ownerRole: 'DFIR Lead',
          priority: 'HIGH',
          slaMinutes: 30,
        },
      ],
    },
  },
  {
    keywords: ['ransom', 'malware', 'trojan', 'c2', 'endpoint', 'edr', 'process', 'payload', 'virus', 'beacon'],
    profile: {
      category: 'Malware & Endpoint Compromise',
      mitreTactic: 'TA0002 — Execution / TA0011 — Command and Control',
      mitreTechnique: 'T1059 Command Interpreter / T1486 Data Encrypted for Impact',
      nistPhase: 'Eradication & Recovery',
      complianceImpact: ['SOC2 CC7.3 (Security Events)', 'ISO 27001 A.12.2', 'NIST DE.CM-4'],
      baseBlastRadius: 86,
      defaultActions: [
        {
          title: 'Network-Isolate Infected Host via EDR',
          description: 'Contain compromised endpoint immediately while preserving volatile memory and forensic telemetry.',
          ownerRole: 'SOC Tier 2 / EDR Ops',
          priority: 'CRITICAL',
          slaMinutes: 5,
        },
        {
          title: 'Block C2 Indicators Across DNS & Firewall',
          description: 'Push IOC hashes, C2 domains, and egress IPs to DNS sinkhole and perimeter firewall.',
          ownerRole: 'Network Security',
          priority: 'HIGH',
          slaMinutes: 15,
        },
        {
          title: 'Sweep Fleet & Validate Clean Backup Snapshots',
          description: 'Run fleet-wide EDR IOC hunt and verify immutable recovery points before restoration.',
          ownerRole: 'Incident Commander',
          priority: 'HIGH',
          slaMinutes: 45,
        },
      ],
    },
  },
  {
    keywords: ['phish', 'email', 'spoof', 'bec', 'social', 'macro', 'attachment'],
    profile: {
      category: 'Phishing & Social Engineering',
      mitreTactic: 'TA0001 — Initial Access',
      mitreTechnique: 'T1566 Phishing',
      nistPhase: 'Containment',
      complianceImpact: ['SOC2 CC2.2 (Security Awareness)', 'ISO 27001 A.13.2', 'NIST PR.AT-1'],
      baseBlastRadius: 58,
      defaultActions: [
        {
          title: 'Purge Malicious Messages & Block Sender Domain',
          description: 'Quarantine delivered phishing messages across all mailboxes and block sender domain/URLs.',
          ownerRole: 'Messaging Security',
          priority: 'HIGH',
          slaMinutes: 15,
        },
        {
          title: 'Reset Credentials & Audit Inbox Forwarding Rules',
          description: 'Reset credentials for clicked recipients and inspect mailbox rules for unauthorized forwarding.',
          ownerRole: 'IAM / SOC Analyst',
          priority: 'HIGH',
          slaMinutes: 20,
        },
      ],
    },
  },
  {
    keywords: ['ddos', 'dos', 'flood', 'traffic', 'outage', 'latency', 'spike', 'availability'],
    profile: {
      category: 'Availability & Denial of Service',
      mitreTactic: 'TA0040 — Impact',
      mitreTechnique: 'T1498 Network Denial of Service',
      nistPhase: 'Containment',
      complianceImpact: ['SOC2 A1.2 (Availability)', 'ISO 27001 A.17.1', 'NIST PR.PT-5'],
      baseBlastRadius: 65,
      defaultActions: [
        {
          title: 'Enable Edge DDoS Scrubbing & Challenge Rules',
          description: 'Activate Under-Attack mitigation and ASN/geo rate limiting at CDN and edge WAF.',
          ownerRole: 'SRE / Edge Ops',
          priority: 'CRITICAL',
          slaMinutes: 10,
        },
        {
          title: 'Protect Origin DB Pools & Shed Non-Critical Load',
          description: 'Apply circuit breakers and cache stale-while-revalidate policies to preserve core availability.',
          ownerRole: 'Platform SRE',
          priority: 'HIGH',
          slaMinutes: 20,
        },
      ],
    },
  },
];

const DEFAULT_PROFILE: ThreatProfile = {
  category: 'Security Anomaly / Investigation',
  mitreTactic: 'TA0007 — Discovery / Pending Telemetry',
  mitreTechnique: 'T1087 Account Discovery / Telemetry Triage',
  nistPhase: 'Detection & Analysis',
  complianceImpact: ['SOC2 CC7.2 (Anomaly Monitoring)', 'ISO 27001 A.16.1', 'NIST SP 800-61'],
  baseBlastRadius: 52,
  defaultActions: [
    {
      title: 'Isolate Impacted Component & Preserve Logs',
      description: 'Snapshot application, SIEM, and audit logs before rotating affected credentials or restarting pods.',
      ownerRole: 'SOC Analyst',
      priority: 'HIGH',
      slaMinutes: 15,
    },
    {
      title: 'Scope Blast Radius & Verify Secret Integrity',
      description: 'Confirm whether customer records, tokens, or privilege boundaries were crossed during incident window.',
      ownerRole: 'Security Lead',
      priority: 'MEDIUM',
      slaMinutes: 30,
    },
  ],
};

function normalizeSeverity(raw: string | undefined, jiraPriority: string): SeverityLevel {
  const upper = (raw || '').toUpperCase();
  if (upper === 'CRITICAL' || upper === 'HIGH' || upper === 'MEDIUM' || upper === 'LOW') {
    return upper;
  }
  const p = jiraPriority.toLowerCase();
  if (p.includes('highest') || p.includes('critical') || p.includes('blocker')) return 'CRITICAL';
  if (p.includes('high')) return 'HIGH';
  if (p.includes('low')) return 'LOW';
  return 'MEDIUM';
}

function normalizeNistPhase(raw: string | undefined, fallback: NistPhase): NistPhase {
  const lower = (raw || '').toLowerCase();
  if (lower.includes('post')) return 'Post-Incident Activity';
  if (lower.includes('eradicat') || lower.includes('recover')) return 'Eradication & Recovery';
  if (lower.includes('contain')) return 'Containment';
  if (lower.includes('detect') || lower.includes('analy')) return 'Detection & Analysis';
  return fallback;
}

export function scoreRunbooks(
  issueText: string,
  runbooks: ConfluencePage[],
  baseUrl: string
): RunbookMatch[] {
  const terms = Array.from(
    new Set(
      issueText
        .toLowerCase()
        .replace(/[^a-z0-9\s-]/g, ' ')
        .split(/\s+/)
        .filter((w) => w.length > 3)
    )
  );

  return runbooks
    .map((page) => {
      const cleanBody = stripHtml(page.body?.storage?.value || page.excerpt || '');
      const haystack = `${page.title} ${cleanBody}`.toLowerCase();
      const matchedTerms = terms.filter((t) => haystack.includes(t)).slice(0, 8);
      const titleHits = terms.filter((t) => page.title.toLowerCase().includes(t)).length;
      const rawScore = Math.min(98, 42 + titleHits * 14 + matchedTerms.length * 7);
      const url = buildConfluenceWebUrl(page._links?.base || baseUrl || '', page._links?.webui);

      return {
        id: String(page.id),
        title: page.title,
        url,
        excerpt: cleanBody.slice(0, 320),
        relevanceScore: matchedTerms.length > 0 ? rawScore : 38,
        matchedTerms,
      };
    })
    .sort((a, b) => b.relevanceScore - a.relevanceScore);
}

function detectAffectedSystems(text: string): string[] {
  const systemMap: Array<[string, string]> = [
    ['oauth', 'OAuth / Token Service'],
    ['sso', 'SSO / Identity Provider'],
    ['auth', 'Auth Gateway'],
    ['mfa', 'MFA Verification'],
    ['waf', 'Edge WAF / CDN'],
    ['api', 'Public API Gateway'],
    ['database', 'Primary Database'],
    ['db', 'Database Cluster'],
    ['sql', 'SQL Data Layer'],
    ['iam', 'Cloud IAM'],
    ['aws', 'AWS Cloud'],
    ['s3', 'Object Storage'],
    ['payment', 'Payment Service'],
    ['endpoint', 'Endpoints / Workstations'],
    ['vpn', 'Corporate VPN'],
    ['jira', 'Jira Cloud'],
    ['confluence', 'Confluence Knowledge Base'],
  ];

  const lower = text.toLowerCase();
  const hits: string[] = [];
  for (const [kw, label] of systemMap) {
    if (lower.includes(kw) && !hits.includes(label)) {
      hits.push(label);
    }
  }
  return hits.length > 0 ? hits.slice(0, 6) : ['Core Application Telemetry'];
}

function classifyThreatProfile(text: string): ThreatProfile {
  const lower = text.toLowerCase();
  let best: { score: number; profile: ThreatProfile } = { score: 0, profile: DEFAULT_PROFILE };

  for (const entry of THREAT_PROFILES) {
    const hits = entry.keywords.filter((kw) => lower.includes(kw)).length;
    if (hits > best.score) {
      best = { score: hits, profile: entry.profile };
    }
  }
  return best.profile;
}

export function buildDeterministicAnalysis(
  issue: JiraIssue,
  runbooks: ConfluencePage[],
  baseUrl: string,
  engineNotice?: string
): ThreatAnalysis {
  const summary = issue.fields.summary || `Incident ${issue.key}`;
  const description = extractText(issue.fields.description);
  const comments = (issue.fields.comment?.comments || [])
    .map((c) => `${c.author?.displayName || 'Analyst'}: ${extractText(c.body)}`)
    .filter(Boolean)
    .slice(-5)
    .join(' | ');
  const labels = issue.fields.labels || [];
  const priority = issue.fields.priority?.name || 'Medium';
  const status = issue.fields.status?.name || 'Open';
  const fullText = `${summary} ${description} ${labels.join(' ')} ${comments}`;

  const profile = classifyThreatProfile(fullText);
  const severity = normalizeSeverity(undefined, priority);
  const affectedSystems = detectAffectedSystems(fullText);
  const runbookMatches = scoreRunbooks(fullText, runbooks, baseUrl);

  const severityBonus =
    severity === 'CRITICAL' ? 18 : severity === 'HIGH' ? 10 : severity === 'MEDIUM' ? 2 : -12;
  const systemsBonus = Math.min(10, affectedSystems.length * 2);
  const blastRadiusScore = Math.max(15, Math.min(99, profile.baseBlastRadius + severityBonus + systemsBonus));
  const confidencePct = Math.min(95, 68 + (description.length > 40 ? 12 : 0) + (runbookMatches.length > 0 ? 10 : 0));

  const containmentActions: ContainmentActionItem[] = profile.defaultActions.map((a, idx) => ({
    id: `act-${idx + 1}`,
    ...a,
  }));

  const projectKey = issue.fields.project?.key || issue.key.split('-')[0];
  const topRunbook = runbookMatches[0];

  return {
    issueKey: issue.key,
    issueId: String(issue.id),
    projectKey,
    summary,
    status,
    priority,
    severity,
    blastRadiusScore,
    confidencePct,
    threatCategory: profile.category,
    mitreTactic: profile.mitreTactic,
    mitreTechnique: profile.mitreTechnique,
    nistPhase: profile.nistPhase,
    complianceImpact: profile.complianceImpact,
    affectedSystems,
    executiveSummary: `${issue.key} ("${summary}") triaged at ${severity} severity (Blast Radius ${blastRadiusScore}/100). Mapped to ${profile.mitreTactic} (${profile.mitreTechnique}) with ${runbookMatches.length} Confluence runbook match(es).`,
    rootCauseHypothesis: description
      ? `Observed telemetry points to ${profile.category}: ${description.slice(0, 480)}${comments ? ` | Analyst notes: ${comments.slice(0, 220)}` : ''}`
      : `Ticket summary "${summary}" matches ${profile.category} indicators (${profile.mitreTechnique}). Pending enriched SIEM/log attachment.`,
    impactSummary: `${severity} operational exposure across ${affectedSystems.join(', ')}. NIST phase "${profile.nistPhase}" active; compliance scope includes ${profile.complianceImpact.slice(0, 3).join(', ')}.`,
    containmentActions,
    runbookMatches,
    lessonsLearned: [
      `Verify SIEM correlation rules & automated Jira alerting thresholds for ${profile.category}.`,
      topRunbook
        ? `Update Confluence runbook "${topRunbook.title}" with final IOCs and containment timings.`
        : `Author a dedicated Confluence playbook for "${summary.slice(0, 48)}".`,
      `Audit ${profile.complianceImpact[0] || 'SOC2 access controls'} evidence before closing ${issue.key}.`,
    ],
    engineMode: 'zero-egress-heuristic',
    modelUsed: 'AegisFlow Zero-Egress Security Core v1',
    engineNotice,
    analyzedAt: new Date().toISOString(),
  };
}

function parseJsonFromLlm(rawText: string): LlmStructuredResponse | null {
  const cleaned = rawText
    .replace(/^```json\s*/i, '')
    .replace(/^```\s*/i, '')
    .replace(/```$/i, '')
    .trim();

  const firstBrace = cleaned.indexOf('{');
  const lastBrace = cleaned.lastIndexOf('}');
  if (firstBrace === -1 || lastBrace <= firstBrace) {
    return null;
  }

  try {
    return JSON.parse(cleaned.slice(firstBrace, lastBrace + 1)) as LlmStructuredResponse;
  } catch {
    return null;
  }
}

async function selectActiveClaudeModel(): Promise<string> {
  const fallbackModel = 'claude-sonnet-4-5-20250929';
  try {
    const modelsResp = await list();
    const active = (modelsResp.models || []).filter((m) => m.status === 'active');
    const preferred =
      active.find((m) => m.class === 'sonnet') ||
      active.find((m) => m.class === 'haiku') ||
      active[0];
    return preferred?.model || fallbackModel;
  } catch {
    return fallbackModel;
  }
}

export async function analyzeIncidentIntelligence(
  issue: JiraIssue,
  runbooks: ConfluencePage[],
  baseUrl: string
): Promise<ThreatAnalysis> {
  const baseline = buildDeterministicAnalysis(issue, runbooks, baseUrl);
  const description = extractText(issue.fields.description);
  const comments = (issue.fields.comment?.comments || [])
    .map((c) => `${c.author?.displayName || 'Analyst'}: ${extractText(c.body)}`)
    .filter(Boolean)
    .slice(-5)
    .join('\n');

  const runbookDigest = baseline.runbookMatches
    .slice(0, 3)
    .map((r) => `- [${r.id}] ${r.title} (score ${r.relevanceScore}): ${r.excerpt.slice(0, 220)}`)
    .join('\n');

  const systemPrompt = [
    'You are AegisFlow, an enterprise Zero-Egress Security Operations Center (SOC) Principal Analyst running natively inside Atlassian Forge.',
    'Analyze the Jira security incident and matched Confluence runbooks.',
    'Return ONLY valid JSON (no markdown fences) matching this exact schema:',
    '{',
    '  "severity": "CRITICAL|HIGH|MEDIUM|LOW",',
    '  "blastRadiusScore": 0-100 integer,',
    '  "confidencePct": 0-100 integer,',
    '  "threatCategory": "short threat class",',
    '  "mitreTactic": "e.g. TA0006 — Credential Access",',
    '  "mitreTechnique": "e.g. T1110 Brute Force / T1550 Token Replay",',
    '  "nistPhase": "Detection & Analysis|Containment|Eradication & Recovery|Post-Incident Activity",',
    '  "complianceImpact": ["SOC2 CC6.1", "ISO 27001 A.16.1", ...],',
    '  "affectedSystems": ["Service 1", ...],',
    '  "executiveSummary": "2 concise sentences",',
    '  "rootCauseHypothesis": "specific root cause analysis grounded in ticket & runbooks",',
    '  "impactSummary": "concise operational & data impact assessment",',
    '  "containmentActions": [{ "title": "...", "description": "...", "ownerRole": "...", "priority": "CRITICAL|HIGH|MEDIUM|LOW", "slaMinutes": 15 }],',
    '  "lessonsLearned": ["...", "..."]',
    '}',
  ].join('\n');

  const userPrompt = [
    `Jira Key: ${issue.key}`,
    `Summary: ${issue.fields.summary || 'Untitled'}`,
    `Priority: ${issue.fields.priority?.name || 'Medium'} | Status: ${issue.fields.status?.name || 'Open'}`,
    `Labels: ${(issue.fields.labels || []).join(', ') || 'None'}`,
    `Description: ${description || 'No detailed description provided.'}`,
    comments ? `Recent Comments:\n${comments}` : '',
    runbookDigest ? `Matched Confluence Runbooks:\n${runbookDigest}` : 'Matched Confluence Runbooks: None found.',
  ]
    .filter(Boolean)
    .join('\n\n');

  try {
    const model = await selectActiveClaudeModel();
    const llmResp = await chat({
      model,
      temperature: 0.2,
      max_completion_tokens: 1100,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    });

    const firstContent = llmResp.choices?.[0]?.message?.content;
    const rawText =
      typeof firstContent === 'string'
        ? firstContent
        : Array.isArray(firstContent)
          ? firstContent.map((part) => ('text' in part ? part.text : '')).join('')
          : '';

    const parsed = parseJsonFromLlm(rawText);
    if (!parsed) {
      return {
        ...baseline,
        engineNotice: 'Forge LLM response was non-JSON; served Zero-Egress Security Core analysis.',
      };
    }

    const tokenUsage: TokenUsage | undefined = llmResp.usage
      ? {
          inputTokens: llmResp.usage.input_tokens || 0,
          outputTokens: llmResp.usage.output_tokens || 0,
          totalTokens: llmResp.usage.total_tokens || 0,
        }
      : undefined;

    const actions: ContainmentActionItem[] =
      Array.isArray(parsed.containmentActions) && parsed.containmentActions.length > 0
        ? parsed.containmentActions.slice(0, 5).map((item, idx) => ({
            id: `act-${idx + 1}`,
            title: item.title?.trim() || baseline.containmentActions[idx]?.title || `Containment Step ${idx + 1}`,
            description: item.description?.trim() || 'Execute containment control and verify telemetry.',
            ownerRole: item.ownerRole?.trim() || 'SOC Engineer',
            priority: normalizeSeverity(item.priority, baseline.priority),
            slaMinutes: Math.max(5, Math.min(240, Number(item.slaMinutes) || 15)),
          }))
        : baseline.containmentActions;

    return {
      ...baseline,
      severity: normalizeSeverity(parsed.severity, baseline.priority),
      blastRadiusScore:
        typeof parsed.blastRadiusScore === 'number'
          ? Math.max(1, Math.min(100, Math.round(parsed.blastRadiusScore)))
          : baseline.blastRadiusScore,
      confidencePct:
        typeof parsed.confidencePct === 'number'
          ? Math.max(10, Math.min(100, Math.round(parsed.confidencePct)))
          : baseline.confidencePct,
      threatCategory: parsed.threatCategory?.trim() || baseline.threatCategory,
      mitreTactic: parsed.mitreTactic?.trim() || baseline.mitreTactic,
      mitreTechnique: parsed.mitreTechnique?.trim() || baseline.mitreTechnique,
      nistPhase: normalizeNistPhase(parsed.nistPhase, baseline.nistPhase),
      complianceImpact:
        Array.isArray(parsed.complianceImpact) && parsed.complianceImpact.length > 0
          ? parsed.complianceImpact.slice(0, 6)
          : baseline.complianceImpact,
      affectedSystems:
        Array.isArray(parsed.affectedSystems) && parsed.affectedSystems.length > 0
          ? parsed.affectedSystems.slice(0, 6)
          : baseline.affectedSystems,
      executiveSummary: parsed.executiveSummary?.trim() || baseline.executiveSummary,
      rootCauseHypothesis: parsed.rootCauseHypothesis?.trim() || baseline.rootCauseHypothesis,
      impactSummary: parsed.impactSummary?.trim() || baseline.impactSummary,
      containmentActions: actions,
      lessonsLearned:
        Array.isArray(parsed.lessonsLearned) && parsed.lessonsLearned.length > 0
          ? parsed.lessonsLearned.slice(0, 5)
          : baseline.lessonsLearned,
      engineMode: 'forge-llm-claude',
      modelUsed: model,
      engineNotice: 'Analyzed natively inside Atlassian via @forge/llm (Zero External Data Egress).',
      tokenUsage,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    const status = (err as { status?: number })?.status;
    const isBillingOrPerm =
      status === 402 ||
      status === 403 ||
      /billing|payment|credit|forbidden|FORGE_LLMS|subscription/i.test(errMsg);

    const notice = isBillingOrPerm
      ? 'Forge LLM billing/approval inactive on Developer Space — running Zero-Egress Security Core fallback seamlessly.'
      : `Forge LLM unavailable (${errMsg.slice(0, 90)}) — running Zero-Egress Security Core fallback.`;

    console.warn('Forge LLM fallback triggered:', errMsg);
    return {
      ...baseline,
      engineNotice: notice,
    };
  }
}

export function buildRCACommentAdf(analysis: ThreatAnalysis, customRootCause?: string, customRemediation?: string): object {
  const rootCauseText = customRootCause?.trim() || analysis.rootCauseHypothesis;
  const actionLines = customRemediation?.trim()
    ? customRemediation
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean)
    : analysis.containmentActions.map(
        (a, i) => `${i + 1}. [${a.priority} • ${a.slaMinutes}m SLA • ${a.ownerRole}] ${a.title} — ${a.description}`
      );

  const runbookLines =
    analysis.runbookMatches.length > 0
      ? analysis.runbookMatches.map(
          (r, i) => `${i + 1}. ${r.title} (${r.relevanceScore}% match)${r.url ? ` — ${r.url}` : ''}`
        )
      : ['No exact Confluence runbook match found — NIST SP 800-61 containment baseline applied.'];

  const makeParagraph = (text: string) => ({
    type: 'paragraph',
    content: [{ type: 'text', text }],
  });

  const sections: Array<{ title: string; lines: string[] }> = [
    { title: 'Executive Summary', lines: [analysis.executiveSummary] },
    {
      title: 'MITRE ATT&CK & Compliance Mapping',
      lines: [
        `Threat Category: ${analysis.threatCategory}`,
        `MITRE ATT&CK: ${analysis.mitreTactic} | ${analysis.mitreTechnique}`,
        `NIST SP 800-61 Phase: ${analysis.nistPhase}`,
        `Affected Systems: ${analysis.affectedSystems.join(', ')}`,
        `Compliance Controls: ${analysis.complianceImpact.join(' • ')}`,
      ],
    },
    { title: 'Root Cause Hypothesis', lines: [rootCauseText] },
    { title: 'Impact Assessment', lines: [analysis.impactSummary] },
    { title: 'Containment & Remediation Playbook', lines: actionLines },
    { title: 'Matched Confluence Runbooks', lines: runbookLines },
    { title: 'Lessons Learned & Hardening', lines: analysis.lessonsLearned.map((l, i) => `${i + 1}. ${l}`) },
  ];

  const adfNodes: object[] = [
    {
      type: 'heading',
      attrs: { level: 2 },
      content: [{ type: 'text', text: `AegisFlow Zero-Egress Threat & RCA Brief (${analysis.issueKey})` }],
    },
    {
      type: 'panel',
      attrs: {
        panelType: analysis.severity === 'CRITICAL' || analysis.severity === 'HIGH' ? 'warning' : 'info',
      },
      content: [
        {
          type: 'paragraph',
          content: [
            { type: 'text', text: 'Severity: ', marks: [{ type: 'strong' }] },
            { type: 'text', text: `${analysis.severity}  |  ` },
            { type: 'text', text: 'Blast Radius: ', marks: [{ type: 'strong' }] },
            { type: 'text', text: `${analysis.blastRadiusScore}/100  |  ` },
            { type: 'text', text: 'Confidence: ', marks: [{ type: 'strong' }] },
            { type: 'text', text: `${analysis.confidencePct}%  |  ` },
            { type: 'text', text: 'Engine: ', marks: [{ type: 'strong' }] },
            { type: 'text', text: `${analysis.modelUsed} (Runs on Atlassian • Zero Egress)` },
          ],
        },
      ],
    },
  ];

  for (const sec of sections) {
    adfNodes.push({
      type: 'heading',
      attrs: { level: 3 },
      content: [{ type: 'text', text: sec.title }],
    });
    for (const line of sec.lines) {
      adfNodes.push(makeParagraph(line));
    }
  }

  adfNodes.push({ type: 'rule' });
  adfNodes.push({
    type: 'paragraph',
    content: [
      {
        type: 'text',
        text: `Generated by AegisFlow SOC Autopilot at ${analysis.analyzedAt} — Zero External Data Egress`,
        marks: [{ type: 'em' }],
      },
    ],
  });

  return {
    version: 1,
    type: 'doc',
    content: adfNodes,
  };
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function buildPostmortemStorageXhtml(
  analysis: ThreatAnalysis,
  teamworkContext?: TeamworkGraphContext
): string {
  const actionRows = analysis.containmentActions
    .map(
      (a) =>
        `<tr><td><strong>${escapeXml(a.title)}</strong><br/>${escapeXml(a.description)}</td>` +
        `<td>${escapeXml(a.ownerRole)}</td>` +
        `<td>${escapeXml(a.priority)}</td>` +
        `<td>${a.slaMinutes} min</td></tr>`
    )
    .join('');

  const runbookList =
    analysis.runbookMatches.length > 0
      ? `<ul>${analysis.runbookMatches
          .map(
            (r) =>
              `<li><a href="${escapeXml(r.url || '#')}">${escapeXml(r.title)}</a> — ${r.relevanceScore}% match</li>`
          )
          .join('')}</ul>`
      : '<p>No prior Confluence runbook matched; baseline NIST SP 800-61 controls applied.</p>';

  const complianceList = analysis.complianceImpact
    .map((c) => `<li><code>${escapeXml(c)}</code></li>`)
    .join('');

  const responderInfo = teamworkContext
    ? `<p><strong>Recommended Responder (${escapeXml(teamworkContext.source)}):</strong> ${escapeXml(
        teamworkContext.recommendedResponder.displayName
      )} — ${escapeXml(teamworkContext.recommendedResponder.rationale)}</p>`
    : '';

  return [
    `<ac:structured-macro ac:name="info"><ac:rich-text-body>`,
    `<p><strong>AegisFlow Compliance &amp; Incident Postmortem</strong> | Zero External Data Egress (Runs on Atlassian) | Generated: ${escapeXml(
      analysis.analyzedAt
    )}</p>`,
    `</ac:rich-text-body></ac:structured-macro>`,
    `<h2>1. Incident Audit Metadata</h2>`,
    `<table><tbody>`,
    `<tr><th>Jira Incident Key</th><td>${escapeXml(analysis.issueKey)}</td><th>Severity</th><td><strong>${escapeXml(
      analysis.severity
    )}</strong></td></tr>`,
    `<tr><th>Blast Radius Score</th><td><strong>${analysis.blastRadiusScore} / 100</strong></td><th>AI Confidence</th><td>${analysis.confidencePct}%</td></tr>`,
    `<tr><th>Threat Category</th><td>${escapeXml(analysis.threatCategory)}</td><th>NIST SP 800-61 Phase</th><td>${escapeXml(
      analysis.nistPhase
    )}</td></tr>`,
    `<tr><th>MITRE ATT&amp;CK</th><td>${escapeXml(analysis.mitreTactic)} — ${escapeXml(
      analysis.mitreTechnique
    )}</td><th>Inference Engine</th><td>${escapeXml(analysis.modelUsed)}</td></tr>`,
    `</tbody></table>`,
    `<h2>2. Executive Summary</h2>`,
    `<p>${escapeXml(analysis.executiveSummary)}</p>`,
    responderInfo,
    `<h2>3. Root Cause &amp; Operational Impact</h2>`,
    `<p><strong>Root Cause Hypothesis:</strong> ${escapeXml(analysis.rootCauseHypothesis)}</p>`,
    `<p><strong>Impact Assessment:</strong> ${escapeXml(analysis.impactSummary)}</p>`,
    `<p><strong>Affected Components:</strong> ${escapeXml(analysis.affectedSystems.join(', '))}</p>`,
    `<h2>4. Containment &amp; Eradication Action Ledger</h2>`,
    `<table><thead><tr><th>Action Item</th><th>Owner Role</th><th>Priority</th><th>SLA</th></tr></thead><tbody>${actionRows}</tbody></table>`,
    `<h2>5. Regulatory &amp; Audit Control Mapping (SOC2 / ISO 27001 / NIST)</h2>`,
    `<ul>${complianceList}</ul>`,
    `<h2>6. Correlated Knowledge Base Runbooks</h2>`,
    runbookList,
    `<h2>7. Lessons Learned &amp; Preventative Follow-ups</h2>`,
    `<ol>${analysis.lessonsLearned.map((l) => `<li>${escapeXml(l)}</li>`).join('')}</ol>`,
  ].join('');
}
