import { invoke } from '@forge/bridge';
import { xcss } from '@forge/react';
import type { BoxProps, LozengeProps, ProgressTrackerProps, TagProps } from '@atlaskit/forge-react-types';
import { NistPhase, SeverityLevel, TeamworkGraphContext, ThreatAnalysis } from './types';

type BoxXcss = NonNullable<BoxProps['xcss']>;

export async function callResolver<T>(
  functionKey: string,
  payload: Record<string, unknown> = {}
): Promise<T> {
  const res = await invoke<Record<string, unknown>, T>(functionKey, payload);
  if (res && typeof res === 'object' && 'body' in res && !('success' in res)) {
    return (res as { body: T }).body;
  }
  return res as T;
}

export function severityLozengeAppearance(severity: SeverityLevel): LozengeProps['appearance'] {
  switch (severity) {
    case 'CRITICAL':
      return 'removed';
    case 'HIGH':
      return 'moved';
    case 'MEDIUM':
      return 'inprogress';
    case 'LOW':
    default:
      return 'success';
  }
}

export function severityTagColor(severity: SeverityLevel): TagProps['color'] {
  switch (severity) {
    case 'CRITICAL':
      return 'red';
    case 'HIGH':
      return 'orange';
    case 'MEDIUM':
      return 'blue';
    case 'LOW':
    default:
      return 'green';
  }
}

export function priorityToSeverity(priority: string): SeverityLevel {
  const p = (priority || '').toLowerCase();
  if (p.includes('highest') || p.includes('critical') || p.includes('blocker') || p.includes('p1')) {
    return 'CRITICAL';
  }
  if (p.includes('high') || p.includes('p2')) {
    return 'HIGH';
  }
  if (p.includes('low') || p.includes('lowest') || p.includes('p4')) {
    return 'LOW';
  }
  return 'MEDIUM';
}

export function priorityToDefaultBlastRadius(priority: string): number {
  const sev = priorityToSeverity(priority);
  switch (sev) {
    case 'CRITICAL':
      return 88;
    case 'HIGH':
      return 70;
    case 'MEDIUM':
      return 48;
    case 'LOW':
    default:
      return 24;
  }
}

const NIST_PHASES: NistPhase[] = [
  'Detection & Analysis',
  'Containment',
  'Eradication & Recovery',
  'Post-Incident Activity',
];

export function buildNistTrackerItems(activePhase: NistPhase): ProgressTrackerProps['items'] {
  const activeIdx = Math.max(0, NIST_PHASES.indexOf(activePhase));
  return NIST_PHASES.map((phase, idx) => {
    const status = idx < activeIdx ? 'visited' : idx === activeIdx ? 'current' : 'unvisited';
    return {
      id: `nist-${idx}`,
      label: phase,
      percentageComplete: status === 'visited' ? 100 : 0,
      status,
    };
  });
}

export function formatTimestamp(iso: string | undefined): string {
  if (!iso) return 'Just now';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function computeMttrSummary(analysis: ThreatAnalysis): string {
  const events = analysis.mttrEvents || [];
  if (events.length < 2) {
    return 'Automated triage < 15s (Zero-Egress Forge compute)';
  }
  const firstMs = Date.parse(events[0].timestamp);
  const lastMs = Date.parse(events[events.length - 1].timestamp);
  if (Number.isNaN(firstMs) || Number.isNaN(lastMs) || lastMs <= firstMs) {
    return 'Automated triage < 15s (Zero-Egress Forge compute)';
  }
  const diffSec = Math.round((lastMs - firstMs) / 1000);
  if (diffSec < 60) return `${diffSec}s elapsed from detection to latest control`;
  const mins = Math.round(diffSec / 60);
  return `${mins}m (${diffSec}s) across ${events.length} lifecycle events`;
}

export function buildCisoBriefMarkdown(
  analysis: ThreatAnalysis,
  teamworkContext: TeamworkGraphContext | null
): string {
  const baseScore = analysis.baseBlastRadiusScore ?? analysis.blastRadiusScore;
  const mitigatedCount = analysis.completedContainmentIds?.length || 0;
  const totalCount = analysis.containmentActions.length;
  const lines = [
    `# [AegisFlow CISO Brief] ${analysis.issueKey} — ${analysis.severity}`,
    `- Summary: ${analysis.summary}`,
    `- Threat Class: ${analysis.threatCategory} | MITRE ATT&CK: ${analysis.mitreTactic} (${analysis.mitreTechnique})`,
    `- Blast Radius Risk: ${analysis.blastRadiusScore}/100 (Initial: ${baseScore}/100, Mitigated Controls: ${mitigatedCount}/${totalCount})`,
    `- NIST SP 800-61 Stage: ${analysis.nistPhase} | Status: ${analysis.status}`,
    `- Compliance Scope: ${analysis.complianceImpact.join(', ') || 'SOC2 / ISO 27001 / NIST'}`,
    `- Incident Commander: ${teamworkContext?.recommendedResponder.displayName || 'Unassigned'} (${teamworkContext?.recommendedResponder.role || 'SOC Lead'})`,
    `- Containment Subtasks: ${analysis.subtasksCreated?.length ? analysis.subtasksCreated.join(', ') : 'Pending'}`,
    `- Confluence Postmortem: ${analysis.postmortemUrl || 'Not published yet'}`,
    `- Security Boundary: 0 External Egress Calls (Runs on Atlassian · ${analysis.modelUsed})`,
  ];
  return lines.join('\n');
}

export const cardSurfaceStyle: BoxXcss = xcss({
  backgroundColor: 'elevation.surface.raised',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'radius.medium',
  padding: 'space.200',
});

export const sunkenCardStyle: BoxXcss = xcss({
  backgroundColor: 'elevation.surface.sunken',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'radius.medium',
  padding: 'space.150',
});

export const criticalBannerStyle: BoxXcss = xcss({
  backgroundColor: 'color.background.danger',
  borderColor: 'color.border.danger',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'radius.medium',
  padding: 'space.150',
});

export const successCardStyle: BoxXcss = xcss({
  backgroundColor: 'color.background.success',
  borderColor: 'color.border.success',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'radius.medium',
  padding: 'space.200',
});

export const infoCardStyle: BoxXcss = xcss({
  backgroundColor: 'color.background.information',
  borderColor: 'color.border.information',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'radius.medium',
  padding: 'space.150',
});

export const kpiTileStyle: BoxXcss = xcss({
  backgroundColor: 'elevation.surface.raised',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'radius.medium',
  padding: 'space.200',
  minWidth: '210px',
});

export const chartTileStyle: BoxXcss = xcss({
  backgroundColor: 'elevation.surface.raised',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'radius.medium',
  padding: 'space.200',
  minWidth: '320px',
});
