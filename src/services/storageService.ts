import { kvs } from '@forge/kvs';
import { ThreatAnalysis } from '../types/aegis';

export interface AnalysisIndexEntry {
  issueKey: string;
  projectKey: string;
  severity: ThreatAnalysis['severity'];
  blastRadiusScore: number;
  threatCategory: string;
  mitreTactic?: string;
  engineMode: ThreatAnalysis['engineMode'];
  analyzedAt: string;
  postmortemUrl?: string;
  subtasksCreatedCount: number;
  completedControls?: number;
  totalControls?: number;
}

const INDEX_KEY = 'aegis:index:v1';
const ANALYSIS_PREFIX = 'aegis:analysis:v1:';

function analysisKey(issueKey: string): string {
  return `${ANALYSIS_PREFIX}${issueKey.toUpperCase()}`;
}

export async function getStoredAnalysis(issueKey: string): Promise<ThreatAnalysis | undefined> {
  try {
    return await kvs.get<ThreatAnalysis>(analysisKey(issueKey));
  } catch (err) {
    console.warn(`KVS get failed for ${issueKey}:`, err);
    return undefined;
  }
}

export async function saveStoredAnalysis(analysis: ThreatAnalysis): Promise<void> {
  try {
    await kvs.set(analysisKey(analysis.issueKey), analysis);
    const existingIndex = (await kvs.get<AnalysisIndexEntry[]>(INDEX_KEY)) || [];
    const entry: AnalysisIndexEntry = {
      issueKey: analysis.issueKey,
      projectKey: analysis.projectKey,
      severity: analysis.severity,
      blastRadiusScore: analysis.blastRadiusScore,
      threatCategory: analysis.threatCategory,
      mitreTactic: analysis.mitreTactic,
      engineMode: analysis.engineMode,
      analyzedAt: analysis.analyzedAt,
      postmortemUrl: analysis.postmortemUrl,
      subtasksCreatedCount: analysis.subtasksCreated?.length || 0,
      completedControls: analysis.completedContainmentIds?.length || 0,
      totalControls: analysis.containmentActions?.length || 0,
    };

    const nextIndex = [entry, ...existingIndex.filter((e) => e.issueKey !== analysis.issueKey)].slice(0, 50);
    await kvs.set(INDEX_KEY, nextIndex);
  } catch (err) {
    console.warn(`KVS set failed for ${analysis.issueKey}:`, err);
  }
}

export async function getAnalysisIndex(): Promise<AnalysisIndexEntry[]> {
  try {
    return (await kvs.get<AnalysisIndexEntry[]>(INDEX_KEY)) || [];
  } catch (err) {
    console.warn('KVS index read failed:', err);
    return [];
  }
}
