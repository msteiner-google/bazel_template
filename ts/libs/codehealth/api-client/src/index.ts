export {
  CodeHealthMetricsSchema,
  OrgContributorSchema,
  type CodeHealthMetrics,
  type OrgContributor,
} from './proto/report/report_pb.js';

export {
  BoundaryViolationSchema,
  ProvenClaimSchema,
  VerificationReceiptSchema,
  VerificationStatus,
  VerificationStatusSchema,
  ViolatedClaimSchema,
  type BoundaryViolation,
  type ProvenClaim,
  type VerificationReceipt,
  type ViolatedClaim,
} from './proto/receipt/receipt_pb.js';

// -----------------------------------------------------------------------------
// BFF JSON Contract DTOs (pinned 1:1 with Rust dashboard BFF)
// -----------------------------------------------------------------------------

export interface AuthUser {
  user_id: string;
  email: string | null;
  provider: string;
}

export interface MeResponse {
  authenticated: boolean;
  user: AuthUser | null;
}

export type HealthTier = 'healthy' | 'watch' | 'at_risk';

/**
 * Public repository snapshot view returned by the BFF.
 * Contains all snake_case fields from `CodeHealthMetrics` EXCEPT `contributors`,
 * plus BFF-computed `snapshot_date`, `handoff_ready`, and `health_tier`.
 */
export interface RepoSnapshotView {
  // Metadata (6)
  schema_version: string;
  captured_at: string;
  project_id: string;
  repo_slot: string;
  scope_mode: string;
  analyzer_version: string;

  // Executive rollups (5)
  total_sloc: number;
  echs_score: number;
  ai_friendliness_score: number;
  sqale_tdr_pct: number;
  remediation_minutes: number;

  // M1-M14 flat numeric metrics (31)
  ccog_high_risk_pct: number;
  ccog_very_high_pct: number;
  unit_size_high_risk_pct: number;
  mccabe_high_risk_pct: number;
  clone_density_pct: number;
  move_to_add_ratio: number;
  dead_symbol_pct: number;
  short_term_churn_14d_pct: number;
  red_hotspot_count: number;
  red_hotspot_sloc_pct: number;
  propagation_cost_pct: number;
  cyclic_component_count: number;
  temporal_coupling_pct: number;
  ai_authored_commit_pct: number;
  branch_coverage_pct?: number | null;
  assertion_density_100loc: number;
  mutation_score_pct?: number | null;
  sast_high_per_kloc?: number | null;
  secrets_count: number;
  satd_per_kloc: number;
  agent_stub_count: number;
  hallucinated_pkg_count: number;
  osv_vuln_count: number;
  restricted_license_count: number;
  agent_eval_coverage_pct?: number | null;
  type_suppression_per_kloc?: number | null;
  silent_failure_count: number;
  p50_change_size_loc: number;
  large_change_pct: number;
  test_cochange_pct: number;
  top1_author_share_90d_pct: number;

  // Bounded prescriptive text & handoff override (4; NO `contributors`!)
  short_summary?: string | null;
  findings_summary?: string | null;
  handoff_override: boolean;
  handoff_override_rationale?: string | null;

  // Phase B: Agent control-flow verification & TCB audit metrics (4, optional)
  agent_claims_proven_count?: number | null;
  agent_claims_violated_count?: number | null;
  agent_tcb_violation_count?: number | null;
  agent_guard_mutation_score_pct?: number | null;

  // BFF computed view fields (3)
  snapshot_date: string;
  handoff_ready: boolean;
  health_tier: HealthTier;
}

export interface WeeklyPortfolioPoint {
  week_start: string;
  total_repos: number;
  healthy_repos: number;
  watch_repos: number;
  at_risk_repos: number;
}

export interface PortfolioResponse {
  generated_at: string;
  total_repos: number;
  handoff_ready_repos: number;
  avg_echs: number;
  avg_ai_friendliness: number;
  repos: RepoSnapshotView[];
  weekly_trends: WeeklyPortfolioPoint[];
}

export interface DailySnapshotsResponse {
  project_id: string;
  repo_slot: string;
  snapshots: RepoSnapshotView[];
}

export interface MyReposResponse {
  user_id: string;
  repos: RepoSnapshotView[];
}

// -----------------------------------------------------------------------------
// Handoff Readiness Gate (canonical 6 checks + override escape hatch)
// -----------------------------------------------------------------------------

export interface HandoffCheck {
  id:
    | 'echs_score'
    | 'sqale_tdr_pct'
    | 'secrets_count'
    | 'hallucinated_pkg_count'
    | 'osv_vuln_count'
    | 'agent_stub_count'
    | 'agent_verification';
  label: string;
  passed: boolean;
  detail: string;
}

export interface HandoffGateResult {
  ready: boolean;
  overridden: boolean;
  rationale: string | null;
  checks: HandoffCheck[];
}

function makeHandoffCheck(
  id: HandoffCheck['id'],
  label: string,
  passed: boolean,
  detail: string,
): HandoffCheck {
  return { id, label, passed, detail };
}

function buildCoreHandoffChecks(snapshot: RepoSnapshotView): HandoffCheck[] {
  return [
    makeHandoffCheck(
      'echs_score',
      'ECHS Score >= 6.5',
      snapshot.echs_score >= 6.5,
      `${snapshot.echs_score.toFixed(2)} / 10.0`,
    ),
    makeHandoffCheck(
      'sqale_tdr_pct',
      'SQALE Tech Debt Ratio <= 10.0%',
      snapshot.sqale_tdr_pct <= 10.0,
      `${snapshot.sqale_tdr_pct.toFixed(2)}%`,
    ),
    makeHandoffCheck(
      'secrets_count',
      'Zero Hardcoded Secrets',
      snapshot.secrets_count === 0,
      `${snapshot.secrets_count} secret(s)`,
    ),
    makeHandoffCheck(
      'hallucinated_pkg_count',
      'Zero Hallucinated Packages',
      snapshot.hallucinated_pkg_count === 0,
      `${snapshot.hallucinated_pkg_count} package(s)`,
    ),
    makeHandoffCheck(
      'osv_vuln_count',
      'Zero Known OSV Vulnerabilities',
      snapshot.osv_vuln_count === 0,
      `${snapshot.osv_vuln_count} vuln(s)`,
    ),
    makeHandoffCheck(
      'agent_stub_count',
      'Zero Unfinished Agent Stubs',
      snapshot.agent_stub_count === 0,
      `${snapshot.agent_stub_count} stub(s)`,
    ),
  ];
}

function buildAgentVerificationCheck(snapshot: RepoSnapshotView): HandoffCheck | null {
  const rawViolated = snapshot.agent_claims_violated_count;
  const rawTcb = snapshot.agent_tcb_violation_count;
  if (rawViolated == null && rawTcb == null) {
    return null;
  }
  const violated = rawViolated ?? 0;
  const tcb = rawTcb ?? 0;
  return makeHandoffCheck(
    'agent_verification',
    'Zero Agent Control-Flow / TCB Violations',
    violated === 0 && tcb === 0,
    `${violated} violated claim(s), ${tcb} TCB violation(s)`,
  );
}

export function evaluateHandoffGate(snapshot: RepoSnapshotView): HandoffGateResult {
  const checks = buildCoreHandoffChecks(snapshot);
  const agentCheck = buildAgentVerificationCheck(snapshot);
  if (agentCheck) {
    checks.push(agentCheck);
  }

  const allPassed = checks.every((c) => c.passed);
  const overridden = Boolean(snapshot.handoff_override);
  const rationale = snapshot.handoff_override_rationale ?? null;

  return {
    ready: allPassed || overridden,
    overridden,
    rationale,
    checks,
  };
}

// -----------------------------------------------------------------------------
// Safe Structured Markdown Parser (no HTML emission / zero innerHTML)
// -----------------------------------------------------------------------------

export type MarkdownInlineSpan =
  | { kind: 'text'; text: string }
  | { kind: 'code'; text: string }
  | { kind: 'bold'; text: string };

export type MarkdownBlock =
  | { kind: 'heading'; level: 1 | 2 | 3; spans: MarkdownInlineSpan[] }
  | { kind: 'paragraph'; spans: MarkdownInlineSpan[] }
  | { kind: 'bullet_list'; items: MarkdownInlineSpan[][] }
  | { kind: 'ordered_list'; items: MarkdownInlineSpan[][] };

/**
 * Parses inline `code` and **bold** spans without interpreting HTML tags.
 * Any raw HTML characters (e.g. `<script>`) remain literal plain text spans.
 */
export function parseInlineSpans(input: string): MarkdownInlineSpan[] {
  const spans: MarkdownInlineSpan[] = [];
  const tokenRegex = /`([^`\n]+)`|\*\*([^*\n]+)\*\*/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = tokenRegex.exec(input)) !== null) {
    if (match.index > lastIndex) {
      spans.push({ kind: 'text', text: input.slice(lastIndex, match.index) });
    }
    if (match[1] !== undefined) {
      spans.push({ kind: 'code', text: match[1] });
    } else if (match[2] !== undefined) {
      spans.push({ kind: 'bold', text: match[2] });
    }
    lastIndex = tokenRegex.lastIndex;
  }

  if (lastIndex < input.length) {
    spans.push({ kind: 'text', text: input.slice(lastIndex) });
  }

  if (spans.length === 0) {
    spans.push({ kind: 'text', text: '' });
  }

  return spans;
}

const HEADING_RE = /^(#{1,3})\s+(.*)$/;
const BULLET_RE = /^[-*]\s+(.*)$/;
const ORDERED_RE = /^\d+\.\s+(.*)$/;

function flushParagraph(paragraphLines: string[], blocks: MarkdownBlock[]): void {
  if (paragraphLines.length === 0) {
    return;
  }
  blocks.push({
    kind: 'paragraph',
    spans: parseInlineSpans(paragraphLines.join(' ').trim()),
  });
  paragraphLines.length = 0;
}

function consumeListBlock(
  lines: string[],
  startIndex: number,
  pattern: RegExp,
  kind: 'bullet_list' | 'ordered_list',
): { block: MarkdownBlock; nextIndex: number } {
  const items: MarkdownInlineSpan[][] = [];
  let idx = startIndex;
  while (idx < lines.length) {
    const itemMatch = pattern.exec((lines[idx] ?? '').trim());
    if (!itemMatch) {
      break;
    }
    items.push(parseInlineSpans(itemMatch[1]!.trim()));
    idx += 1;
  }
  return { block: { kind, items }, nextIndex: idx };
}

function tryParseStructuredBlock(
  lines: string[],
  index: number,
): { block: MarkdownBlock; nextIndex: number } | null {
  const trimmed = (lines[index] ?? '').trim();
  const headingMatch = HEADING_RE.exec(trimmed);
  if (headingMatch) {
    return {
      block: {
        kind: 'heading',
        level: headingMatch[1]!.length as 1 | 2 | 3,
        spans: parseInlineSpans(headingMatch[2]!.trim()),
      },
      nextIndex: index + 1,
    };
  }
  if (BULLET_RE.test(trimmed)) {
    return consumeListBlock(lines, index, BULLET_RE, 'bullet_list');
  }
  if (ORDERED_RE.test(trimmed)) {
    return consumeListBlock(lines, index, ORDERED_RE, 'ordered_list');
  }
  return null;
}

/**
 * Parses bounded Markdown into a pure AST of headings, lists, paragraphs, and inline spans.
 * Safe for rendering with Angular `@for` / `@switch` text interpolation (never `innerHTML`).
 */
export function parseSafeMarkdownBlocks(markdown: string): MarkdownBlock[] {
  if (!markdown || !markdown.trim()) {
    return [];
  }

  const lines = markdown.replace(/\r\n?/g, '\n').split('\n');
  const blocks: MarkdownBlock[] = [];
  const paragraphLines: string[] = [];

  let i = 0;
  while (i < lines.length) {
    const trimmed = (lines[i] ?? '').trim();
    if (trimmed === '') {
      flushParagraph(paragraphLines, blocks);
      i += 1;
      continue;
    }

    const structured = tryParseStructuredBlock(lines, i);
    if (structured) {
      flushParagraph(paragraphLines, blocks);
      blocks.push(structured.block);
      i = structured.nextIndex;
      continue;
    }

    paragraphLines.push(trimmed);
    i += 1;
  }

  flushParagraph(paragraphLines, blocks);
  return blocks;
}

// -----------------------------------------------------------------------------
// HTTP Client for the CodeHealth Dashboard BFF
// -----------------------------------------------------------------------------

export class ApiError extends Error {
  readonly status: number;
  readonly body: string;

  constructor(status: number, message: string, body = '') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface CodeHealthApiClientOptions {
  baseUrl?: string;
  fetchImpl?: FetchLike;
}

export class CodeHealthApiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;

  constructor(options: CodeHealthApiClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async getMe(): Promise<MeResponse> {
    return this.requestJson<MeResponse>('/api/me');
  }

  async getPortfolio(refresh = false): Promise<PortfolioResponse> {
    const query = refresh ? '?refresh=true' : '';
    return this.requestJson<PortfolioResponse>(`/api/portfolio${query}`);
  }

  async getDaily(
    projectId: string,
    repoSlot: string,
    refresh = false,
  ): Promise<DailySnapshotsResponse> {
    const params = new URLSearchParams({
      project_id: projectId,
      repo_slot: repoSlot,
    });
    if (refresh) {
      params.set('refresh', 'true');
    }
    return this.requestJson<DailySnapshotsResponse>(`/api/daily?${params.toString()}`);
  }

  async getMyRepos(refresh = false): Promise<MyReposResponse> {
    const query = refresh ? '?refresh=true' : '';
    return this.requestJson<MyReposResponse>(`/api/my-repos${query}`);
  }

  private async requestJson<T>(path: string): Promise<T> {
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method: 'GET',
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
      },
    });

    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new ApiError(
        response.status,
        `Request to ${path} failed with HTTP ${response.status}`,
        body,
      );
    }

    return (await response.json()) as T;
  }
}
