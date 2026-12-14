import assert from 'node:assert/strict';
import test from 'node:test';
import { create, fromBinary, fromJson, toBinary, toJson } from '@bufbuild/protobuf';

import {
  ApiError,
  CodeHealthApiClient,
  CodeHealthMetricsSchema,
  OrgContributorSchema,
  VerificationReceiptSchema,
  VerificationStatus,
  evaluateHandoffGate,
  parseSafeMarkdownBlocks,
  type RepoSnapshotView,
} from './index.js';

function makeSampleSnapshot(overrides: Partial<RepoSnapshotView> = {}): RepoSnapshotView {
  return {
    schema_version: '1.0',
    captured_at: '2026-12-13T12:00:00Z',
    project_id: 'acme_platform',
    repo_slot: 'core_api',
    scope_mode: 'full_repo_agg',
    analyzer_version: '0.1.0',
    total_sloc: 12400,
    echs_score: 8.1,
    ai_friendliness_score: 7.8,
    sqale_tdr_pct: 4.2,
    remediation_minutes: 95,
    ccog_high_risk_pct: 3.1,
    ccog_very_high_pct: 0.4,
    unit_size_high_risk_pct: 2.5,
    mccabe_high_risk_pct: 1.8,
    clone_density_pct: 1.2,
    move_to_add_ratio: 0.25,
    dead_symbol_pct: 2.0,
    short_term_churn_14d_pct: 4.5,
    red_hotspot_count: 1,
    red_hotspot_sloc_pct: 1.1,
    propagation_cost_pct: 12.0,
    cyclic_component_count: 0,
    temporal_coupling_pct: 6.0,
    ai_authored_commit_pct: 22.0,
    branch_coverage_pct: 81.5,
    assertion_density_100loc: 4.2,
    mutation_score_pct: null,
    sast_high_per_kloc: 0.0,
    secrets_count: 0,
    satd_per_kloc: 0.8,
    agent_stub_count: 0,
    hallucinated_pkg_count: 0,
    osv_vuln_count: 0,
    restricted_license_count: 0,
    agent_eval_coverage_pct: 75.0,
    type_suppression_per_kloc: 0.3,
    silent_failure_count: 0,
    p50_change_size_loc: 84,
    large_change_pct: 5.0,
    test_cochange_pct: 68.0,
    top1_author_share_90d_pct: 42.0,
    short_summary: 'Healthy baseline with zero security blockers.',
    findings_summary: '## Summary\n- No critical findings.',
    handoff_override: false,
    handoff_override_rationale: null,
    snapshot_date: '2026-12-13',
    handoff_ready: true,
    health_tier: 'healthy',
    ...overrides,
  };
}

test('CodeHealthMetrics proto round-trips binary and JSON cleanly', () => {
  const contributor = create(OrgContributorSchema, {
    userId: 'alice',
    activeWeeks: ['2026-12-07', '2026-12-14'],
  });
  const msg = create(CodeHealthMetricsSchema, {
    schemaVersion: '1.0',
    capturedAt: '2026-12-13T12:00:00Z',
    projectId: 'acme_platform',
    repoSlot: 'core_api',
    scopeMode: 'full_repo_agg',
    analyzerVersion: '0.1.0',
    totalSloc: 12400n,
    echsScore: 8.1,
    aiFriendlinessScore: 7.8,
    sqaleTdrPct: 4.2,
    remediationMinutes: 95n,
    secretsCount: 0n,
    agentStubCount: 0n,
    hallucinatedPkgCount: 0n,
    osvVulnCount: 0n,
    branchCoveragePct: 81.5,
    contributors: [contributor],
    shortSummary: 'Healthy baseline.',
    handoffOverride: false,
    agentClaimsProvenCount: 4n,
    agentClaimsViolatedCount: 0n,
    agentTcbViolationCount: 0n,
    agentGuardMutationScorePct: 100.0,
  });

  const bytes = toBinary(CodeHealthMetricsSchema, msg);
  const fromBin = fromBinary(CodeHealthMetricsSchema, bytes);
  assert.equal(fromBin.projectId, 'acme_platform');
  assert.equal(fromBin.totalSloc, 12400n);
  assert.equal(fromBin.echsScore, 8.1);
  assert.equal(fromBin.branchCoveragePct, 81.5);
  assert.equal(fromBin.agentClaimsProvenCount, 4n);
  assert.equal(fromBin.agentClaimsViolatedCount, 0n);
  assert.equal(fromBin.agentTcbViolationCount, 0n);
  assert.equal(fromBin.agentGuardMutationScorePct, 100.0);
  assert.equal(fromBin.contributors.length, 1);
  assert.equal(fromBin.contributors[0]?.userId, 'alice');

  const json = toJson(CodeHealthMetricsSchema, fromBin);
  const fromJsonMsg = fromJson(CodeHealthMetricsSchema, json);
  assert.equal(fromJsonMsg.repoSlot, 'core_api');
  assert.equal(fromJsonMsg.remediationMinutes, 95n);
  assert.deepEqual(fromJsonMsg.contributors[0]?.activeWeeks, ['2026-12-07', '2026-12-14']);
});

test('VerificationReceipt proto round-trips binary and JSON cleanly', () => {
  const receipt = create(VerificationReceiptSchema, {
    schemaVersion: '1.0',
    policyName: 'refund_guard',
    commitSha: 'abc1234',
    framework: 'adk_python',
    frameworkVersion: '1.2.0',
    verifierVersion: '0.1.0',
    status: VerificationStatus.PROVEN,
    tainted: false,
    guardMutationScorePct: 92.5,
    traceConformancePassed: true,
  });

  const bytes = toBinary(VerificationReceiptSchema, receipt);
  const decoded = fromBinary(VerificationReceiptSchema, bytes);
  assert.equal(decoded.policyName, 'refund_guard');
  assert.equal(decoded.status, VerificationStatus.PROVEN);
  assert.equal(decoded.guardMutationScorePct, 92.5);
  assert.equal(decoded.traceConformancePassed, true);

  const json = toJson(VerificationReceiptSchema, decoded);
  const decodedJson = fromJson(VerificationReceiptSchema, json);
  assert.equal(decodedJson.framework, 'adk_python');
  assert.equal(decodedJson.status, VerificationStatus.PROVEN);
});

test('evaluateHandoffGate passes when all 6 checks meet thresholds', () => {
  const result = evaluateHandoffGate(makeSampleSnapshot());
  assert.equal(result.ready, true);
  assert.equal(result.overridden, false);
  assert.equal(result.rationale, null);
  assert.equal(result.checks.length, 6);
  assert.ok(result.checks.every((c) => c.passed));
});

test('evaluateHandoffGate enforces Phase B agent verification check when present', () => {
  const cleanAgent = evaluateHandoffGate(
    makeSampleSnapshot({
      agent_claims_proven_count: 5,
      agent_claims_violated_count: 0,
      agent_tcb_violation_count: 0,
      agent_guard_mutation_score_pct: 100.0,
    }),
  );
  assert.equal(cleanAgent.ready, true);
  assert.equal(cleanAgent.checks.length, 7);

  const violatedAgent = evaluateHandoffGate(
    makeSampleSnapshot({
      agent_claims_violated_count: 1,
      agent_tcb_violation_count: 2,
    }),
  );
  assert.equal(violatedAgent.ready, false);
  const agentCheck = violatedAgent.checks.find((c) => c.id === 'agent_verification');
  assert.equal(agentCheck?.passed, false);
});

test('evaluateHandoffGate fails individual checks accurately and respects override', () => {
  const failing = makeSampleSnapshot({
    echs_score: 6.49,
    sqale_tdr_pct: 10.01,
    secrets_count: 1,
    hallucinated_pkg_count: 2,
    osv_vuln_count: 3,
    agent_stub_count: 4,
    handoff_override: false,
  });
  const res = evaluateHandoffGate(failing);
  assert.equal(res.ready, false);
  assert.equal(res.overridden, false);
  assert.deepEqual(
    res.checks.map((c) => [c.id, c.passed]),
    [
      ['echs_score', false],
      ['sqale_tdr_pct', false],
      ['secrets_count', false],
      ['hallucinated_pkg_count', false],
      ['osv_vuln_count', false],
      ['agent_stub_count', false],
    ],
  );

  const overridden = evaluateHandoffGate({
    ...failing,
    handoff_override: true,
    handoff_override_rationale: 'Accepted with customer sign-off for Q4 pilot.',
  });
  assert.equal(overridden.ready, true);
  assert.equal(overridden.overridden, true);
  assert.equal(overridden.rationale, 'Accepted with customer sign-off for Q4 pilot.');
  assert.ok(overridden.checks.every((c) => !c.passed));
});

test('parseSafeMarkdownBlocks parses headings, lists, paragraphs, and inline spans', () => {
  const md = [
    '# Executive Overview',
    '## Key Findings',
    '### Action Items',
    '',
    'This repo has **strong typing** and uses `tree-sitter` queries.',
    'Second line joins the paragraph.',
    '',
    '- Fix `src/auth.rs` hotspot',
    '* Remove **duplicate** helper',
    '',
    '1. Run `bazel test //...`',
    '2. Review **SQALE** report',
  ].join('\n');

  const blocks = parseSafeMarkdownBlocks(md);
  assert.equal(blocks.length, 6);

  assert.deepEqual(blocks[0], {
    kind: 'heading',
    level: 1,
    spans: [{ kind: 'text', text: 'Executive Overview' }],
  });
  assert.deepEqual(blocks[1], {
    kind: 'heading',
    level: 2,
    spans: [{ kind: 'text', text: 'Key Findings' }],
  });
  assert.deepEqual(blocks[2], {
    kind: 'heading',
    level: 3,
    spans: [{ kind: 'text', text: 'Action Items' }],
  });
  assert.deepEqual(blocks[3], {
    kind: 'paragraph',
    spans: [
      { kind: 'text', text: 'This repo has ' },
      { kind: 'bold', text: 'strong typing' },
      { kind: 'text', text: ' and uses ' },
      { kind: 'code', text: 'tree-sitter' },
      { kind: 'text', text: ' queries. Second line joins the paragraph.' },
    ],
  });
  assert.deepEqual(blocks[4], {
    kind: 'bullet_list',
    items: [
      [
        { kind: 'text', text: 'Fix ' },
        { kind: 'code', text: 'src/auth.rs' },
        { kind: 'text', text: ' hotspot' },
      ],
      [
        { kind: 'text', text: 'Remove ' },
        { kind: 'bold', text: 'duplicate' },
        { kind: 'text', text: ' helper' },
      ],
    ],
  });
  assert.deepEqual(blocks[5], {
    kind: 'ordered_list',
    items: [
      [
        { kind: 'text', text: 'Run ' },
        { kind: 'code', text: 'bazel test //...' },
      ],
      [
        { kind: 'text', text: 'Review ' },
        { kind: 'bold', text: 'SQALE' },
        { kind: 'text', text: ' report' },
      ],
    ],
  });
});

test('parseSafeMarkdownBlocks keeps HTML and script tags as literal plain text', () => {
  const xss = [
    '# <script>alert(1)</script>',
    '',
    'Summary: <script>alert(1)</script> and <img src=x onerror=alert(2)>',
    '- <script>alert(1)</script>',
  ].join('\n');

  const blocks = parseSafeMarkdownBlocks(xss);
  assert.equal(blocks.length, 3);
  assert.deepEqual(blocks[0], {
    kind: 'heading',
    level: 1,
    spans: [{ kind: 'text', text: '<script>alert(1)</script>' }],
  });
  assert.deepEqual(blocks[1], {
    kind: 'paragraph',
    spans: [
      {
        kind: 'text',
        text: 'Summary: <script>alert(1)</script> and <img src=x onerror=alert(2)>',
      },
    ],
  });
  assert.deepEqual(blocks[2], {
    kind: 'bullet_list',
    items: [[{ kind: 'text', text: '<script>alert(1)</script>' }]],
  });
});

test('CodeHealthApiClient builds exact URLs and surfaces ApiError on HTTP 401', async () => {
  const requestedUrls: string[] = [];
  const client = new CodeHealthApiClient({
    baseUrl: 'http://127.0.0.1:8080/',
    fetchImpl: async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.includes('/api/my-repos')) {
        return new Response('Unauthorized', { status: 401 });
      }
      if (url.includes('/api/me')) {
        return new Response(
          JSON.stringify({
            authenticated: true,
            user: { user_id: 'alice', email: 'alice@example.com', provider: 'iap' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/api/portfolio')) {
        return new Response(
          JSON.stringify({
            generated_at: '2026-12-13T12:00:00Z',
            total_repos: 1,
            handoff_ready_repos: 1,
            avg_echs: 8.1,
            avg_ai_friendliness: 7.8,
            repos: [makeSampleSnapshot()],
            weekly_trends: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          project_id: 'acme_platform',
          repo_slot: 'core_api',
          snapshots: [makeSampleSnapshot()],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    },
  });

  const me = await client.getMe();
  assert.equal(me.authenticated, true);
  assert.equal(me.user?.user_id, 'alice');

  const portfolio = await client.getPortfolio(true);
  assert.equal(portfolio.total_repos, 1);

  const daily = await client.getDaily('acme_platform', 'core_api', true);
  assert.equal(daily.snapshots.length, 1);

  await assert.rejects(
    () => client.getMyRepos(),
    (err: unknown) => err instanceof ApiError && err.status === 401,
  );

  assert.deepEqual(requestedUrls, [
    'http://127.0.0.1:8080/api/me',
    'http://127.0.0.1:8080/api/portfolio?refresh=true',
    'http://127.0.0.1:8080/api/daily?project_id=acme_platform&repo_slot=core_api&refresh=true',
    'http://127.0.0.1:8080/api/my-repos',
  ]);
});
