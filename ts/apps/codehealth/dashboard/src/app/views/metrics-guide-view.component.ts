import { Component } from '@angular/core';

interface MetricGuideEntry {
  id: string;
  name: string;
  fields: string;
  target: string;
  description: string;
}

interface GateCriterion {
  check: string;
  threshold: string;
  rationale: string;
}

@Component({
  selector: 'ch-metrics-guide-view',
  standalone: true,
  template: `
    <div class="page-header">
      <div>
        <h1>Metrics Guide (M1&ndash;M14) &amp; Handoff Gate</h1>
        <p class="page-subtitle">
          Reference definitions for CodeHealth executive rollups, M1&ndash;M14 signals, and the
          6-check Handoff Readiness Gate.
        </p>
      </div>
    </div>

    <section class="card" aria-label="Executive Rollup Scores">
      <div class="card-header">
        <h2>Executive Rollups</h2>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Rollup</th>
              <th scope="col">Range</th>
              <th scope="col">Interpretation</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><strong>ECHS Score</strong></td>
              <td>1.0 &ndash; 10.0</td>
              <td>
                Engineering CodeHealth Score combining complexity, duplication, architectural
                coupling, security, and technical debt ratio. Target &ge; 6.5 for handoff.
              </td>
            </tr>
            <tr>
              <td><strong>AI-Friendliness Score</strong></td>
              <td>1.0 &ndash; 10.0</td>
              <td>
                Measures how safely coding agents can navigate and modify the repository (modular
                functions, low cognitive complexity, typed interfaces, strong test assertions).
              </td>
            </tr>
            <tr>
              <td><strong>SQALE Tech Debt Ratio (TDR)</strong></td>
              <td>0% &ndash; 100%</td>
              <td>
                Estimated remediation effort divided by estimated development cost (30 min / SLOC).
                Target &le; 10.0% for handoff.
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="card" aria-label="Handoff Readiness Gate Criteria">
      <div class="card-header">
        <h2>6-Check Handoff Readiness Gate</h2>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Check</th>
              <th scope="col">Required Threshold</th>
              <th scope="col">Why It Matters</th>
            </tr>
          </thead>
          <tbody>
            @for (row of gateCriteria; track row.check) {
              <tr>
                <td><strong>{{ row.check }}</strong></td>
                <td><code>{{ row.threshold }}</code></td>
                <td>{{ row.rationale }}</td>
              </tr>
            }
          </tbody>
        </table>
      </div>
      <p class="page-subtitle" style="margin-top: 0.9rem;">
        <strong>Override Escape Hatch:</strong> A repository may set
        <code>handoff_override = true</code> only with a non-empty
        <code>handoff_override_rationale</code>. Overrides remain visibly highlighted in both
        Portfolio and Repo Explorer views.
      </p>
    </section>

    <section class="card" aria-label="M1 to M14 Metrics Reference">
      <div class="card-header">
        <h2>M1&ndash;M14 Signal Definitions</h2>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">Signal</th>
              <th scope="col">Fields</th>
              <th scope="col">Healthy Direction</th>
              <th scope="col">Description</th>
            </tr>
          </thead>
          <tbody>
            @for (m of metrics; track m.id) {
              <tr>
                <td><strong>{{ m.id }}</strong></td>
                <td>{{ m.name }}</td>
                <td><code>{{ m.fields }}</code></td>
                <td>{{ m.target }}</td>
                <td>{{ m.description }}</td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    </section>
  `,
})
export class MetricsGuideViewComponent {
  protected readonly gateCriteria: readonly GateCriterion[] = [
    {
      check: 'ECHS Score',
      threshold: '>= 6.5',
      rationale: 'Ensures overall maintainability and structural quality meet delivery standards.',
    },
    {
      check: 'SQALE Tech Debt Ratio',
      threshold: '<= 10.0%',
      rationale: 'Caps accumulated remediation cost relative to total codebase size.',
    },
    {
      check: 'Hardcoded Secrets',
      threshold: '== 0',
      rationale: 'Blocks handoff if leaked credentials or API keys exist in tracked files.',
    },
    {
      check: 'Hallucinated Packages',
      threshold: '== 0',
      rationale: 'Prevents supply-chain risk from nonexistent or unverified dependency names.',
    },
    {
      check: 'Known OSV Vulnerabilities',
      threshold: '== 0',
      rationale: 'Ensures no known vulnerable dependency versions ship to customer teams.',
    },
    {
      check: 'Unfinished Agent Stubs',
      threshold: '== 0',
      rationale: 'Catches placeholder TODO/NotImplemented stubs left behind by AI-assisted edits.',
    },
  ];

  protected readonly metrics: readonly MetricGuideEntry[] = [
    {
      id: 'M1',
      name: 'Cognitive Complexity',
      fields: 'ccog_high_risk_pct, ccog_very_high_pct',
      target: 'Lower is better',
      description: 'Percentage of imperative functions exceeding high and very-high cognitive complexity thresholds.',
    },
    {
      id: 'M2',
      name: 'Unit Size & Cyclomatic Complexity',
      fields: 'unit_size_high_risk_pct, mccabe_high_risk_pct',
      target: 'Lower is better',
      description: 'Share of oversized functions and functions with high McCabe cyclomatic branching.',
    },
    {
      id: 'M3',
      name: 'Code Duplication (Clones)',
      fields: 'clone_density_pct',
      target: 'Lower is better',
      description: 'Statement-block clone density across source files, a common AI copy-paste debt signal.',
    },
    {
      id: 'M4',
      name: 'Refactoring & Dead Code',
      fields: 'move_to_add_ratio, dead_symbol_pct',
      target: 'Higher move/add; lower dead %',
      description: 'Ratio of moved-to-added lines (refactoring hygiene) and DI-aware unused symbol share.',
    },
    {
      id: 'M5',
      name: 'Short-Term Code Churn',
      fields: 'short_term_churn_14d_pct',
      target: 'Lower is better',
      description: 'Percentage of recently added lines rewritten or deleted within 14 days.',
    },
    {
      id: 'M6',
      name: 'Change Hotspots',
      fields: 'red_hotspot_count, red_hotspot_sloc_pct',
      target: 'Lower is better',
      description: 'Files combining high historical change frequency with high structural complexity.',
    },
    {
      id: 'M7',
      name: 'Architectural Coupling & Cycles',
      fields: 'propagation_cost_pct, cyclic_component_count',
      target: 'Lower is better',
      description: 'Dependency Structure Matrix (DSM) propagation cost and Tarjan strongly connected cycles.',
    },
    {
      id: 'M8',
      name: 'Temporal Coupling',
      fields: 'temporal_coupling_pct',
      target: 'Lower is better',
      description: 'Percentage of file pairs that repeatedly change together in commits without explicit APIs.',
    },
    {
      id: 'M9',
      name: 'Supply Chain & Licensing',
      fields: 'hallucinated_pkg_count, osv_vuln_count, restricted_license_count',
      target: 'Zero',
      description: 'Dependency verification against lockfiles, OSV vulnerability feeds, and SPDX license policy.',
    },
    {
      id: 'M10',
      name: 'Verification & Test Quality',
      fields: 'branch_coverage_pct, assertion_density_100loc, mutation_score_pct',
      target: 'Higher is better',
      description: 'Branch coverage, runnable test assertion density per 100 LOC, and mutation score (when available).',
    },
    {
      id: 'M11',
      name: 'Security & Secrets Hygiene',
      fields: 'sast_high_per_kloc, secrets_count',
      target: 'Zero',
      description: 'High-severity static analysis findings per kLOC and hardcoded secret detections.',
    },
    {
      id: 'M12',
      name: 'AI Debt & Agent Readiness',
      fields: 'satd_per_kloc, agent_stub_count, agent_eval_coverage_pct',
      target: 'Low SATD/stubs; high eval %',
      description: 'Self-admitted technical debt markers, unfinished agent stubs, and agent evaluation coverage.',
    },
    {
      id: 'M13',
      name: 'Runtime & Type Safety Hygiene',
      fields: 'type_suppression_per_kloc, silent_failure_count',
      target: 'Lower is better',
      description: 'Type-checker suppressions (e.g. ts-ignore/type:ignore) and swallowed exception handlers.',
    },
    {
      id: 'M14',
      name: 'Delivery & Ownership Practices',
      fields: 'p50_change_size_loc, large_change_pct, test_cochange_pct, top1_author_share_90d_pct',
      target: 'Small PRs; high test co-change; balanced ownership',
      description: 'Commit size distribution, test co-change discipline, and 90-day bus-factor concentration.',
    },
    {
      id: 'VERIFY',
      name: 'Agent Control-Flow & TCB Verification',
      fields:
        'agent_claims_proven_count, agent_claims_violated_count, agent_tcb_violation_count, agent_guard_mutation_score_pct',
      target: 'Zero violations; 100% guard mutation rejection',
      description:
        'Embedded Z3 Petri-net control-flow proofs, 9-language TCB import boundary isolation, and fail-closed policy mutant rejection rate (separate from M10 test mutation_score_pct).',
    },
  ];
}
