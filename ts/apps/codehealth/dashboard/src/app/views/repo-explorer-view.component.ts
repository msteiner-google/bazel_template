import { DecimalPipe } from '@angular/common';
import { Component, OnDestroy, OnInit, computed, inject, signal } from '@angular/core';
import { ActivatedRoute, Router } from '@angular/router';
import type { RepoSnapshotView } from '@polyglot/codehealth-api-client';
import type * as echarts from 'echarts';
import { Subscription } from 'rxjs';
import { EChartComponent } from '../components/echart.component';
import { HandoffGateComponent } from '../components/handoff-gate.component';
import { MarkdownBlocksComponent } from '../components/markdown-blocks.component';
import { CodeHealthApiService } from '../services/codehealth-api.service';

interface MetricSignalRow {
  code: string;
  label: string;
  value: string;
}

@Component({
  selector: 'ch-repo-explorer-view',
  standalone: true,
  imports: [DecimalPipe, EChartComponent, HandoffGateComponent, MarkdownBlocksComponent],
  styles: [
    `
      .controls-bar {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.75rem;
      }

      .controls-bar label {
        font-size: 0.85rem;
        font-weight: 600;
        color: var(--text-secondary);
      }

      .metrics-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
        gap: 0.75rem;
      }

      .metric-tile {
        padding: 0.75rem 0.9rem;
        border: 1px solid var(--border-subtle);
        border-radius: 6px;
        background: var(--bg-page);
      }

      .metric-code {
        font-size: 0.74rem;
        font-weight: 700;
        color: var(--accent);
        text-transform: uppercase;
        letter-spacing: 0.04em;
      }

      .metric-label {
        font-size: 0.84rem;
        color: var(--text-secondary);
        margin-top: 0.15rem;
      }

      .metric-value {
        font-size: 1.15rem;
        font-weight: 700;
        color: var(--text-primary);
        margin-top: 0.2rem;
        font-variant-numeric: tabular-nums;
      }
    `,
  ],
  template: `
    <div class="page-header">
      <div>
        <h1>Repo Explorer</h1>
        @if (latest(); as snap) {
          <p class="page-subtitle">
            {{ snap.project_id }} / {{ snap.repo_slot }} &middot; Snapshot {{ snap.snapshot_date }}
            &middot; Scope: {{ snap.scope_mode }}
          </p>
        }
      </div>
      <div class="controls-bar">
        <label for="repo-selector">Repository</label>
        <select
          id="repo-selector"
          class="form-select"
          [value]="selectedKey()"
          (change)="onSelectRepo($event)"
        >
          @if (repos().length === 0) {
            <option value="">No repositories available</option>
          }
          @for (repo of repos(); track repo.project_id + ':' + repo.repo_slot) {
            <option [value]="repo.project_id + '/' + repo.repo_slot">
              {{ repo.project_id }} / {{ repo.repo_slot }}
            </option>
          }
        </select>
        <button
          type="button"
          class="btn btn-primary"
          [disabled]="loading() || !selectedKey()"
          (click)="refreshSelected()"
        >
          {{ loading() ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>
    </div>

    @if (error(); as err) {
      <div class="alert alert-error" role="alert">{{ err }}</div>
    }

    @if (loading() && !latest()) {
      <div class="card loading-state" role="status">Loading repository snapshots...</div>
    } @else if (latest(); as snap) {
      <section class="kpi-grid" aria-label="Repository executive rollups">
        <div class="kpi-card">
          <div class="kpi-label">ECHS Score</div>
          <div class="kpi-value">{{ snap.echs_score | number: '1.2-2' }}</div>
          <div class="kpi-meta">Target &ge; 6.50 / 10.0</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">AI-Friendliness</div>
          <div class="kpi-value">{{ snap.ai_friendliness_score | number: '1.2-2' }}</div>
          <div class="kpi-meta">Scale 1.0 to 10.0</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">SQALE TDR %</div>
          <div class="kpi-value">{{ snap.sqale_tdr_pct | number: '1.2-2' }}%</div>
          <div class="kpi-meta">{{ snap.remediation_minutes | number }} remediation min</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Total SLOC</div>
          <div class="kpi-value">{{ snap.total_sloc | number }}</div>
          <div class="kpi-meta">Analyzer v{{ snap.analyzer_version }}</div>
        </div>
      </section>

      <ch-handoff-gate [snapshot]="snap" />

      <div class="two-col-grid">
        <section class="card" aria-label="Short Summary">
          <div class="card-header">
            <h2>Executive Summary</h2>
          </div>
          <ch-markdown-blocks
            [content]="snap.short_summary"
            emptyMessage="No short summary recorded for this snapshot."
          />
        </section>

        <section class="card" aria-label="Findings Summary">
          <div class="card-header">
            <h2>Findings &amp; Prescriptive Notes</h2>
          </div>
          <ch-markdown-blocks
            [content]="snap.findings_summary"
            emptyMessage="No findings summary recorded for this snapshot."
          />
        </section>
      </div>

      <div class="two-col-grid">
        <section class="card" aria-label="ECHS and AI-Friendliness trend">
          <div class="card-header">
            <h2>ECHS &amp; AI-Friendliness Trend (1&ndash;10)</h2>
          </div>
          <ch-echart
            [options]="scoresTrendOptions()"
            [height]="290"
            ariaLabel="Daily trend of ECHS and AI-Friendliness scores"
          />
        </section>

        <section class="card" aria-label="SQALE Technical Debt Ratio trend">
          <div class="card-header">
            <h2>SQALE Tech Debt Ratio Trend (%)</h2>
          </div>
          <ch-echart
            [options]="tdrTrendOptions()"
            [height]="290"
            ariaLabel="Daily trend of SQALE Technical Debt Ratio percentage"
          />
        </section>
      </div>

      <section class="card" aria-label="M1 to M14 CodeHealth Signals">
        <div class="card-header">
          <h2>M1&ndash;M14 Detailed Metrics</h2>
        </div>
        <div class="metrics-grid">
          @for (item of metricRows(); track item.code + ':' + item.label) {
            <div class="metric-tile">
              <div class="metric-code">{{ item.code }}</div>
              <div class="metric-label">{{ item.label }}</div>
              <div class="metric-value">{{ item.value }}</div>
            </div>
          }
        </div>
      </section>
    } @else {
      <div class="card empty-state">Select a repository to inspect its CodeHealth metrics.</div>
    }
  `,
})
export class RepoExplorerViewComponent implements OnInit, OnDestroy {
  private readonly api = inject(CodeHealthApiService);
  private readonly route = inject(ActivatedRoute);
  private readonly router = inject(Router);

  protected readonly repos = signal<RepoSnapshotView[]>([]);
  protected readonly snapshots = signal<RepoSnapshotView[]>([]);
  protected readonly selectedKey = signal('');
  protected readonly loading = signal(false);
  protected readonly error = signal<string | null>(null);

  private routeSub: Subscription | null = null;

  protected readonly latest = computed<RepoSnapshotView | null>(() => {
    const list = this.snapshots();
    return list.length > 0 ? list[list.length - 1]! : null;
  });

  protected readonly scoresTrendOptions = computed<echarts.EChartsOption>(() => {
    const list = this.snapshots();
    return {
      tooltip: { trigger: 'axis' },
      legend: { bottom: 0 },
      grid: { left: 48, right: 20, top: 20, bottom: 44 },
      xAxis: {
        type: 'category',
        data: list.map((s) => s.snapshot_date),
      },
      yAxis: {
        type: 'value',
        name: 'Score',
        min: 1,
        max: 10,
      },
      series: [
        {
          name: 'ECHS Score',
          type: 'line',
          smooth: true,
          itemStyle: { color: '#1d4ed8' },
          data: list.map((s) => s.echs_score),
        },
        {
          name: 'AI-Friendliness',
          type: 'line',
          smooth: true,
          itemStyle: { color: '#059669' },
          data: list.map((s) => s.ai_friendliness_score),
        },
      ],
    };
  });

  protected readonly tdrTrendOptions = computed<echarts.EChartsOption>(() => {
    const list = this.snapshots();
    return {
      tooltip: { trigger: 'axis' },
      legend: { bottom: 0 },
      grid: { left: 52, right: 20, top: 20, bottom: 44 },
      xAxis: {
        type: 'category',
        data: list.map((s) => s.snapshot_date),
      },
      yAxis: {
        type: 'value',
        name: 'TDR %',
        min: 0,
      },
      series: [
        {
          name: 'SQALE TDR %',
          type: 'line',
          smooth: true,
          areaStyle: { color: 'rgba(217, 119, 6, 0.14)' },
          itemStyle: { color: '#d97706' },
          data: list.map((s) => s.sqale_tdr_pct),
        },
      ],
    };
  });

  protected readonly metricRows = computed<MetricSignalRow[]>(() => {
    const s = this.latest();
    if (!s) {
      return [];
    }
    const pct = (v: number | null | undefined): string =>
      v === null || v === undefined ? 'N/A' : `${v.toFixed(2)}%`;
    const dec = (v: number | null | undefined): string =>
      v === null || v === undefined ? 'N/A' : v.toFixed(2);
    const int = (v: number): string => v.toLocaleString();
    const optInt = (v: number | null | undefined): string =>
      v === null || v === undefined ? 'N/A' : v.toLocaleString();

    return [
      { code: 'M1', label: 'Cognitive Complexity High-Risk', value: pct(s.ccog_high_risk_pct) },
      { code: 'M1', label: 'Cognitive Complexity Very-High', value: pct(s.ccog_very_high_pct) },
      { code: 'M2', label: 'Unit Size High-Risk', value: pct(s.unit_size_high_risk_pct) },
      { code: 'M2', label: 'McCabe Cyclomatic High-Risk', value: pct(s.mccabe_high_risk_pct) },
      { code: 'M3', label: 'Clone Density', value: pct(s.clone_density_pct) },
      { code: 'M4', label: 'Move-to-Add Ratio', value: dec(s.move_to_add_ratio) },
      { code: 'M4', label: 'Dead Symbol %', value: pct(s.dead_symbol_pct) },
      { code: 'M5', label: '14d Short-Term Churn', value: pct(s.short_term_churn_14d_pct) },
      { code: 'M6', label: 'Red Hotspot Count', value: int(s.red_hotspot_count) },
      { code: 'M6', label: 'Red Hotspot SLOC %', value: pct(s.red_hotspot_sloc_pct) },
      { code: 'M7', label: 'Propagation Cost', value: pct(s.propagation_cost_pct) },
      { code: 'M7', label: 'Cyclic Components (SCC)', value: int(s.cyclic_component_count) },
      { code: 'M8', label: 'Temporal Coupling', value: pct(s.temporal_coupling_pct) },
      { code: 'AI', label: 'AI-Authored Commits', value: pct(s.ai_authored_commit_pct) },
      { code: 'M9', label: 'Hallucinated Packages', value: int(s.hallucinated_pkg_count) },
      { code: 'M9', label: 'Known OSV Vulnerabilities', value: int(s.osv_vuln_count) },
      { code: 'M9', label: 'Restricted Licenses', value: int(s.restricted_license_count) },
      { code: 'M10', label: 'Branch Coverage', value: pct(s.branch_coverage_pct) },
      { code: 'M10', label: 'Assertion Density / 100 LOC', value: dec(s.assertion_density_100loc) },
      { code: 'M10', label: 'Mutation Score', value: pct(s.mutation_score_pct) },
      { code: 'M11', label: 'SAST High / kLOC', value: dec(s.sast_high_per_kloc) },
      { code: 'M11', label: 'Hardcoded Secrets', value: int(s.secrets_count) },
      { code: 'M12', label: 'SATD Markers / kLOC', value: dec(s.satd_per_kloc) },
      { code: 'M12', label: 'Unfinished Agent Stubs', value: int(s.agent_stub_count) },
      { code: 'M12', label: 'Agent Eval Coverage', value: pct(s.agent_eval_coverage_pct) },
      { code: 'M13', label: 'Type Suppressions / kLOC', value: dec(s.type_suppression_per_kloc) },
      { code: 'M13', label: 'Silent Failure Handlers', value: int(s.silent_failure_count) },
      { code: 'M14', label: 'P50 Change Size (LOC)', value: int(s.p50_change_size_loc) },
      { code: 'M14', label: 'Large Changes (>800 LOC)', value: pct(s.large_change_pct) },
      { code: 'M14', label: 'Test Co-Change Rate', value: pct(s.test_cochange_pct) },
      { code: 'M14', label: 'Top-1 Author Share (90d)', value: pct(s.top1_author_share_90d_pct) },
      { code: 'VERIFY', label: 'Agent Claims Proven (Z3)', value: optInt(s.agent_claims_proven_count) },
      { code: 'VERIFY', label: 'Agent Claims Violated', value: optInt(s.agent_claims_violated_count) },
      { code: 'VERIFY', label: 'Agent TCB Boundary Violations', value: optInt(s.agent_tcb_violation_count) },
      { code: 'VERIFY', label: 'Agent Guard Mutation Score', value: pct(s.agent_guard_mutation_score_pct) },
    ];
  });

  ngOnInit(): void {
    void this.bootstrap();
  }

  ngOnDestroy(): void {
    this.routeSub?.unsubscribe();
    this.routeSub = null;
  }

  private async bootstrap(): Promise<void> {
    this.loading.set(true);
    try {
      const portfolio = await this.api.getPortfolio(false);
      this.repos.set(portfolio.repos);
    } catch (err) {
      this.error.set(err instanceof Error ? err.message : 'Failed to load repository list.');
    } finally {
      this.loading.set(false);
    }

    this.routeSub = this.route.paramMap.subscribe((params) => {
      const projectId = params.get('projectId');
      const repoSlot = params.get('repoSlot');
      if (projectId && repoSlot) {
        this.selectedKey.set(`${projectId}/${repoSlot}`);
        void this.loadDaily(projectId, repoSlot, false);
      } else {
        const first = this.repos()[0];
        if (first) {
          void this.router.navigate(['/repos', first.project_id, first.repo_slot], {
            replaceUrl: true,
          });
        }
      }
    });
  }

  protected onSelectRepo(event: Event): void {
    const value = (event.target as HTMLSelectElement).value;
    const [projectId, repoSlot] = value.split('/');
    if (projectId && repoSlot) {
      void this.router.navigate(['/repos', projectId, repoSlot]);
    }
  }

  protected refreshSelected(): void {
    const [projectId, repoSlot] = this.selectedKey().split('/');
    if (projectId && repoSlot) {
      void this.loadDaily(projectId, repoSlot, true);
    }
  }

  private async loadDaily(
    projectId: string,
    repoSlot: string,
    refresh: boolean,
  ): Promise<void> {
    this.loading.set(true);
    this.error.set(null);
    try {
      const response = await this.api.getDaily(projectId, repoSlot, refresh);
      const sorted = [...response.snapshots].sort((a, b) =>
        a.snapshot_date.localeCompare(b.snapshot_date),
      );
      this.snapshots.set(sorted);
    } catch (err) {
      this.error.set(err instanceof Error ? err.message : 'Failed to load daily snapshots.');
      this.snapshots.set([]);
    } finally {
      this.loading.set(false);
    }
  }
}
