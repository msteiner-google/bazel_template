import { DecimalPipe } from '@angular/common';
import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import {
  ApiError,
  type HealthTier,
  type MyReposResponse,
  type RepoSnapshotView,
} from '@polyglot/codehealth-api-client';
import type * as echarts from 'echarts';
import { EChartComponent } from '../components/echart.component';
import { CodeHealthApiService } from '../services/codehealth-api.service';

const SCATTER_THRESHOLD_MARKLINE: echarts.ScatterSeriesOption['markLine'] = {
  silent: true,
  symbol: 'none',
  lineStyle: { type: 'dashed', color: '#64748b' },
  data: [{ xAxis: 10 }, { yAxis: 6.5 }],
};

function computeBubbleSize(sloc: number, maxSloc: number): number {
  const normalized = Math.sqrt(Math.max(1, sloc) / maxSloc);
  return Math.round(14 + normalized * 34);
}

function formatScatterTooltip(params: unknown): string {
  const item = params as { name?: string; value?: [number, number, number] };
  const val = item.value ?? [0, 0, 0];
  return `${item.name ?? ''}<br/>SQALE TDR: ${val[0].toFixed(2)}%<br/>ECHS: ${val[1].toFixed(2)}<br/>SLOC: ${val[2].toLocaleString()}`;
}

function tierScatterPoints(repos: RepoSnapshotView[], tier: HealthTier) {
  return repos
    .filter((r) => r.health_tier === tier)
    .map((r) => ({
      name: `${r.project_id}/${r.repo_slot}`,
      value: [r.sqale_tdr_pct, r.echs_score, r.total_sloc],
    }));
}

function buildScatterSeries(
  repos: RepoSnapshotView[],
  maxSloc: number,
): echarts.SeriesOption[] {
  const symbolSize = (val: number[]) => computeBubbleSize(val[2] ?? 1, maxSloc);
  return [
    {
      name: 'Healthy',
      type: 'scatter',
      itemStyle: { color: '#059669' },
      symbolSize,
      data: tierScatterPoints(repos, 'healthy'),
      markLine: SCATTER_THRESHOLD_MARKLINE,
    },
    {
      name: 'Watch',
      type: 'scatter',
      itemStyle: { color: '#d97706' },
      symbolSize,
      data: tierScatterPoints(repos, 'watch'),
    },
    {
      name: 'At Risk',
      type: 'scatter',
      itemStyle: { color: '#dc2626' },
      symbolSize,
      data: tierScatterPoints(repos, 'at_risk'),
    },
  ];
}

function buildPriorityScatterOptions(repos: RepoSnapshotView[]): echarts.EChartsOption {
  const maxSloc = Math.max(1, ...repos.map((r) => r.total_sloc));
  return {
    tooltip: { trigger: 'item', formatter: formatScatterTooltip },
    legend: { bottom: 0 },
    grid: { left: 56, right: 28, top: 24, bottom: 52 },
    xAxis: {
      type: 'value',
      name: 'SQALE TDR %',
      nameLocation: 'middle',
      nameGap: 28,
      min: 0,
    },
    yAxis: { type: 'value', name: 'ECHS Score', min: 1, max: 10 },
    series: buildScatterSeries(repos, maxSloc),
  };
}

@Component({
  selector: 'ch-my-repos-view',
  standalone: true,
  imports: [DecimalPipe, RouterLink, EChartComponent],
  template: `
    <div class="page-header">
      <div>
        <h1>My Repos &amp; Priority Matrix</h1>
        @if (myRepos(); as data) {
          <p class="page-subtitle">
            Active contributor repositories for <strong>{{ data.user_id }}</strong>
          </p>
        }
      </div>
      <button
        type="button"
        class="btn btn-primary"
        [disabled]="loading()"
        (click)="load(true)"
      >
        {{ loading() ? 'Refreshing...' : 'Refresh' }}
      </button>
    </div>

    @if (unauthenticated()) {
      <section class="card" aria-label="Authentication required">
        <div class="alert alert-info" role="status">
          <strong>Sign-in required:</strong> Your session is not authenticated (HTTP 401). Sign in
          through your organization's identity proxy to view repositories linked to your contributor
          profile, or browse the <a routerLink="/portfolio">Portfolio</a> view.
        </div>
      </section>
    } @else if (error(); as err) {
      <div class="alert alert-error" role="alert">{{ err }}</div>
    } @else if (loading() && !myRepos()) {
      <div class="card loading-state" role="status">Loading your repositories...</div>
    } @else if (myRepos(); as data) {
      <section class="card" aria-label="Priority Matrix Scatterplot">
        <div class="card-header">
          <h2>Priority Matrix (SQALE TDR % vs. ECHS Score, Bubble = SLOC)</h2>
        </div>

        @if (data.repos.length === 0) {
          <div class="empty-state">
            No repositories matched contributor <code>{{ data.user_id }}</code> in the current
            window.
          </div>
        } @else {
          <ch-echart
            [options]="scatterOptions()"
            [height]="360"
            ariaLabel="Priority matrix scatterplot plotting SQALE Tech Debt Ratio against ECHS Score with bubble size representing SLOC"
          />
        }
      </section>

      <section class="card" aria-label="My Repositories Table">
        <div class="card-header">
          <h2>My Repositories ({{ data.repos.length }})</h2>
        </div>

        @if (data.repos.length === 0) {
          <div class="empty-state">No personal repositories to display.</div>
        } @else {
          <div class="table-scroll">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Repository</th>
                  <th scope="col">Health Tier</th>
                  <th scope="col">Handoff</th>
                  <th scope="col" class="num">ECHS</th>
                  <th scope="col" class="num">SQALE TDR %</th>
                  <th scope="col" class="num">SLOC</th>
                  <th scope="col">Snapshot</th>
                </tr>
              </thead>
              <tbody>
                @for (repo of data.repos; track repo.project_id + ':' + repo.repo_slot) {
                  <tr>
                    <td>
                      <a [routerLink]="['/repos', repo.project_id, repo.repo_slot]">
                        {{ repo.project_id }} / {{ repo.repo_slot }}
                      </a>
                    </td>
                    <td>
                      <span [class]="tierBadgeClass(repo.health_tier)">
                        {{ tierLabel(repo.health_tier) }}
                      </span>
                    </td>
                    <td>
                      @if (repo.handoff_override) {
                        <span class="badge badge-watch">Override</span>
                      } @else if (repo.handoff_ready) {
                        <span class="badge badge-healthy">Ready</span>
                      } @else {
                        <span class="badge badge-at-risk">Blocked</span>
                      }
                    </td>
                    <td class="num">{{ repo.echs_score | number: '1.2-2' }}</td>
                    <td class="num">{{ repo.sqale_tdr_pct | number: '1.2-2' }}%</td>
                    <td class="num">{{ repo.total_sloc | number }}</td>
                    <td>{{ repo.snapshot_date }}</td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        }
      </section>
    }
  `,
})
export class MyReposViewComponent implements OnInit {
  private readonly api = inject(CodeHealthApiService);

  protected readonly myRepos = signal<MyReposResponse | null>(null);
  protected readonly loading = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly unauthenticated = signal(false);

  protected readonly scatterOptions = computed<echarts.EChartsOption>(() =>
    buildPriorityScatterOptions(this.myRepos()?.repos ?? []),
  );

  ngOnInit(): void {
    void this.load(false);
  }

  async load(refresh: boolean): Promise<void> {
    this.loading.set(true);
    this.error.set(null);
    this.unauthenticated.set(false);
    try {
      this.myRepos.set(await this.api.getMyRepos(refresh));
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        this.unauthenticated.set(true);
        this.myRepos.set(null);
      } else {
        this.error.set(err instanceof Error ? err.message : 'Failed to load your repositories.');
      }
    } finally {
      this.loading.set(false);
    }
  }

  protected tierBadgeClass(tier: HealthTier): string {
    switch (tier) {
      case 'healthy':
        return 'badge badge-healthy';
      case 'watch':
        return 'badge badge-watch';
      case 'at_risk':
        return 'badge badge-at-risk';
    }
  }

  protected tierLabel(tier: HealthTier): string {
    switch (tier) {
      case 'healthy':
        return 'Healthy';
      case 'watch':
        return 'Watch';
      case 'at_risk':
        return 'At Risk';
    }
  }
}
