import { DecimalPipe } from '@angular/common';
import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import type {
  HealthTier,
  PortfolioResponse,
  WeeklyPortfolioPoint,
} from '@polyglot/codehealth-api-client';
import type * as echarts from 'echarts';
import { EChartComponent } from '../components/echart.component';
import { CodeHealthApiService } from '../services/codehealth-api.service';

function formatTrendPointValue(count: number, total: number, isPct: boolean): number {
  if (!isPct) {
    return count;
  }
  return total > 0 ? Math.round((count / total) * 1000) / 10 : 0;
}

function buildWeeklyTierSeries(
  points: WeeklyPortfolioPoint[],
  isPct: boolean,
): echarts.SeriesOption[] {
  const tiers: Array<{
    name: string;
    color: string;
    pick: (p: WeeklyPortfolioPoint) => number;
  }> = [
    { name: 'Healthy', color: '#059669', pick: (p) => p.healthy_repos },
    { name: 'Watch', color: '#d97706', pick: (p) => p.watch_repos },
    { name: 'At Risk', color: '#dc2626', pick: (p) => p.at_risk_repos },
  ];
  return tiers.map((tier) => ({
    name: tier.name,
    type: 'bar',
    stack: 'tiers',
    itemStyle: { color: tier.color },
    data: points.map((p) => formatTrendPointValue(tier.pick(p), p.total_repos, isPct)),
  }));
}

function buildWeeklyTrendOptions(
  points: WeeklyPortfolioPoint[],
  isPct: boolean,
): echarts.EChartsOption {
  return {
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    legend: { bottom: 0 },
    grid: { left: 52, right: 20, top: 20, bottom: 48 },
    xAxis: { type: 'category', data: points.map((p) => p.week_start) },
    yAxis: {
      type: 'value',
      name: isPct ? '% of Repos' : 'Repos',
      max: isPct ? 100 : undefined,
    },
    series: buildWeeklyTierSeries(points, isPct),
  };
}

@Component({
  selector: 'ch-portfolio-view',
  standalone: true,
  imports: [DecimalPipe, RouterLink, EChartComponent],
  template: `
    <div class="page-header">
      <div>
        <h1>Portfolio &amp; Handoff Readiness</h1>
        @if (portfolio(); as data) {
          <p class="page-subtitle">Last updated: {{ data.generated_at }}</p>
        }
      </div>
      <button
        type="button"
        class="btn btn-primary"
        [disabled]="loading()"
        (click)="load(true)"
        aria-label="Refresh portfolio data"
      >
        {{ loading() ? 'Refreshing...' : 'Refresh' }}
      </button>
    </div>

    @if (error(); as err) {
      <div class="alert alert-error" role="alert">{{ err }}</div>
    }

    @if (loading() && !portfolio()) {
      <div class="card loading-state" role="status">Loading portfolio snapshots...</div>
    } @else if (portfolio(); as data) {
      <section class="kpi-grid" aria-label="Portfolio key performance indicators">
        <div class="kpi-card">
          <div class="kpi-label">Total Repositories</div>
          <div class="kpi-value">{{ data.total_repos }}</div>
          <div class="kpi-meta">Tracked in portfolio</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Handoff Ready</div>
          <div class="kpi-value">
            {{ data.handoff_ready_repos }} / {{ data.total_repos }}
          </div>
          <div class="kpi-meta">{{ handoffReadyPct() | number: '1.0-1' }}% passing gate</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Average ECHS</div>
          <div class="kpi-value">{{ data.avg_echs | number: '1.2-2' }}</div>
          <div class="kpi-meta">Scale 1.0 to 10.0 (target &ge; 6.5)</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Avg AI-Friendliness</div>
          <div class="kpi-value">{{ data.avg_ai_friendliness | number: '1.2-2' }}</div>
          <div class="kpi-meta">Scale 1.0 to 10.0</div>
        </div>
      </section>

      <section class="card" aria-label="Weekly Health Tier Trend">
        <div class="card-header">
          <h2>Weekly Health Tier Trend</h2>
          <div class="btn-group" role="group" aria-label="Trend display mode">
            <button
              type="button"
              class="btn"
              [attr.aria-pressed]="trendMode() === 'count'"
              (click)="trendMode.set('count')"
            >
              Repos
            </button>
            <button
              type="button"
              class="btn"
              [attr.aria-pressed]="trendMode() === 'pct'"
              (click)="trendMode.set('pct')"
            >
              %
            </button>
          </div>
        </div>

        @if (data.weekly_trends.length === 0) {
          <div class="empty-state">No weekly trend history available yet.</div>
        } @else {
          <ch-echart
            [options]="weeklyTrendOptions()"
            [height]="320"
            [ariaLabel]="
              trendMode() === 'count'
                ? 'Weekly health tier trend by repository count'
                : 'Weekly health tier trend by percentage'
            "
          />
        }
      </section>

      <section class="card" aria-label="Repository Portfolio Table">
        <div class="card-header">
          <h2>Repositories ({{ data.repos.length }})</h2>
        </div>

        @if (data.repos.length === 0) {
          <div class="empty-state">No repositories have published CodeHealth snapshots yet.</div>
        } @else {
          <div class="table-scroll">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Repository</th>
                  <th scope="col">Health Tier</th>
                  <th scope="col">Handoff Gate</th>
                  <th scope="col" class="num">ECHS</th>
                  <th scope="col" class="num">AI-Friendliness</th>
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
                    <td class="num">{{ repo.ai_friendliness_score | number: '1.2-2' }}</td>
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
export class PortfolioViewComponent implements OnInit {
  private readonly api = inject(CodeHealthApiService);

  protected readonly portfolio = signal<PortfolioResponse | null>(null);
  protected readonly loading = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly trendMode = signal<'count' | 'pct'>('count');

  protected readonly handoffReadyPct = computed(() => {
    const data = this.portfolio();
    if (!data || data.total_repos === 0) {
      return 0;
    }
    return (data.handoff_ready_repos / data.total_repos) * 100;
  });

  protected readonly weeklyTrendOptions = computed<echarts.EChartsOption>(() =>
    buildWeeklyTrendOptions(
      this.portfolio()?.weekly_trends ?? [],
      this.trendMode() === 'pct',
    ),
  );

  ngOnInit(): void {
    void this.load(false);
  }

  async load(refresh: boolean): Promise<void> {
    this.loading.set(true);
    this.error.set(null);
    try {
      this.portfolio.set(await this.api.getPortfolio(refresh));
    } catch (err) {
      this.error.set(err instanceof Error ? err.message : 'Failed to load portfolio.');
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
