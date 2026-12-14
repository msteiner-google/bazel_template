import { Component, Input } from '@angular/core';
import {
  evaluateHandoffGate,
  type HandoffGateResult,
  type RepoSnapshotView,
} from '@polyglot/codehealth-api-client';

@Component({
  selector: 'ch-handoff-gate',
  standalone: true,
  styles: [
    `
      .gate-header {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 0.75rem;
        margin-bottom: 1rem;
      }

      .gate-header h2 {
        margin: 0;
        font-size: 1.1rem;
      }

      .checks-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
        gap: 0.75rem;
        list-style: none;
        margin: 0;
        padding: 0;
      }

      .check-item {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 0.75rem;
        padding: 0.75rem 0.9rem;
        border-radius: 6px;
        border: 1px solid var(--border-subtle);
        background: var(--bg-page);
      }

      .check-label {
        font-weight: 600;
        font-size: 0.88rem;
        color: var(--text-primary);
      }

      .check-detail {
        font-size: 0.82rem;
        color: var(--text-muted);
        margin-top: 0.15rem;
      }
    `,
  ],
  template: `
    @if (gate; as result) {
      <section class="card" aria-label="Handoff Readiness Gate">
        <div class="gate-header">
          <h2>Handoff Readiness Gate (6 Checks)</h2>
          @if (result.overridden) {
            <span class="badge badge-watch">Ready (Manual Override)</span>
          } @else if (result.ready) {
            <span class="badge badge-healthy">Handoff Ready</span>
          } @else {
            <span class="badge badge-at-risk">Not Handoff Ready</span>
          }
        </div>

        @if (result.overridden) {
          <div class="alert alert-warn" role="status">
            <strong>Handoff Override Active:</strong>
            {{ result.rationale || 'No rationale recorded.' }}
          </div>
        }

        <ul class="checks-grid">
          @for (check of result.checks; track check.id) {
            <li class="check-item">
              <div>
                <div class="check-label">{{ check.label }}</div>
                <div class="check-detail">Observed: {{ check.detail }}</div>
              </div>
              @if (check.passed) {
                <span class="badge badge-healthy" aria-label="Passed">PASS</span>
              } @else {
                <span class="badge badge-at-risk" aria-label="Failed">FAIL</span>
              }
            </li>
          }
        </ul>
      </section>
    }
  `,
})
export class HandoffGateComponent {
  @Input({ required: true }) set snapshot(value: RepoSnapshotView | null) {
    this.gate = value ? evaluateHandoffGate(value) : null;
  }

  protected gate: HandoffGateResult | null = null;
}
