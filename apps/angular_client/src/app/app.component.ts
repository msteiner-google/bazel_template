import { Component, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { JsonPipe } from '@angular/common';
import { BackendService } from './backend.service';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [FormsModule, JsonPipe],
  template: `
    <main class="container">
      <header>
        <h1>Bazel Polyglot Monorepo</h1>
        <p class="subtitle">
          Angular client connected to either the Rust (Axum) or Python (FastAPI) backend.
        </p>
      </header>

      <section class="card">
        <h2>1. Select Backend</h2>
        <div class="preset-row">
          @for (preset of backend.presets; track preset.id) {
            <button
              type="button"
              class="preset-btn"
              [class.active]="backend.backendUrl() === preset.url"
              (click)="selectPreset(preset.url)"
            >
              {{ preset.label }}
              <span class="url">{{ preset.url }}</span>
            </button>
          }
        </div>

        <div class="row">
          <input
            type="url"
            [ngModel]="customUrl()"
            (ngModelChange)="customUrl.set($event)"
            placeholder="http://localhost:3001"
            aria-label="Backend URL"
          />
          <button type="button" (click)="applyUrl()">Connect &amp; Check Health</button>
        </div>

        @if (backend.health(); as h) {
          <div class="status ok">
            Connected: <strong>{{ h.backend }}</strong> ({{ h.language }}) — status: {{ h.status }}
          </div>
        }
        @if (backend.healthError(); as err) {
          <div class="status err">
            Health check failed: {{ err }}
          </div>
        }
      </section>

      <section class="card">
        <h2>2. Call /api/greet</h2>
        <form (ngSubmit)="submit()" class="row">
          <input
            type="text"
            name="name"
            [ngModel]="name()"
            (ngModelChange)="name.set($event)"
            placeholder="Enter a name (e.g. Bazel)"
          />
          <select
            name="method"
            [ngModel]="method()"
            (ngModelChange)="method.set($event)"
          >
            <option value="GET">GET</option>
            <option value="POST">POST</option>
          </select>
          <button type="submit" [disabled]="backend.loading()">
            {{ backend.loading() ? 'Calling...' : 'Send Greeting' }}
          </button>
        </form>

        @if (backend.greeting(); as g) {
          <div class="result">
            <p class="message">{{ g.message }}</p>
            <dl class="meta">
              <div><dt>Backend</dt><dd>{{ g.backend }}</dd></div>
              <div><dt>Library Source</dt><dd><code>{{ g.source }}</code></dd></div>
              <div><dt>Name Length</dt><dd>{{ g.name_length }}</dd></div>
            </dl>
            <pre>{{ g | json }}</pre>
          </div>
        }
        @if (backend.greetError(); as err) {
          <div class="status err">
            Request failed: {{ err }}
          </div>
        }
      </section>
    </main>
  `,
  styles: `
    .container {
      max-width: 720px;
      margin: 0 auto;
      padding: 2rem 1.25rem;
      display: flex;
      flex-direction: column;
      gap: 1.5rem;
    }
    h1 {
      margin: 0 0 0.25rem;
      font-size: 1.85rem;
    }
    .subtitle {
      margin: 0;
      color: #94a3b8;
    }
    .card {
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 12px;
      padding: 1.25rem;
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }
    h2 {
      margin: 0;
      font-size: 1.1rem;
      color: #f8fafc;
    }
    .preset-row {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0.75rem;
    }
    .preset-btn {
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      gap: 0.2rem;
      padding: 0.75rem 1rem;
      border-radius: 8px;
      border: 1px solid #475569;
      background: #0f172a;
      color: #e2e8f0;
      cursor: pointer;
      font-weight: 600;
    }
    .preset-btn.active {
      border-color: #38bdf8;
      background: #0c4a6e;
    }
    .preset-btn .url {
      font-weight: 400;
      font-size: 0.8rem;
      color: #94a3b8;
    }
    .row {
      display: flex;
      gap: 0.5rem;
      flex-wrap: wrap;
    }
    input, select {
      background: #0f172a;
      border: 1px solid #475569;
      border-radius: 8px;
      color: #f8fafc;
      padding: 0.6rem 0.75rem;
      font-size: 0.95rem;
    }
    input {
      flex: 1 1 220px;
    }
    button[type="submit"], .row button {
      background: #0284c7;
      border: none;
      border-radius: 8px;
      color: #fff;
      font-weight: 600;
      padding: 0.6rem 1rem;
      cursor: pointer;
    }
    button:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
    .status {
      padding: 0.65rem 0.85rem;
      border-radius: 8px;
      font-size: 0.9rem;
    }
    .status.ok {
      background: #064e3b;
      color: #a7f3d0;
    }
    .status.err {
      background: #7f1d1d;
      color: #fecaca;
    }
    .result {
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 8px;
      padding: 1rem;
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    .message {
      margin: 0;
      font-size: 1.1rem;
      font-weight: 600;
      color: #38bdf8;
    }
    .meta {
      display: flex;
      gap: 1.5rem;
      margin: 0;
      flex-wrap: wrap;
    }
    .meta dt {
      font-size: 0.75rem;
      color: #94a3b8;
      text-transform: uppercase;
    }
    .meta dd {
      margin: 0.15rem 0 0;
      font-weight: 500;
    }
    pre {
      margin: 0;
      padding: 0.75rem;
      border-radius: 6px;
      background: #020617;
      color: #cbd5e1;
      font-size: 0.8rem;
      overflow-x: auto;
    }
  `,
})
export class AppComponent implements OnInit {
  readonly backend = inject(BackendService);
  readonly customUrl = signal(this.backend.backendUrl());
  readonly name = signal('Bazel');
  readonly method = signal<'GET' | 'POST'>('GET');

  ngOnInit(): void {
    void this.backend.checkHealth();
  }

  selectPreset(url: string): void {
    this.customUrl.set(url);
    this.backend.setBackendUrl(url);
    void this.backend.checkHealth();
  }

  applyUrl(): void {
    this.backend.setBackendUrl(this.customUrl());
    void this.backend.checkHealth();
  }

  submit(): void {
    void this.backend.sendGreeting(this.name(), this.method());
  }
}
