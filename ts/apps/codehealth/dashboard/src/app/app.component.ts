import { Component, OnInit, inject, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import type { MeResponse } from '@polyglot/codehealth-api-client';
import { CodeHealthApiService } from './services/codehealth-api.service';

@Component({
  selector: 'ch-root',
  standalone: true,
  imports: [RouterLink, RouterLinkActive, RouterOutlet],
  styles: [
    `
      .app-shell {
        min-height: 100vh;
        display: flex;
        flex-direction: column;
      }

      .top-bar {
        background: #0f172a;
        color: #f8fafc;
        border-bottom: 1px solid #1e293b;
      }

      .top-bar-inner {
        max-width: 1280px;
        margin: 0 auto;
        padding: 0 1.25rem;
        min-height: 58px;
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 1rem;
      }

      .brand {
        font-size: 1.05rem;
        font-weight: 700;
        color: #ffffff;
        text-decoration: none;
        letter-spacing: -0.01em;
      }

      .nav-links {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.35rem;
        list-style: none;
        margin: 0;
        padding: 0;
      }

      .nav-links a {
        display: inline-block;
        padding: 0.45rem 0.75rem;
        border-radius: 6px;
        color: #e2e8f0;
        text-decoration: none;
        font-size: 0.9rem;
        font-weight: 500;
      }

      .nav-links a:hover {
        background: #1e293b;
        color: #ffffff;
      }

      .nav-links a.active {
        background: #1d4ed8;
        color: #ffffff;
        font-weight: 600;
      }

      .user-pill {
        font-size: 0.82rem;
        color: #e2e8f0;
        background: #1e293b;
        border: 1px solid #334155;
        padding: 0.3rem 0.65rem;
        border-radius: 999px;
      }

      .main-container {
        width: 100%;
        max-width: 1280px;
        margin: 0 auto;
        padding: 1.5rem 1.25rem 3rem;
        flex: 1;
      }
    `,
  ],
  template: `
    <div class="app-shell">
      <a class="skip-link" href="#main-content">Skip to main content</a>
      <header class="top-bar">
        <div class="top-bar-inner">
          <a class="brand" routerLink="/portfolio">CodeHealth Dashboard</a>
          <nav aria-label="Primary navigation">
            <ul class="nav-links">
              <li>
                <a routerLink="/portfolio" routerLinkActive="active">Portfolio</a>
              </li>
              <li>
                <a routerLink="/repos" routerLinkActive="active">Repo Explorer</a>
              </li>
              <li>
                <a routerLink="/my-repos" routerLinkActive="active">My Repos</a>
              </li>
              <li>
                <a routerLink="/metrics" routerLinkActive="active">Metrics Guide</a>
              </li>
            </ul>
          </nav>
          <div class="user-pill" aria-live="polite">
            @if (me(); as auth) {
              @if (auth.authenticated && auth.user) {
                Signed in: {{ auth.user.user_id }} ({{ auth.user.provider }})
              } @else {
                Guest (unauthenticated)
              }
            } @else {
              Checking session...
            }
          </div>
        </div>
      </header>

      <main id="main-content" class="main-container" tabindex="-1">
        <router-outlet></router-outlet>
      </main>
    </div>
  `,
})
export class AppComponent implements OnInit {
  private readonly api = inject(CodeHealthApiService);
  protected readonly me = signal<MeResponse | null>(null);

  async ngOnInit(): Promise<void> {
    try {
      this.me.set(await this.api.getMe());
    } catch {
      this.me.set({ authenticated: false, user: null });
    }
  }
}
