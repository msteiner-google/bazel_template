import { Injectable, signal } from '@angular/core';
import {
  BACKEND_PRESETS,
  BackendPreset,
  fetchGreeting,
  fetchHealth,
  GreetingResponse,
  HealthResponse,
  normalizeBaseUrl,
} from '@polyglot/api-client';

@Injectable({ providedIn: 'root' })
export class BackendService {
  readonly presets: readonly BackendPreset[] = BACKEND_PRESETS;
  readonly backendUrl = signal<string>(this.resolveInitialBackendUrl());
  readonly health = signal<HealthResponse | null>(null);
  readonly healthError = signal<string | null>(null);
  readonly greeting = signal<GreetingResponse | null>(null);
  readonly greetError = signal<string | null>(null);
  readonly loading = signal<boolean>(false);

  private resolveInitialBackendUrl(): string {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      const fromQuery = params.get('backend');
      if (fromQuery) {
        return normalizeBaseUrl(fromQuery);
      }
    }
    return BACKEND_PRESETS[0].url;
  }

  setBackendUrl(url: string): void {
    this.backendUrl.set(normalizeBaseUrl(url));
    this.health.set(null);
    this.healthError.set(null);
    this.greeting.set(null);
    this.greetError.set(null);
  }

  async checkHealth(): Promise<void> {
    this.healthError.set(null);
    try {
      const result = await fetchHealth(this.backendUrl());
      this.health.set(result);
    } catch (err) {
      this.health.set(null);
      this.healthError.set(err instanceof Error ? err.message : String(err));
    }
  }

  async sendGreeting(name: string, method: 'GET' | 'POST'): Promise<void> {
    this.loading.set(true);
    this.greetError.set(null);
    try {
      const result = await fetchGreeting(this.backendUrl(), name, method);
      this.greeting.set(result);
    } catch (err) {
      this.greeting.set(null);
      this.greetError.set(err instanceof Error ? err.message : String(err));
    } finally {
      this.loading.set(false);
    }
  }
}
