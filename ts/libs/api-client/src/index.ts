export interface HealthResponse {
  status: string;
  backend: string;
  language: string;
}

export interface GreetingResponse {
  message: string;
  backend: string;
  source: string;
  name_length: number;
}

export interface BackendPreset {
  id: string;
  label: string;
  url: string;
}

export const BACKEND_PRESETS: readonly BackendPreset[] = [
  {
    id: 'axum',
    label: 'Axum (Rust)',
    url: 'http://localhost:3001',
  },
  {
    id: 'fastapi',
    label: 'FastAPI (Python)',
    url: 'http://localhost:8001',
  },
];

export function normalizeBaseUrl(rawUrl: string): string {
  return rawUrl.trim().replace(/\/+$/, '');
}

export function buildHealthUrl(baseUrl: string): string {
  return `${normalizeBaseUrl(baseUrl)}/api/health`;
}

export function buildGreetUrl(baseUrl: string, name?: string): string {
  const base = `${normalizeBaseUrl(baseUrl)}/api/greet`;
  if (name === undefined) {
    return base;
  }
  const params = new URLSearchParams({ name });
  return `${base}?${params.toString()}`;
}

export async function fetchHealth(
  baseUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<HealthResponse> {
  const response = await fetchImpl(buildHealthUrl(baseUrl));
  if (!response.ok) {
    throw new Error(`Health check failed (${response.status} ${response.statusText})`);
  }
  return (await response.json()) as HealthResponse;
}

export async function fetchGreeting(
  baseUrl: string,
  name: string,
  method: 'GET' | 'POST' = 'GET',
  fetchImpl: typeof fetch = fetch,
): Promise<GreetingResponse> {
  const response =
    method === 'POST'
      ? await fetchImpl(buildGreetUrl(baseUrl), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name }),
        })
      : await fetchImpl(buildGreetUrl(baseUrl, name));

  if (!response.ok) {
    throw new Error(`Greet request failed (${response.status} ${response.statusText})`);
  }
  return (await response.json()) as GreetingResponse;
}
