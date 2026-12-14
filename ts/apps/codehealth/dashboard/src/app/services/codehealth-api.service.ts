import { Injectable } from '@angular/core';
import {
  CodeHealthApiClient,
  type DailySnapshotsResponse,
  type MeResponse,
  type MyReposResponse,
  type PortfolioResponse,
} from '@polyglot/codehealth-api-client';

@Injectable({ providedIn: 'root' })
export class CodeHealthApiService {
  private readonly client = new CodeHealthApiClient();

  getMe(): Promise<MeResponse> {
    return this.client.getMe();
  }

  getPortfolio(refresh = false): Promise<PortfolioResponse> {
    return this.client.getPortfolio(refresh);
  }

  getDaily(
    projectId: string,
    repoSlot: string,
    refresh = false,
  ): Promise<DailySnapshotsResponse> {
    return this.client.getDaily(projectId, repoSlot, refresh);
  }

  getMyRepos(refresh = false): Promise<MyReposResponse> {
    return this.client.getMyRepos(refresh);
  }
}
