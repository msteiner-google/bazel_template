import { Routes } from '@angular/router';
import { MetricsGuideViewComponent } from './views/metrics-guide-view.component';
import { MyReposViewComponent } from './views/my-repos-view.component';
import { PortfolioViewComponent } from './views/portfolio-view.component';
import { RepoExplorerViewComponent } from './views/repo-explorer-view.component';

export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'portfolio' },
  { path: 'portfolio', component: PortfolioViewComponent, title: 'Portfolio - CodeHealth' },
  { path: 'repos', component: RepoExplorerViewComponent, title: 'Repo Explorer - CodeHealth' },
  {
    path: 'repos/:projectId/:repoSlot',
    component: RepoExplorerViewComponent,
    title: 'Repo Explorer - CodeHealth',
  },
  { path: 'my-repos', component: MyReposViewComponent, title: 'My Repos - CodeHealth' },
  { path: 'metrics', component: MetricsGuideViewComponent, title: 'Metrics Guide - CodeHealth' },
  { path: '**', redirectTo: 'portfolio' },
];
