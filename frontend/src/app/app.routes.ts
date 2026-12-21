import { Routes } from '@angular/router';
import { Overview } from './features/overview/overview';

export const routes: Routes = [
  { path: '', pathMatch: 'full', component: Overview, title: 'Overview · DevMonitor' },
  {
    path: 'history',
    loadComponent: () => import('./features/history/history').then((page) => page.History),
    title: 'Check history · DevMonitor',
  },
  { path: '**', redirectTo: '' },
];
