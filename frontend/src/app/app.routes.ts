import { Routes } from '@angular/router';
import { guestsOnly, requireSession } from './core/auth/auth.guard';
import { Dashboard } from './features/dashboard';
import { Overview } from './features/overview/overview';

const authPage = () => import('./features/auth/auth-page').then((page) => page.AuthPage);

export const routes: Routes = [
  {
    path: 'login',
    title: 'Sign in · DevMonitor',
    canActivate: [guestsOnly],
    loadComponent: authPage,
  },
  {
    path: 'register',
    title: 'Create account · DevMonitor',
    canActivate: [guestsOnly],
    loadComponent: authPage,
    data: { register: true },
  },
  {
    path: '',
    component: Dashboard,
    canActivateChild: [requireSession],
    children: [
      { path: '', pathMatch: 'full', component: Overview, title: 'Overview · DevMonitor' },
      {
        path: 'history',
        loadComponent: () => import('./features/history/history').then((page) => page.History),
        title: 'Check history · DevMonitor',
      },
    ],
  },
  { path: '**', redirectTo: '' },
];
