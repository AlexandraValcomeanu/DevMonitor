import { inject } from '@angular/core';
import { type CanActivateFn, Router } from '@angular/router';
import { AuthService } from './auth.service';

export const requireSession: CanActivateFn = async () => {
  const auth = inject(AuthService);
  const router = inject(Router);
  if (auth.validAccessToken()) return true;
  try {
    await auth.refresh();
    return true;
  } catch {
    return router.parseUrl('/login');
  }
};

export const guestsOnly: CanActivateFn = () => {
  const auth = inject(AuthService);
  return auth.currentUser() ? inject(Router).parseUrl('/') : true;
};
