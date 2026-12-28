import { inject } from '@angular/core';
import { type CanActivateFn, Router } from '@angular/router';
import { AuthService } from './auth.service';

export const requireSession: CanActivateFn = async () => {
  const router = inject(Router);
  return (await inject(AuthService).ensureSession()) || router.parseUrl('/login');
};

export const guestsOnly: CanActivateFn = async () => {
  const router = inject(Router);
  return (await inject(AuthService).ensureSession()) ? router.parseUrl('/') : true;
};
