import { HttpErrorResponse, type HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { catchError, from, switchMap, throwError } from 'rxjs';
import { AuthService } from './auth.service';

function protectedPath(url: string): boolean {
  const path = url.split(/[?#]/, 1)[0];
  if (path === '/actuator/info' || path === '/api/v1/auth/me') return true;
  return path.startsWith('/api/v1/') && !path.startsWith('/api/v1/auth/');
}

export const authInterceptor: HttpInterceptorFn = (request, next) => {
  // The initial /me request carries its own token. Never intercept the refresh flow.
  if (!protectedPath(request.url) || request.headers.has('Authorization')) return next(request);

  const auth = inject(AuthService);
  const user = auth.currentUser();
  if (!user) return next(request);
  const router = inject(Router);

  function redirectIfSignedOut() {
    if (!auth.currentUser()) void router.navigateByUrl('/login', { replaceUrl: true });
  }

  async function renew(): Promise<string> {
    try {
      await auth.refresh();
      const token = auth.validAccessToken();
      if (!token || auth.currentUser()?.id !== user?.id) throw new Error('Session changed.');
      return token;
    } catch (error) {
      redirectIfSignedOut();
      throw error;
    }
  }

  function send(token: string) {
    return next(request.clone({ setHeaders: { Authorization: 'Bearer ' + token } }));
  }

  function sendOnce(token: string) {
    return send(token).pipe(
      catchError((error) => {
        if (error instanceof HttpErrorResponse && error.status === 401) {
          auth.discardToken(token);
          redirectIfSignedOut();
        }
        return throwError(() => error);
      }),
    );
  }

  const original = auth.validAccessToken();
  if (!original) return from(renew()).pipe(switchMap(sendOnce));

  return send(original).pipe(
    catchError((error) => {
      // Never replay mutations or refresh a forbidden (403) request.
      if (
        !(error instanceof HttpErrorResponse) ||
        error.status !== 401 ||
        !['GET', 'HEAD'].includes(request.method) ||
        auth.currentUser()?.id !== user.id
      ) {
        return throwError(() => error);
      }
      const latest = auth.validAccessToken();
      // A concurrent request may have already rotated this token.
      if (latest && latest !== original) return sendOnce(latest);
      return from(renew()).pipe(switchMap(sendOnce));
    }),
  );
};
