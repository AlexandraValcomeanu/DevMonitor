import { HttpClient } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { firstValueFrom, map, switchMap } from 'rxjs';
import { environment } from '../../../environments/environment';
import type { LoginRequest, LoginResponse, RegisterRequest, UserProfile } from './auth.models';

interface Session {
  readonly profile: UserProfile;
  readonly accessToken: string;
  readonly expiresAt: number;
  readonly refreshAt: number;
}

const AUTH_URL = '/api/v1/auth';

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly http = inject(HttpClient);
  // undefined = first visit, null = already checked or explicitly signed out.
  private readonly session = signal<Session | null | undefined>(undefined);
  private readonly timeout = environment.timeoutMs;
  private pendingSession?: Promise<UserProfile>;
  private pendingLogout?: Promise<void>;

  readonly currentUser = computed(() => this.session()?.profile ?? null);

  readonly refreshAt = computed(() => this.session()?.refreshAt ?? null);

  async ensureSession(): Promise<boolean> {
    if (this.session() === null) return false;
    if (this.validAccessToken()) return true;
    try {
      await this.refresh();
      return true;
    } catch {
      return false;
    }
  }

  discardToken(token: string): void {
    if (this.session()?.accessToken === token) this.session.set(null);
  }

  // Read the clock on every request. Time alone does not invalidate a computed signal.
  validAccessToken(): string | null {
    const session = this.session();
    return session && Date.now() < session.expiresAt ? session.accessToken : null;
  }

  register({ fullName, email, password }: RegisterRequest): Promise<UserProfile> {
    return firstValueFrom(this.post<UserProfile>('register', { fullName, email, password }));
  }

  login({ email, password }: LoginRequest): Promise<UserProfile> {
    if (this.pendingSession || this.pendingLogout) {
      return Promise.reject(new Error('A session change is already in progress.'));
    }
    return this.startSession('login', { email, password });
  }

  refresh(): Promise<UserProfile> {
    if (this.pendingLogout) {
      return Promise.reject(new Error('Sign-out is in progress.'));
    }
    // Refresh cookies rotate. Concurrent callers in this tab must share one request.
    return this.pendingSession ?? this.startSession('refresh', null);
  }

  logout(): Promise<void> {
    if (this.pendingLogout) return this.pendingLogout;
    this.session.set(null);
    this.pendingLogout = this.endSession().finally(() => {
      this.pendingLogout = undefined;
    });
    return this.pendingLogout;
  }

  private async endSession(): Promise<void> {
    // Let an in-flight rotation finish so logout revokes the newest cookie.
    if (this.pendingSession) {
      try {
        await this.pendingSession;
      } catch {
        // The server may have set a cookie even if fetching the profile failed.
      }
    }
    const revoke = () => firstValueFrom(this.post<void>('logout', null));
    await this.withSessionLock(revoke);
  }

  // Serialize cookie rotations across tabs when the Web Locks API is available.
  private async withSessionLock<T>(task: () => Promise<T>): Promise<T> {
    if (!navigator.locks) return task();
    return await navigator.locks.request('devmonitor-session', task);
  }

  private startSession(
    action: 'login' | 'refresh',
    body: LoginRequest | null,
  ): Promise<UserProfile> {
    const previousId = this.currentUser()?.id;
    const request = this.post<LoginResponse>(action, body).pipe(
      switchMap(({ accessToken, tokenType, expiresIn }) => {
        if (
          tokenType !== 'Bearer' ||
          !accessToken ||
          !Number.isFinite(expiresIn) ||
          expiresIn <= 0
        ) {
          throw new Error('Invalid authentication response.');
        }

        const expiresAt = Date.now() + expiresIn * 1000;
        const refreshAt = expiresAt - Math.min(60_000, expiresIn * 100);
        return this.http
          .get<UserProfile>(AUTH_URL + '/me', {
            headers: { Authorization: 'Bearer ' + accessToken },
            timeout: this.timeout,
            cache: 'no-store',
          })
          .pipe(map((profile) => ({ profile, accessToken, expiresAt, refreshAt })));
      }),
    );

    this.pendingSession = this.withSessionLock(() => firstValueFrom(request))
      .then((session) => {
        if (this.pendingLogout) throw new Error('Sign-out is in progress.');
        if (action === 'refresh' && previousId != null && previousId !== session.profile.id) {
          throw new Error('The active account changed in another tab.');
        }
        this.session.set(session);
        return session.profile;
      })
      .catch((error) => {
        this.session.set(null);
        throw error;
      })
      .finally(() => {
        this.pendingSession = undefined;
      });
    return this.pendingSession;
  }

  private post<T>(
    action: 'register' | 'login' | 'refresh' | 'logout',
    body: LoginRequest | RegisterRequest | null,
  ) {
    // Spring sets XSRF-TOKEN. Angular adds X-XSRF-TOKEN on the relative POST.
    return this.http
      .get<void>(AUTH_URL + '/csrf', {
        timeout: this.timeout,
        cache: 'no-store',
      })
      .pipe(
        switchMap(() =>
          this.http.post<T>(AUTH_URL + '/' + action, body, { timeout: this.timeout }),
        ),
      );
  }
}
