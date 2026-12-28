import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { vi } from 'vitest';
import { authInterceptor } from './auth.interceptor';
import { AuthService } from './auth.service';

describe('Authenticated HTTP requests', () => {
  const api = '/api/v1/system/status';
  const base = '/api/v1/auth/';
  const profile = {
    id: 8,
    role: 'DEVELOPER',
    email: 'alex@example.com',
    fullName: 'Alex',
    createdAt: '2026-01-10T12:00:00Z',
  };
  const navigate = vi.fn();
  const rejected = { status: 401, statusText: 'Unauthorized' };
  let client: HttpClient;
  let http: HttpTestingController;
  let auth: AuthService;

  beforeEach(() => {
    navigate.mockClear();
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
        { provide: Router, useValue: { navigateByUrl: navigate } },
      ],
    });
    client = TestBed.inject(HttpClient);
    http = TestBed.inject(HttpTestingController);
    auth = TestBed.inject(AuthService);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    http.verify();
  });

  function expectExchange(action = 'refresh') {
    const csrf = http.expectOne(base + 'csrf');
    expect(csrf.request.headers.has('Authorization')).toBe(false);
    csrf.flush(null, { status: 204, statusText: 'No Content' });
    const exchange = http.expectOne(base + action);
    expect(exchange.request.headers.has('Authorization')).toBe(false);
    return exchange;
  }

  function issueToken(accessToken: string, action = 'refresh') {
    expectExchange(action).flush({ accessToken, tokenType: 'Bearer', expiresIn: 900 });
    const me = http.expectOne(base + 'me');
    expect(me.request.headers.get('Authorization')).toBe('Bearer ' + accessToken);
    me.flush(profile);
  }

  async function login() {
    const pending = auth.login({ email: profile.email, password: 'just-a-test' });
    issueToken('first', 'login');
    await pending;
  }

  function get(path = api) {
    return firstValueFrom(client.get(path));
  }

  function pendingRead(token: string) {
    const req = http.expectOne(api);
    expect(req.request.headers.get('Authorization')).toBe('Bearer ' + token);
    return req;
  }

  it('restores a session only once and reuses a valid access token', async () => {
    const pending = auth.ensureSession();
    issueToken('restored');
    expect(await pending).toBe(true);
    expect(await auth.ensureSession()).toBe(true);
    const result = get();
    pendingRead('restored').flush({ ok: true });
    expect(await result).toEqual({ ok: true });
  });

  it('does not loop on a missing refresh cookie', async () => {
    const pending = auth.ensureSession();
    expectExchange().flush(null, rejected);
    expect(await pending).toBe(false);
    expect(await auth.ensureSession()).toBe(false);
    expect(navigate).not.toHaveBeenCalled();
  });

  it('never sends the JWT to public or external endpoints', async () => {
    await login();
    for (const path of [
      '/actuator/health',
      base + 'login',
      base + 'register',
      base + 'refresh',
      base + 'logout',
      'https://example.com/api/v1/items',
      '//example.com/api/v1/items',
    ]) {
      const result = get(path);
      const req = http.expectOne(path);
      expect(req.request.headers.has('Authorization')).toBe(false);
      req.flush({});
      await result;
    }
  });

  it('does not replace caller-supplied authorization', async () => {
    await login();
    const result = firstValueFrom(
      client.get(api, { headers: { Authorization: 'Bearer supplied' } }),
    );
    pendingRead('supplied').flush({});
    await result;
  });

  it('rotates an expired token before sending the request', async () => {
    const now = Date.now();
    const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
    await login();
    expect(auth.refreshAt()).toBe(now + 840_000);
    clock.mockReturnValue(now + 901_000);
    const result = get();
    http.expectNone(api);
    issueToken('renewed');
    await vi.waitFor(() => pendingRead('renewed').flush({ ok: true }));
    expect(await result).toEqual({ ok: true });
  });

  it('shares one rotation across simultaneous 401 responses', async () => {
    await login();
    const results = Promise.all([get(), get()]);
    const original = http.match(api);
    expect(original).toHaveLength(2);
    for (const req of original) req.flush(null, rejected);
    issueToken('renewed');
    await vi.waitFor(() => expect(auth.validAccessToken()).toBe('renewed'));
    const retried = http.match(api);
    expect(retried).toHaveLength(2);
    for (const req of retried) {
      expect(req.request.headers.get('Authorization')).toBe('Bearer renewed');
      req.flush({});
    }
    await results;
  });

  it('stops after the second 401 and redirects to login', async () => {
    await login();
    const result = get();
    pendingRead('first').flush(null, rejected);
    issueToken('renewed');
    const assertion = expect(result).rejects.toMatchObject({ status: 401 });
    await vi.waitFor(() => pendingRead('renewed').flush(null, rejected));
    await assertion;
    expect(auth.currentUser()).toBeNull();
    expect(navigate).toHaveBeenCalledWith('/login', { replaceUrl: true });
  });

  it('signs out locally when a refresh is rejected', async () => {
    await login();
    const result = get();
    pendingRead('first').flush(null, rejected);
    expectExchange().flush(null, rejected);
    await expect(result).rejects.toMatchObject({ status: 401 });
    expect(auth.currentUser()).toBeNull();
    expect(navigate).toHaveBeenCalledOnce();
  });

  it('preserves the session on 403', async () => {
    await login();
    const result = get();
    pendingRead('first').flush(null, { status: 403, statusText: 'Forbidden' });
    await expect(result).rejects.toMatchObject({ status: 403 });
    expect(auth.currentUser()).toEqual(profile);
    expect(navigate).not.toHaveBeenCalled();
  });

  it('does not replay a failed POST', async () => {
    await login();
    const result = firstValueFrom(client.post('/api/v1/items', {}));
    const post = http.expectOne('/api/v1/items');
    expect(post.request.headers.get('Authorization')).toBe('Bearer first');
    post.flush(null, rejected);
    await expect(result).rejects.toMatchObject({ status: 401 });
    http.expectNone('/api/v1/items');
  });

  it('does not revive a session for a late 401 after logout', async () => {
    await login();
    const result = get();
    const original = pendingRead('first');
    const logout = auth.logout();
    expectExchange('logout').flush(null, { status: 204, statusText: 'No Content' });
    await logout;
    original.flush(null, rejected);
    await expect(result).rejects.toMatchObject({ status: 401 });
    expect(await auth.ensureSession()).toBe(false);
  });
});
