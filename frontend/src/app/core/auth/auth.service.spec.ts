import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { AuthService } from './auth.service';
import type { UserProfile } from './auth.models';

describe('AuthService', () => {
  const url = '/api/v1/auth';
  const credentials = { email: 'alex@example.com', password: 'Test-only-1234' };
  const profile: UserProfile = {
    id: 1,
    fullName: 'Alex Test',
    email: credentials.email,
    role: 'VIEWER',
    createdAt: '2026-12-01T10:00:00Z',
  };
  const token = { accessToken: 'test-token', tokenType: 'Bearer', expiresIn: 900 };
  let auth: AuthService;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    auth = TestBed.inject(AuthService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    document.cookie = 'XSRF-TOKEN=; Max-Age=0; Path=/';
    vi.restoreAllMocks();
    http.verify();
  });

  function expectPost(path: string) {
    const csrf = http.expectOne({ method: 'GET', url: url + '/csrf' });
    // The test HTTP backend does not write browser cookies.
    document.cookie = 'XSRF-TOKEN=test-csrf; Path=/';
    csrf.flush(null, { status: 204, statusText: 'No Content' });
    const post = http.expectOne({ method: 'POST', url: url + '/' + path });
    expect(post.request.headers.get('X-XSRF-TOKEN')).toBe('test-csrf');
    expect(post.request.headers.has('Authorization')).toBe(false);
    return post;
  }

  function expectProfile() {
    const me = http.expectOne({ method: 'GET', url: url + '/me' });
    expect(me.request.headers.get('Authorization')).toBe('Bearer ' + token.accessToken);
    return me;
  }

  async function signIn() {
    const result = auth.login(credentials);
    expectPost('login').flush(token);
    expectProfile().flush(profile);
    await result;
  }

  it('registers only the allowed fields and does not sign in', async () => {
    const form = {
      ...credentials,
      fullName: profile.fullName,
      role: 'ADMIN',
      confirmPassword: 'ignored',
    };
    const result = auth.register(form);
    const post = expectPost('register');
    expect(post.request.body).toEqual({ ...credentials, fullName: profile.fullName });
    post.flush(profile, { status: 201, statusText: 'Created' });
    expect(await result).toEqual(profile);
    expect(auth.currentUser()).toBeNull();
    expect(auth.validAccessToken()).toBeNull();
  });

  it('publishes the session only after /me succeeds', async () => {
    const result = auth.login(credentials);
    const login = expectPost('login');
    expect(login.request.body).toEqual(credentials);
    login.flush(token);
    expect(auth.currentUser()).toBeNull();
    expect(auth.validAccessToken()).toBeNull();
    expectProfile().flush(profile);
    expect(await result).toEqual(profile);
    expect(auth.currentUser()).toEqual(profile);
    expect(auth.validAccessToken()).toBe(token.accessToken);
  });

  it('does not send credentials when the CSRF request fails', async () => {
    const result = auth.login(credentials);
    http.expectOne(url + '/csrf').flush(null, { status: 503, statusText: 'Unavailable' });
    await expect(result).rejects.toMatchObject({ status: 503 });
    http.expectNone(url + '/login');
  });

  it('propagates invalid credentials without requesting the profile', async () => {
    const result = auth.login(credentials);
    expectPost('login').flush(null, { status: 401, statusText: 'Unauthorized' });
    await expect(result).rejects.toMatchObject({ status: 401 });
    http.expectNone(url + '/me');
    expect(auth.validAccessToken()).toBeNull();
  });

  it('discards the token if the profile cannot be loaded', async () => {
    const result = auth.login(credentials);
    expectPost('login').flush(token);
    expectProfile().flush(null, { status: 401, statusText: 'Unauthorized' });
    await expect(result).rejects.toMatchObject({ status: 401 });
    expect(auth.validAccessToken()).toBeNull();
  });

  it('stops returning expired access tokens', async () => {
    const now = Date.now();
    const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
    await signIn();
    clock.mockReturnValue(now + token.expiresIn * 1000);
    expect(auth.validAccessToken()).toBeNull();
  });

  it('shares one rotation and reloads the user role', async () => {
    await signIn();
    const first = auth.refresh();
    const second = auth.refresh();
    const refresh = expectPost('refresh');
    expect(refresh.request.body).toBeNull();
    refresh.flush(token);
    const updated = { ...profile, role: 'DEVELOPER' };
    expectProfile().flush(updated);
    expect(await Promise.all([first, second])).toEqual([updated, updated]);
    expect(auth.currentUser()?.role).toBe('DEVELOPER');
  });

  it('clears the session when rotation is rejected', async () => {
    await signIn();
    const result = auth.refresh();
    expectPost('refresh').flush(null, { status: 401, statusText: 'Unauthorized' });
    await expect(result).rejects.toMatchObject({ status: 401 });
    expect(auth.currentUser()).toBeNull();
    expect(auth.validAccessToken()).toBeNull();
  });

  it('clears local state even if the logout request fails', async () => {
    await signIn();
    const result = auth.logout();
    expect(auth.currentUser()).toBeNull();
    expectPost('logout').flush(null, { status: 503, statusText: 'Unavailable' });
    await expect(result).rejects.toMatchObject({ status: 503 });
    expect(auth.validAccessToken()).toBeNull();
  });

  it('does not restore a session if logout starts during a refresh', async () => {
    await signIn();
    const refresh = auth.refresh();
    const rotation = expectPost('refresh');
    const logout = auth.logout();
    rotation.flush(token);
    expectProfile().flush(profile);
    await expect(refresh).rejects.toThrow('Sign-out');
    expectPost('logout').flush(null, { status: 204, statusText: 'No Content' });
    await logout;
    expect(auth.currentUser()).toBeNull();
    expect(auth.validAccessToken()).toBeNull();
  });
});
