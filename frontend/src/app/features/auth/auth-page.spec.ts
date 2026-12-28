import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { vi } from 'vitest';
import { routes } from '../../app.routes';
import { AuthService } from '../../core/auth/auth.service';

describe('Authentication pages', () => {
  const account = { fullName: 'Alex Test', email: 'alex@example.com', password: 'Test-only-1234' };
  const auth = {
    login: vi.fn(),
    register: vi.fn(),
    ensureSession: vi.fn(),
    refreshAt: () => null,
    currentUser: vi.fn(),
  };
  let harness: RouterTestingHarness;
  let router: Router;

  beforeEach(async () => {
    vi.resetAllMocks();
    auth.ensureSession.mockResolvedValue(false);
    TestBed.configureTestingModule({
      providers: [
        provideRouter(routes),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: AuthService, useValue: auth },
      ],
    });
    router = TestBed.inject(Router);
    harness = await RouterTestingHarness.create();
  });

  function fill(id: string, text: string) {
    const input = harness.routeNativeElement!.querySelector<HTMLInputElement>('#' + id)!;
    input.value = text;
    input.dispatchEvent(new Event('input'));
  }

  async function submit() {
    harness.routeNativeElement!.querySelector<HTMLFormElement>('form')!.requestSubmit();
    await harness.fixture.whenStable();
    harness.detectChanges();
  }

  it('redirects an anonymous visitor from history to login', async () => {
    auth.ensureSession.mockResolvedValue(false);
    await harness.navigateByUrl('/history');
    expect(router.url).toBe('/login');
    expect(auth.ensureSession).toHaveBeenCalled();
  });

  it('opens the requested page after restoring the session', async () => {
    auth.ensureSession.mockResolvedValue(true);
    await harness.navigateByUrl('/history');
    expect(auth.ensureSession).toHaveBeenCalled();
    expect(router.url).toBe('/history');
  });

  it('allows navigation within the dashboard for an active session', async () => {
    auth.ensureSession.mockResolvedValue(true);
    await harness.navigateByUrl('/');
    await harness.navigateByUrl('/history');
    expect(router.url).toBe('/history');
  });

  it.each(['/login', '/register'])('redirects a restored session away from %s', async (path) => {
    auth.ensureSession.mockResolvedValue(true);
    await harness.navigateByUrl(path);
    expect(router.url).toBe('/');
  });

  it('blocks an invalid email and an empty password', async () => {
    await harness.navigateByUrl('/login');
    fill('email', 'invalid');
    await submit();
    expect(auth.login).not.toHaveBeenCalled();
    expect(harness.routeNativeElement!.querySelectorAll('[role=alert]')).toHaveLength(2);
  });

  it('rejects a password over 72 UTF-8 bytes before registration', async () => {
    await harness.navigateByUrl('/register');
    fill('fullName', account.fullName);
    fill('email', account.email);
    fill('password', 'ă'.repeat(37));
    await submit();
    expect(auth.register).not.toHaveBeenCalled();
    expect(harness.routeNativeElement!.textContent).toContain('72 bytes');
  });

  it('registers then returns to login without sending the password again', async () => {
    await harness.navigateByUrl('/register');
    fill('fullName', '  Alex Test  ');
    fill('email', account.email);
    fill('password', account.password);
    await submit();
    expect(auth.register).toHaveBeenCalledWith(account);
    expect(auth.login).not.toHaveBeenCalled();
    expect(router.url).toBe('/login');
    expect(harness.routeNativeElement!.textContent).toContain('Account created');
  });

  it('keeps the form open and explains a duplicate email', async () => {
    auth.register.mockRejectedValue(new HttpErrorResponse({ status: 409 }));
    await harness.navigateByUrl('/register');
    fill('fullName', account.fullName);
    fill('email', account.email);
    fill('password', account.password);
    await submit();
    expect(router.url).toBe('/register');
    expect(harness.routeNativeElement!.textContent).toContain('already registered');
  });

  it('handles invalid credentials and allows a retry', async () => {
    auth.login.mockRejectedValueOnce(new HttpErrorResponse({ status: 401 }));
    await harness.navigateByUrl('/login');
    fill('email', account.email);
    fill('password', 'incorrect');
    await submit();
    expect(harness.routeNativeElement!.textContent).toContain('Incorrect email or password');
    auth.ensureSession.mockResolvedValue(true);
    fill('password', account.password);
    await submit();
    expect(auth.login).toHaveBeenLastCalledWith({
      email: account.email,
      password: account.password,
    });
    expect(router.url).toBe('/');
  });
});
