import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { HealthMonitor } from './health-monitor';

describe('HealthMonitor', () => {
  let http: HttpTestingController;
  let monitor: HealthMonitor;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
    monitor = TestBed.inject(HealthMonitor);
  });

  afterEach(() => http.verify());

  it('starts with no samples and reads the real health route', () => {
    expect(monitor.checks()).toHaveLength(0);
    const request = http.expectOne({ method: 'GET', url: '/actuator/health' });
    request.flush({ status: 'UP' });
    expect(monitor.latest()?.state).toBe('Operational');
    expect(monitor.checking()).toBe(false);
  });

  it('distinguishes a reported outage from a connection failure', () => {
    http
      .expectOne('/actuator/health')
      .flush({ status: 'DOWN' }, { status: 503, statusText: 'Unavailable' });
    expect(monitor.latest()?.state).toBe('Down');
    monitor.check();
    http.expectOne('/actuator/health').error(new ProgressEvent('error'));
    expect(monitor.latest()?.state).toBe('Unavailable');
    expect(monitor.latest()?.httpStatus).toBeNull();
  });

  it('does not count an unexpected response as operational', () => {
    http.expectOne('/actuator/health').flush({ message: 'Hello' });
    expect(monitor.latest()?.state).toBe('Unknown');
  });

  it('prevents overlapping checks and allows manual refresh when paused', () => {
    monitor.check();
    http.expectOne('/actuator/health').flush({ status: 'UP' });
    monitor.automatic.set(false);
    monitor.check();
    http.expectOne('/actuator/health').flush({ status: 'UP' });
    expect(monitor.checks()).toHaveLength(2);
  });

  it('keeps only the latest 30 results', () => {
    http.expectOne('/actuator/health').flush({ status: 'DOWN' });
    for (let i = 0; i < 30; i++) {
      monitor.check();
      http.expectOne('/actuator/health').flush({ status: 'UP' });
    }
    expect(monitor.checks()).toHaveLength(30);
    expect(monitor.checks().every((s) => s.state === 'Operational')).toBe(true);
  });
});
