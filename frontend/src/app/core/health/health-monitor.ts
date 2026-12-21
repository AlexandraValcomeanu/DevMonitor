import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { computed, DestroyRef, inject, Injectable, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { finalize, interval } from 'rxjs';
import { environment } from '../../../environments/environment';

export interface HealthCheck {
  readonly at: number;
  readonly durationMs: number;
  readonly httpStatus: number | null;
  readonly state: 'Operational' | 'Down' | 'Unavailable' | 'Unknown';
  readonly description: string;
}

@Injectable({ providedIn: 'root' })
export class HealthMonitor {
  private readonly client = inject(HttpClient);
  private readonly destroyRef = inject(DestroyRef);
  private readonly samples = signal<HealthCheck[]>([]);
  private readonly busy = signal(false);
  readonly checking = this.busy.asReadonly();
  readonly checks = this.samples.asReadonly();
  readonly latest = computed(() => this.checks().at(-1));
  readonly automatic = signal(true);
  readonly settings = environment;

  constructor() {
    this.check();
    interval(environment.checkIntervalMs)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(() => {
        if (this.automatic()) this.check();
      });
  }

  check(): void {
    if (this.busy()) return;
    this.busy.set(true);
    const start = performance.now();

    this.client
      .get<unknown>(environment.healthUrl, {
        observe: 'response',
        timeout: environment.timeoutMs,
        cache: 'no-store',
      })
      .pipe(
        takeUntilDestroyed(this.destroyRef),
        finalize(() => this.busy.set(false)),
      )
      .subscribe({
        next: (response) => this.record(start, response.status, response.body),
        error: (error: HttpErrorResponse) => this.record(start, error.status, error.error),
      });
  }

  private record(start: number, status: number, body: unknown): void {
    const reported = body && typeof body === 'object' && 'status' in body ? body.status : null;
    const ok = status >= 200 && status < 300;
    let state: HealthCheck['state'] = 'Unknown';
    let description = 'Unexpected health response';

    if (ok && reported === 'UP') {
      state = 'Operational';
      description = 'Health check passed';
    } else if (reported === 'DOWN' || reported === 'OUT_OF_SERVICE') {
      state = 'Down';
      description = 'Spring Boot reported ' + reported;
    } else if (!ok) {
      state = 'Unavailable';
      description = status ? 'Health request failed' : 'No response from the server';
    }

    const sample: HealthCheck = {
      at: Date.now(),
      durationMs: Math.round(performance.now() - start),
      httpStatus: status || null,
      state,
      description,
    };
    this.samples.update((previous) => [...previous, sample].slice(-environment.historyLimit));
  }
}
