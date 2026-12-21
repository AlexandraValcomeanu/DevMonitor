import { DatePipe } from '@angular/common';
import { Component, computed, inject } from '@angular/core';
import { MatButtonModule } from '@angular/material/button';
import { RouterLink } from '@angular/router';
import { LucideArrowRight, LucideClock3, LucideRefreshCw, LucideServer } from '@lucide/angular';
import { HealthMonitor } from '../../core/health/health-monitor';

@Component({
  selector: 'app-overview',
  imports: [
    DatePipe,
    MatButtonModule,
    RouterLink,
    LucideRefreshCw,
    LucideServer,
    LucideArrowRight,
    LucideClock3,
  ],
  templateUrl: './overview.html',
  styleUrl: './overview.scss',
})
export class Overview {
  protected readonly monitor = inject(HealthMonitor);
  protected readonly slots = Array.from(
    { length: this.monitor.settings.historyLimit },
    (_, i) => i,
  );
  protected readonly peak = computed(() =>
    Math.max(1, ...this.monitor.checks().map((c) => c.durationMs)),
  );
  protected readonly average = computed(() => {
    const data = this.monitor.checks();
    if (!data.length) return 0;
    return Math.round(data.reduce((total, c) => total + c.durationMs, 0) / data.length);
  });
}
