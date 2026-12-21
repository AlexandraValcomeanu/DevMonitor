import { DatePipe } from '@angular/common';
import { Component, computed, inject } from '@angular/core';
import { HealthMonitor } from '../../core/health/health-monitor';

@Component({
  selector: 'app-history',
  imports: [DatePipe],
  templateUrl: './history.html',
  styleUrl: './history.scss',
})
export class History {
  protected readonly monitor = inject(HealthMonitor);
  protected readonly newestFirst = computed(() => [...this.monitor.checks()].reverse());
}
