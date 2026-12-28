import { Component } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { HealthMonitor } from '../core/health/health-monitor';

// Keep checks across dashboard pages and dispose of the timer and history on sign-out.
@Component({
  selector: 'app-dashboard',
  imports: [RouterOutlet],
  providers: [HealthMonitor],
  template: '<router-outlet />',
})
export class Dashboard {}
