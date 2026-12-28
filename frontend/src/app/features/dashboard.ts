import { Component, DOCUMENT, effect, inject } from '@angular/core';
import { Router, RouterOutlet } from '@angular/router';
import { AuthService } from '../core/auth/auth.service';
import { HealthMonitor } from '../core/health/health-monitor';

@Component({
  selector: 'app-dashboard',
  imports: [RouterOutlet],
  providers: [HealthMonitor],
  template: '<router-outlet />',
})
export class Dashboard {
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  private readonly document = inject(DOCUMENT);

  constructor() {
    // Avoid keeping a background tab alive just to renew credentials.
    effect((onCleanup) => {
      const due = this.auth.refreshAt();
      if (!due) return;
      const check = () => {
        if (this.document.hidden || Date.now() < due || this.auth.refreshAt() !== due) return;
        this.auth.refresh().catch(() => {
          if (!this.auth.currentUser())
            void this.router.navigateByUrl('/login', { replaceUrl: true });
        });
      };
      const timer = setTimeout(check, Math.max(0, due - Date.now()));
      this.document.addEventListener('visibilitychange', check);
      onCleanup(() => {
        clearTimeout(timer);
        this.document.removeEventListener('visibilitychange', check);
      });
    });
  }
}
