import { Component, inject, signal } from '@angular/core';
import { Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { AuthService } from './core/auth/auth.service';
import {
  LucideLogOut,
  LucideHistory,
  LucideLayoutDashboard,
  LucideMoon,
  LucideSun,
} from '@lucide/angular';

@Component({
  selector: 'app-root',
  imports: [
    RouterOutlet,
    RouterLink,
    RouterLinkActive,
    LucideHistory,
    LucideLayoutDashboard,
    LucideMoon,
    LucideSun,
    LucideLogOut,
  ],
  templateUrl: './app.html',
  styleUrl: './app.scss',
  host: { '[class.light]': 'light()' },
})
export class App {
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  protected readonly user = this.auth.currentUser;
  protected readonly signingOut = signal(false);
  protected readonly logoutError = signal(false);

  protected async signOut(): Promise<void> {
    if (this.signingOut()) return;
    this.signingOut.set(true);
    this.logoutError.set(false);
    try {
      await this.auth.logout();
    } catch {
      this.logoutError.set(true);
    } finally {
      await this.router.navigateByUrl('/login', { replaceUrl: true });
      this.signingOut.set(false);
    }
  }

  protected readonly light = signal(false);

  constructor() {
    try {
      this.light.set(localStorage.getItem('devmonitor.theme') === 'light');
    } catch {
      /* Storage is optional. */
    }
  }

  protected toggleTheme(): void {
    this.light.update((value) => !value);
    try {
      localStorage.setItem('devmonitor.theme', this.light() ? 'light' : 'dark');
    } catch {
      /* Keep the choice in memory if storage is blocked. */
    }
  }
}
