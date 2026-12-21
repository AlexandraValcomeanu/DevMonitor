import { Component, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { LucideHistory, LucideLayoutDashboard, LucideMoon, LucideSun } from '@lucide/angular';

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
  ],
  templateUrl: './app.html',
  styleUrl: './app.scss',
  host: { '[class.light]': 'light()' },
})
export class App {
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
