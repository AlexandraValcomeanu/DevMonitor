import { HttpErrorResponse } from '@angular/common/http';
import { Component, DestroyRef, inject, signal } from '@angular/core';
import { FormBuilder, ReactiveFormsModule, ValidatorFn, Validators } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import {
  LucideArrowRight,
  LucideEye,
  LucideEyeOff,
  LucideLockKeyhole,
  LucideMail,
  LucideUserRound,
} from '@lucide/angular';
import { AuthService } from '../../core/auth/auth.service';

const validName: ValidatorFn = (control) => {
  const name = control.value.trim();
  return name.length >= 2 && name.length <= 120 ? null : { invalidName: true };
};

const maxPasswordBytes: ValidatorFn = (control) =>
  new TextEncoder().encode(control.value).length > 72 ? { tooManyBytes: true } : null;

@Component({
  selector: 'app-auth-page',
  imports: [
    ReactiveFormsModule,
    RouterLink,
    LucideArrowRight,
    LucideEye,
    LucideEyeOff,
    LucideLockKeyhole,
    LucideMail,
    LucideUserRound,
  ],
  templateUrl: './auth-page.html',
  styleUrl: './auth-page.scss',
})
export class AuthPage {
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  private readonly destroyRef = inject(DestroyRef);
  private readonly fb = inject(FormBuilder).nonNullable;

  protected readonly registering = inject(ActivatedRoute).snapshot.data['register'] === true;
  protected readonly created = this.router.currentNavigation()?.extras.state?.['created'] === true;
  protected readonly visible = signal(false);
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly form = this.fb.group({
    fullName: ['', this.registering ? [validName] : []],
    email: ['', [Validators.required, Validators.email, Validators.maxLength(254)]],
    password: [
      '',
      [
        Validators.required,
        Validators.pattern(/\S/),
        Validators.maxLength(72),
        ...(this.registering ? [Validators.minLength(12), maxPasswordBytes] : []),
      ],
    ],
  });
  protected readonly fields = this.form.controls;

  protected async submit(): Promise<void> {
    if (this.busy()) return;
    this.error.set('');
    this.form.markAllAsTouched();
    if (this.form.invalid) return;

    const { fullName, email, password } = this.form.getRawValue();
    this.busy.set(true);
    try {
      if (this.registering) {
        await this.auth.register({ fullName: fullName.trim(), email, password });
        if (!this.destroyRef.destroyed) {
          await this.router.navigateByUrl('/login', { state: { created: true }, replaceUrl: true });
        }
      } else {
        await this.auth.login({ email, password });
        if (!this.destroyRef.destroyed) await this.router.navigateByUrl('/', { replaceUrl: true });
      }
    } catch (error) {
      this.error.set(this.errorMessage(error));
    } finally {
      this.busy.set(false);
    }
  }

  private errorMessage(error: unknown): string {
    if (error instanceof HttpErrorResponse) {
      switch (error.status) {
        case 400:
          return 'Check the information you entered and try again.';
        case 401:
          return 'Incorrect email or password. Try again.';
        case 403:
          return 'Your request could not be verified. Reload the page and try again.';
        case 409:
          return 'This email is already registered. Sign in instead.';
        case 429:
          return 'Too many attempts. Please wait before trying again.';
        case 0:
          return 'Cannot reach the server. Check your connection.';
      }
    }
    return 'Something went wrong. Please try again.';
  }
}
