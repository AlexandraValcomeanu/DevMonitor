import { AuthService } from './core/auth/auth.service';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { App } from './app';

describe('App', () => {
  beforeEach(() => {
    localStorage.removeItem('devmonitor.theme');
    TestBed.configureTestingModule({
      imports: [App],
      providers: [
        provideRouter([]),
        {
          provide: AuthService,
          useValue: { currentUser: () => ({ fullName: 'Alex Test', role: 'VIEWER' }) },
        },
      ],
    });
  });

  afterEach(() => localStorage.removeItem('devmonitor.theme'));

  it('links to the overview and check history', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    const links = fixture.nativeElement.querySelectorAll('nav a');
    expect(links[0].getAttribute('href')).toBe('/');
    expect(links[1].getAttribute('href')).toBe('/history');
  });

  it('saves the selected theme', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    fixture.nativeElement.querySelector('.theme').click();
    fixture.detectChanges();
    expect(fixture.nativeElement.classList.contains('light')).toBe(true);
    expect(localStorage.getItem('devmonitor.theme')).toBe('light');
  });
});
