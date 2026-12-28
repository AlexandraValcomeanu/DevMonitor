export interface LoginRequest {
  readonly email: string;
  readonly password: string;
}

export interface RegisterRequest extends LoginRequest {
  readonly fullName: string;
}

export interface LoginResponse {
  readonly accessToken: string;
  readonly tokenType: 'Bearer';
  readonly expiresIn: number;
}

export interface UserProfile {
  readonly id: number;
  readonly fullName: string;
  readonly email: string;
  readonly role: 'VIEWER' | 'DEVELOPER' | 'ADMIN';
  readonly createdAt: string;
}
