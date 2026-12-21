export const environment = {
  healthUrl: '/actuator/health',
  checkIntervalMs: 30_000,
  timeoutMs: 8_000,
  historyLimit: 30,
} as const;
