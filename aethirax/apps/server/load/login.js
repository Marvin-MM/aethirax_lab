// §14.8: password sign-in (Argon2id included) — target p99 < 500 ms at expected peak.
// Legacy direct-auth login: CSRF bootstrap, then POST /api/v1/auth/login.
import http from 'k6/http';
import { check } from 'k6';

const seed = JSON.parse(open('./.seed.json'));
const BASE = __ENV.BASE_URL || 'http://127.0.0.1:3000';
const ORIGIN = __ENV.ORIGIN || 'http://localhost:3000';

export const options = {
  scenarios: {
    peak: { executor: 'constant-arrival-rate', rate: Number(__ENV.RATE || 20), timeUnit: '1s', duration: __ENV.DURATION || '60s', preAllocatedVUs: 50, maxVUs: 200 },
  },
  thresholds: {
    'http_req_duration{name:login}': ['p(99)<500'],
    'checks': ['rate>0.99'],
  },
};

export default function () {
  const user = seed.users[Math.floor(Math.random() * seed.users.length)];
  const jar = http.cookieJar();
  const csrfRes = http.get(`${BASE}/api/v1/auth/csrf`, { tags: { name: 'csrf' } });
  const cookies = jar.cookiesForURL(BASE);
  const csrf = (cookies['csrf'] || cookies['__Host-csrf'] || cookies['__Host-aethirax_csrf'] || [''])[0];
  const res = http.post(`${BASE}/api/v1/auth/login`, JSON.stringify({ email: user.email, password: seed.password }), {
    headers: { 'Content-Type': 'application/json', Origin: ORIGIN, 'X-CSRF-Token': csrf },
    tags: { name: 'login' },
  });
  check(csrfRes, { 'csrf 200': (r) => r.status === 200 });
  check(res, { 'login 200': (r) => r.status === 200 });
}
