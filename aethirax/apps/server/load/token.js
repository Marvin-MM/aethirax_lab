// §14.8: /oauth/token (refresh rotation, row-locked) — target p99 < 150 ms.
// Each VU owns one refresh-token family and rotates it on every iteration.
import http from 'k6/http';
import { check } from 'k6';
import encoding from 'k6/encoding';

const seed = JSON.parse(open('./.seed.json'));
const BASE = __ENV.BASE_URL || 'http://127.0.0.1:3000';
const AUTH = `Basic ${encoding.b64encode(`${seed.clientId}:${seed.clientSecret}`)}`;

export const options = {
  scenarios: {
    peak: { executor: 'constant-vus', vus: Math.min(Number(__ENV.VUS || 50), seed.users.length), duration: __ENV.DURATION || '60s' },
  },
  thresholds: {
    'http_req_duration{name:token}': ['p(99)<150'],
    'checks': ['rate>0.99'],
  },
};

let current = null;

export default function () {
  if (current === null) current = seed.users[(__VU - 1) % seed.users.length].refreshToken;
  const res = http.post(`${BASE}/oauth/token`, { grant_type: 'refresh_token', refresh_token: current }, {
    headers: { Authorization: AUTH },
    tags: { name: 'token' },
  });
  const ok = check(res, { 'token 200': (r) => r.status === 200 });
  if (ok) current = res.json('refresh_token');
}
