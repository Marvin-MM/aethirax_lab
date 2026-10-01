// §14.8: gRPC — target p99 < 100 ms. Legacy ValidateSessionCookie (the hot
// path for existing products) and aethirax.identity.v1 GetUser.
import grpc from 'k6/net/grpc';
import { check } from 'k6';

const seed = JSON.parse(open('./.seed.json'));
const TARGET = __ENV.GRPC_TARGET || '127.0.0.1:50051';
const SECRET = __ENV.SERVICE_SECRET;

const legacy = new grpc.Client();
legacy.load(['/proto'], 'auth.proto');
const v1 = new grpc.Client();
v1.load(['/proto'], 'aethirax/identity/v1/user_directory.proto');

export const options = {
  scenarios: {
    peak: { executor: 'constant-vus', vus: Number(__ENV.VUS || 30), duration: __ENV.DURATION || '60s' },
  },
  thresholds: {
    'grpc_req_duration{name:validate}': ['p(99)<100'],
    'grpc_req_duration{name:get_user}': ['p(99)<100'],
    'checks': ['rate>0.99'],
  },
};

let connected = false;

export default function () {
  if (!connected) {
    legacy.connect(TARGET, { plaintext: true });
    v1.connect(TARGET, { plaintext: true });
    connected = true;
  }
  const user = seed.users[Math.floor(Math.random() * seed.users.length)];
  const md = { metadata: { 'x-service-secret': SECRET } };
  const a = legacy.invoke('auth.AuthService/ValidateSessionCookie', { signed_cookie_value: user.sessionSecret, ip_address: '127.0.0.1', user_agent: 'k6' }, { ...md, tags: { name: 'validate' } });
  check(a, { 'validate ok': (r) => r && r.status === grpc.StatusOK && r.message.valid === true });
  const b = v1.invoke('aethirax.identity.v1.UserDirectory/GetUser', { sub: user.userId }, { ...md, tags: { name: 'get_user' } });
  check(b, { 'get_user ok': (r) => r && r.status === grpc.StatusOK });
}
