// test-sdk-server.mjs: minimal client for aegis-server's POST /run.
//
// Usage:
//   node test-sdk-server.mjs "<task>" [profile]
//
// Env:
//   AEGIS_SERVER_URL          default http://localhost:7891
//   CLAUDE_CODE_OAUTH_TOKEN   forwarded as job.env.CLAUDE_CODE_OAUTH_TOKEN
//   GITHUB_TOKEN              forwarded as job.env.GITHUB_TOKEN
const SERVER_URL = process.env.AEGIS_SERVER_URL ?? 'http://localhost:7891';

const task = process.argv[2] ?? 'echo hello from aegis';
const profile = process.argv[3] ?? 'default';

const env = {};
if (process.env.CLAUDE_CODE_OAUTH_TOKEN) env.CLAUDE_CODE_OAUTH_TOKEN = process.env.CLAUDE_CODE_OAUTH_TOKEN;
if (process.env.GITHUB_TOKEN) env.GITHUB_TOKEN = process.env.GITHUB_TOKEN;

const body = { profile, task, env };

console.log(`POST ${SERVER_URL}/run`);
console.log(JSON.stringify({ ...body, env: Object.fromEntries(Object.keys(env).map((k) => [k, '***'])) }, null, 2));

const res = await fetch(`${SERVER_URL}/run`, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
});

const text = await res.text();
console.log(`\n<- ${res.status} ${res.statusText}`);
console.log(text);

if (!res.ok) process.exitCode = 1;
