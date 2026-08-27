// aegis-server: receives POST /run from the client SDK, merges the job's env
// on top of this process's own env, and spawns aegis-core (krun-bin) with it.
//
// Credential handling: CLAUDE_CODE_OAUTH_TOKEN and GITHUB_TOKEN are the two
// keys treated specially. The general env merge below is exactly
// `{ ...process.env, ...job.env }` per spec for every other variable, but
// for these two the *real* value is registered with the MITM proxy
// out-of-band (mitm/tokens.json) and the value actually handed to aegis-core
// is a fixed placeholder -- so the sandboxed workload never holds the real
// credential; the proxy swaps it in at the network boundary. See
// aegis-server/README.md for the full flow and its current limits.
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const LOG_DIR = path.join(__dirname, 'logs');
const PROFILES_PATH = process.env.AEGIS_PROFILES_PATH ?? path.join(__dirname, 'profiles.json');
const TOKENS_PATH = process.env.AEGIS_MITM_TOKENS_PATH ?? path.join(__dirname, 'mitm', 'tokens.json');

const PORT = Number(process.env.AEGIS_PORT ?? 7891);
const AEGIS_CORE_CMD =
  process.env.AEGIS_CORE_CMD ??
  (process.platform === 'win32'
    ? path.join(REPO_ROOT, 'target', 'debug', 'krun-bin.exe')
    : path.join(REPO_ROOT, 'target', 'debug', 'krun-bin'));

// mitmdump itself binds host loopback -- krun-bin's --gateway-proxy-port
// hairpins a guest connection to the gateway on this port straight to
// 127.0.0.1 on the host, so only the port (not MITM_HOST) actually matters
// to that wiring.
const MITM_PORT = Number(process.env.AEGIS_MITM_PORT ?? 8080);
// The address the *guest* reaches the proxy at is never the host's own
// loopback (that's the guest's own loopback from its point of view) -- it's
// the usernat virtual gateway's IP, which krun-bin hands out via DHCP and
// now also hairpins to the host for this one port. Must match
// usernat.rs's GATEWAY_IP.
const GUEST_GATEWAY_IP = '192.168.127.1';
const GUEST_PROXY_URL = `http://${GUEST_GATEWAY_IP}:${MITM_PORT}`;

// mitmproxy's own CA cert lives in its confdir (default ~/.mitmproxy);
// exposed to the guest via virtiofs so its TLS clients can trust the MITM.
const MITM_CA_DIR = process.env.AEGIS_MITM_CA_DIR ?? path.join(os.homedir(), '.mitmproxy');
const GUEST_CA_TAG = 'aegis-ca';
const GUEST_CA_MOUNT = '/mnt/aegis-ca';
const GUEST_CA_CERT = `${GUEST_CA_MOUNT}/mitmproxy-ca-cert.pem`;

// host + placeholder + how the real value gets formatted into the header
// mitmproxy needs to swap in. See aegis-server/mitm/aegis_addon.py.
const CREDENTIAL_ROUTES = {
  CLAUDE_CODE_OAUTH_TOKEN: {
    host: 'api.anthropic.com',
    header: 'Authorization',
    placeholder: 'aegis-placeholder-anthropic-token',
    format: (v) => `Bearer ${v}`,
  },
  GITHUB_TOKEN: {
    host: 'api.github.com',
    header: 'Authorization',
    placeholder: 'aegis-placeholder-github-token',
    format: (v) => `Bearer ${v}`,
  },
};

async function loadProfiles() {
  const raw = await readFile(PROFILES_PATH, 'utf8');
  return JSON.parse(raw);
}

// Merges this job's real credentials into the shared tokens.json the mitm
// addon reads (keyed by host, one entry per known credential). Overwrites
// only the hosts this job actually supplied a credential for.
async function registerMitmTokens(jobEnv) {
  await mkdir(path.dirname(TOKENS_PATH), { recursive: true });
  let existing = {};
  if (existsSync(TOKENS_PATH)) {
    try {
      existing = JSON.parse(await readFile(TOKENS_PATH, 'utf8'));
    } catch {
      existing = {};
    }
  }
  for (const [envKey, route] of Object.entries(CREDENTIAL_ROUTES)) {
    if (jobEnv[envKey]) {
      existing[route.host] = {
        header: route.header,
        match: route.format(route.placeholder),
        replace: route.format(jobEnv[envKey]),
      };
    }
  }
  await writeFile(TOKENS_PATH, JSON.stringify(existing, null, 2));
}

// Mounts the CA-cert virtiofs share and points every TLS stack we know how
// to configure via env var at it, then runs the caller's task. The mount is
// best-effort (`|| true`): a profile without --network/--virtiofs wired up
// still runs the task, just without proxy trust, rather than failing outright.
function wrapTaskWithCaTrust(task) {
  return (
    `mkdir -p ${GUEST_CA_MOUNT} && mount -t virtiofs ${GUEST_CA_TAG} ${GUEST_CA_MOUNT} 2>/dev/null || true; ` +
    `export SSL_CERT_FILE=${GUEST_CA_CERT} CURL_CA_BUNDLE=${GUEST_CA_CERT} ` +
    `NODE_EXTRA_CA_CERTS=${GUEST_CA_CERT} GIT_SSL_CAINFO=${GUEST_CA_CERT}; ` +
    task
  );
}

function buildCoreArgs(profile, task) {
  const args = ['--kernel', profile.kernel];
  if (profile.disk) args.push('--disk', profile.disk);
  if (profile.attachDisk) args.push('--attach-disk', profile.attachDisk);
  if (profile.network) {
    args.push('--network');
    for (const cidr of profile.allowCidr ?? []) args.push('--allow-cidr', cidr);
    for (const cidr of profile.denyCidr ?? []) args.push('--deny-cidr', cidr);
    for (const host of profile.allowHost ?? []) args.push('--allow-host', host);
    for (const host of profile.denyHost ?? []) args.push('--deny-host', host);
    // Guest's route to the credential-injecting MITM proxy, and its route
    // to the CA cert that makes that proxy trusted rather than a TLS error.
    args.push('--gateway-proxy-port', String(MITM_PORT));
    args.push('--virtiofs', `${GUEST_CA_TAG}=${MITM_CA_DIR}`);
  }
  if (profile.vcpus) args.push('--vcpus', String(profile.vcpus));
  if (profile.mem) args.push('--mem', String(profile.mem));
  const wrappedTask = profile.network ? wrapTaskWithCaTrust(task) : task;
  args.push('--exec', profile.shell ?? '/bin/sh', '--arg', '-c', '--arg', wrappedTask);
  return args;
}

async function handleRun(req, res) {
  let body = '';
  for await (const chunk of req) body += chunk;

  let job;
  try {
    job = JSON.parse(body || '{}');
  } catch {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'invalid JSON body' }));
    return;
  }

  const { profile: profileName, task, env: jobEnv = {} } = job;
  if (typeof profileName !== 'string' || typeof task !== 'string') {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: '"profile" and "task" are required strings' }));
    return;
  }

  const profiles = await loadProfiles();
  const profile = profiles[profileName];
  if (!profile) {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: `unknown profile "${profileName}"`, known: Object.keys(profiles) }));
    return;
  }

  await registerMitmTokens(jobEnv);

  // Required behavior, verbatim: process env, then job env on top.
  const mergedEnv = { ...process.env, ...jobEnv };

  // Credential isolation on top of the merge above: the two known credential
  // keys, if present, are replaced with fixed placeholders before this
  // becomes aegis-core's actual process env -- the real values only ever
  // live in tokens.json, read by the MITM proxy.
  const sandboxEnv = { ...mergedEnv, HTTP_PROXY: GUEST_PROXY_URL, HTTPS_PROXY: GUEST_PROXY_URL };
  for (const [envKey, route] of Object.entries(CREDENTIAL_ROUTES)) {
    if (jobEnv[envKey]) sandboxEnv[envKey] = route.placeholder;
  }

  const jobId = randomUUID();
  const args = buildCoreArgs(profile, task);

  await mkdir(LOG_DIR, { recursive: true });
  const logPath = path.join(LOG_DIR, `${jobId}.log`);
  const { createWriteStream } = await import('node:fs');
  const logStream = createWriteStream(logPath);

  const child = spawn(AEGIS_CORE_CMD, args, { cwd: REPO_ROOT, env: sandboxEnv });
  child.stdout.pipe(logStream);
  child.stderr.pipe(logStream);
  child.on('error', (err) => {
    logStream.end(`\n[aegis-server] failed to spawn aegis-core: ${err.message}\n`);
  });

  console.log(`[aegis-server] job ${jobId}: spawned ${AEGIS_CORE_CMD} ${args.join(' ')} (pid ${child.pid})`);

  res.writeHead(202, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ jobId, pid: child.pid, profile: profileName, log: logPath }));
}

const server = createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/run') {
    handleRun(req, res).catch((err) => {
      console.error('[aegis-server] /run failed:', err);
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: String(err.message ?? err) }));
    });
    return;
  }
  res.writeHead(404, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: 'not found' }));
});

server.listen(PORT, () => {
  console.log(`[aegis-server] listening on :${PORT}`);
  console.log(`[aegis-server] aegis-core: ${AEGIS_CORE_CMD}`);
  console.log(`[aegis-server] mitm proxy: guest-visible at ${GUEST_PROXY_URL}, mitmdump must bind 127.0.0.1:${MITM_PORT}`);
  console.log(`[aegis-server] mitm CA dir: ${MITM_CA_DIR} (shared into the guest at ${GUEST_CA_MOUNT})`);
});
