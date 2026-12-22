import { spawn } from 'node:child_process';
import { createHash, createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile, rename, unlink } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';

// REST contract: ncm_codex_auth_vault(id text primary key, payload jsonb).
// RLS must authorize x-ncm-auth-vault-token, scoped to this fixed row.
const id = 'ncm-render-worker';
const { NCM_AUTH_VAULT_REST_URL: rest, NCM_AUTH_VAULT_ANON_KEY: anon,
  NCM_AUTH_VAULT_TOKEN: token } = process.env;
const home = process.env.CODEX_HOME || join(process.env.HOME || homedir(), '.codex');
const configured = Boolean(rest && anon && token);
const key = configured ? createHash('sha256')
  .update('ncm-codex-auth-vault-v1\0').update(token).digest() : null;
const authPath = join(home, 'auth.json');
const warn = phase => console.error(`[ncm-auth-vault] ${phase} failed; keeping local auth`);

function validateAuth(text) {
  const auth = JSON.parse(text);
  if (!auth || typeof auth !== 'object' || Array.isArray(auth)
      || Object.keys(auth).length === 0) throw new Error('Invalid auth');
  return text;
}

async function request(method, body) {
  const url = new URL(`${rest.replace(/\/$/, '')}/ncm_codex_auth_vault`);
  url.searchParams.set(method === 'GET' ? 'id' : 'on_conflict', method === 'GET' ? `eq.${id}` : 'id');
  if (method === 'GET') url.searchParams.set('select', 'payload');
  const response = await fetch(url, {
    method, signal: AbortSignal.timeout(5000), redirect: 'error',
    headers: { apikey: anon, Authorization: `Bearer ${anon}`,
      'x-ncm-auth-vault-token': token, 'Content-Type': 'application/json',
      Prefer: 'resolution=merge-duplicates,return=minimal' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) throw new Error('Vault request failed');
  return method === 'GET' ? response.json() : response.body?.cancel();
}

async function restore() {
  if (!configured) return;
  let temporary;
  try {
    const rows = await request('GET');
    if (!Array.isArray(rows)) throw new Error('Invalid response');
    if (!rows.length) return;
    const { v, iv, tag, ciphertext } = rows[0].payload;
    if (v !== 1 || ![iv, tag, ciphertext].every(value => typeof value === 'string')) {
      throw new Error('Invalid snapshot');
    }
    const nonce = Buffer.from(iv, 'base64');
    const authTag = Buffer.from(tag, 'base64');
    if (nonce.length !== 12 || authTag.length !== 16) throw new Error('Invalid snapshot');
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAuthTag(authTag);
    const text = validateAuth(Buffer.concat([
      decipher.update(Buffer.from(ciphertext, 'base64')), decipher.final(),
    ]).toString('utf8'));
    await mkdir(home, { recursive: true, mode: 0o700 });
    temporary = `${authPath}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`;
    await writeFile(temporary, text, { mode: 0o600, flag: 'wx' });
    await rename(temporary, authPath);
  } catch {
    warn('restore');
  } finally {
    if (temporary) await unlink(temporary).catch(() => {});
  }
}

async function save() {
  if (!configured) return;
  try {
    const text = validateAuth(await readFile(authPath, 'utf8'));
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    await request('POST', { id, payload: { v: 1, iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') } });
  } catch {
    warn('save');
  }
}

const [encodedOptions, command, ...args] = process.argv.slice(2);
const options = JSON.parse(encodedOptions);
let child;
let pendingSignal;
const handlers = new Map();
for (const signal of ['SIGTERM', 'SIGINT', 'SIGHUP', 'SIGQUIT']) {
  const handler = () => {
    pendingSignal = signal;
    if (child && child.exitCode === null && child.signalCode === null) child.kill(signal);
  };
  handlers.set(signal, handler);
  process.on(signal, handler);
}

function finish(code, signal) {
  for (const [name, handler] of handlers) process.off(name, handler);
  if (signal) process.kill(process.pid, signal);
  else process.exitCode = code ?? 1;
}

await restore();
if (pendingSignal) {
  finish(null, pendingSignal);
} else {
  try {
    child = spawn(command, args, {
      ...options, stdio: 'inherit', env: { ...process.env, CODEX_HOME: home },
    });
    const result = await new Promise(resolve => {
      child.once('error', () => resolve({ code: 127, signal: null, failed: true }));
      child.once('close', (code, signal) => resolve({ code, signal }));
    });
    if (result.failed) console.error('[ncm-auth-vault] codex spawn failed');
    await save();
    finish(result.code, result.signal);
  } catch {
    console.error('[ncm-auth-vault] codex spawn failed');
    finish(127, null);
  }
}
