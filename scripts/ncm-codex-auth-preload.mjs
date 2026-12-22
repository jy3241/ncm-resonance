import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const runner = fileURLToPath(new URL('./ncm-codex-auth-runner.mjs', import.meta.url));
const originalSpawn = childProcess.spawn;

// NODE_OPTIONS may load this preload in the runner too. Never wrap it recursively.
if (!process.argv[1] || resolve(process.argv[1]) !== runner) {
  childProcess.spawn = function spawn(command, args, options) {
    const supplied = arguments;
    const isCodex = typeof command === 'string'
      && (command === 'codex' || command.endsWith('/codex'));
    if (!isCodex) return Reflect.apply(originalSpawn, this, supplied);
    const opts = (Array.isArray(args) ? options : args ?? options) ?? {};
    const env = opts.env ?? process.env;
    const configured = ['NCM_AUTH_VAULT_REST_URL', 'NCM_AUTH_VAULT_ANON_KEY',
      'NCM_AUTH_VAULT_TOKEN'].every(name => env[name]);
    if (!configured) return Reflect.apply(originalSpawn, this, supplied);
    const home = env.CODEX_HOME || join(env.HOME || homedir(), '.codex');

    // Keep the worker's pipes, cwd, env, cancellation and process options on
    // the outer child. Shell/argv0 apply to the real command inside the runner.
    const innerOptions = JSON.stringify({ shell: opts.shell, argv0: opts.argv0,
      windowsVerbatimArguments: opts.windowsVerbatimArguments,
      windowsHide: opts.windowsHide });
    return originalSpawn(process.execPath,
      [runner, innerOptions, command, ...(Array.isArray(args) ? args : [])],
      { ...opts, env: { ...env, CODEX_HOME: home },
        shell: false, argv0: undefined, windowsVerbatimArguments: false });
  };
  syncBuiltinESMExports();
}
