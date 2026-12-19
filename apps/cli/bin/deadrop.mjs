#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const entry = resolve(root, '..', 'src', 'main.ts');
const tsx = resolve(root, '..', 'node_modules', '.bin', process.platform === 'win32' ? 'tsx.cmd' : 'tsx');
const res = spawnSync(tsx, [entry, ...process.argv.slice(2)], { stdio: 'inherit', shell: process.platform === 'win32' });
process.exit(res.status ?? 1);
