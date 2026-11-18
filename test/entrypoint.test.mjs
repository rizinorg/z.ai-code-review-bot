// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const entry = fileURLToPath(new URL('../src/main.mjs', import.meta.url));

test('runner entry point rejects an unauthorized event without logging it or writing outputs', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'rizin-event-'));
  try {
    const event = join(dir, 'event.json');
    const output = join(dir, 'outputs');
    await writeFile(event, JSON.stringify({ inputs: { pr: 'private-test-marker' } }));
    await writeFile(output, '');
    const run = spawnSync(process.execPath, [entry], { encoding: 'utf8', cwd: dir, env: {
      INPUT_STAGE: 'infer', GITHUB_EVENT_NAME: 'issue_comment', GITHUB_EVENT_PATH: event, GITHUB_OUTPUT: output,
    } });
    assert.equal(run.status, 1);
    assert.equal(run.stdout, '');
    assert.equal(run.stderr.trim(), 'Requires a first dispatch on protected dev.');
    assert.equal(await readFile(output, 'utf8'), '');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
