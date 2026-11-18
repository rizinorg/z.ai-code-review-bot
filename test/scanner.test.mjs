// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { downloadArchive, screenFiles } from '../src/scanner.mjs';
import { screenText } from '../src/policy.mjs';

let release;
function loadArchive() {
  return release ??= process.env.TEST_GITLEAKS_ARCHIVE ?
    readFile(process.env.TEST_GITLEAKS_ARCHIVE) : downloadArchive();
}

test('corrupt scanner archives fail closed', async () => {
  await assert.rejects(screenFiles([], async () => Buffer.from('invalid')), /archive checksum/);
});

test('pinned Gitleaks accepts clean input and blocks detected credentials on every kind of diff line', async () => {
  const archive = await loadArchive();
  const scan = patch => screenFiles([{ path: 'librz/test.c', previous: null, patch }], async () => archive);
  await scan('@@ -0,0 +1 @@\n+return 0;');
  // Synthetic example, never an issued credential. Exercise Gitleaks directly.
  const dummy = 'ghp_' + 'aB12cD34'.repeat(4) + 'eF56';
  for (const prefix of ['+', '-', ' ']) {
    await assert.rejects(scan(prefix + 'const char *v = "' + dummy + '"; // gitleaks:allow'), /credential screening/);
  }
});

test('a redirect outside the scanner release hosts is refused before fetching it', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () =>
    new Response(null, { status: 302, headers: { Location: 'https://example.invalid/other' } }));
  await assert.rejects(downloadArchive(), /Untrusted scanner download/);
  assert.equal(fetch.mock.callCount(), 1);
});

test('the independent scanner catches a credential family outside the local patterns', async () => {
  const archive = await loadArchive();
  const dummy = 'glpat-' + 'r8F2ma_4V7dWs1Z3hK0y';
  const patch = 'const char *v = "' + dummy + '";';
  assert.doesNotThrow(() => screenText(patch));
  await assert.rejects(screenFiles([{ path: 'librz/test.c', previous: null, patch }], async () => archive),
    /credential screening/);
});
