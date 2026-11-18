// SPDX-License-Identifier: MIT
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { digest, requireReview } from './policy.mjs';
import { readBytes } from './network.mjs';

const asset = 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz';
const archiveDigest = '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb';
const binaryDigest = '88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509';

// Byte range of the regular gitleaks member in this exact, hash-pinned tar.
// Pin the range alongside the digests so no archive paths need interpreting.
const memberOffset = 33_280;
const memberSize = 21_958_840;
const tarSize = 21_993_472;

export async function downloadArchive() {
  let url = new URL(asset);
  const hosts = new Set(['github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com']);
  const signal = AbortSignal.timeout(60_000);
  for (let redirects = 0; redirects <= 4; redirects++) {
    requireReview(url.protocol === 'https:' && !url.username && !url.password && !url.port &&
      hosts.has(url.hostname), 'Untrusted scanner download location.');
    const response = await fetch(url, { redirect: 'manual', signal });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const next = response.headers.get('location');
      await response.body?.cancel();
      requireReview(next, 'Missing scanner download location.');
      url = new URL(next, url);
      continue;
    }
    requireReview(response.status === 200, 'Scanner download failed.');
    return readBytes(response, 32 * 1024 * 1024);
  }
  requireReview(false, 'Too many scanner redirects.');
}

export async function screenFiles(files, getArchive = downloadArchive) {
  requireReview(process.platform === 'linux' && process.arch === 'x64', 'Scanner requires Linux x86-64.');
  const archive = await getArchive();
  requireReview(digest(archive) === archiveDigest, 'Scanner archive checksum mismatch.');
  const tar = gunzipSync(archive, { maxOutputLength: tarSize });
  const executable = tar.subarray(memberOffset, memberOffset + memberSize);
  requireReview(executable.length === memberSize && digest(executable) === binaryDigest,
    'Scanner executable verification failed.');

  const dir = await mkdtemp(join(tmpdir(), 'rizin-glm-'));
  try {
    const binary = join(dir, 'gitleaks');
    await writeFile(binary, executable, { mode: 0o700, flag: 'wx' });
    const env = { PATH: '', HOME: dir, LANG: 'C' };
    // Scan each file separately so an adjacent file cannot affect detection.
    // The empty working directory prevents repository-owned configuration.
    for (const file of files) {
      const input = [file.path, file.previous, file.patch].join('\n');
      const scanned = spawnSync(binary, ['stdin', '--ignore-gitleaks-allow', '--redact=100',
        '--no-banner', '--log-level=error', '--exit-code=17', '--timeout=15'], {
        cwd: dir, env, input, timeout: 20_000, stdio: ['pipe', 'ignore', 'ignore'],
      });
      requireReview(scanned.status !== 17, 'Review withheld by credential screening.');
      requireReview(scanned.status === 0, 'Credential screening did not complete.');
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
