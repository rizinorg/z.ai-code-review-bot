// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { github, model, readBytes } from '../src/network.mjs';

test('credentials go only to their respective origin and redirects are refused', async t => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    calls.push({ url, opts });
    return new Response('{}');
  });
  await github('/repos/rizinorg/rizin/pulls/1', 'gh-dummy');
  await github('/repos/rizinorg/rizin/pulls/1');
  await model('zai-dummy', 'policy', 'screened data');
  assert.equal(calls[0].url, 'https://api.github.com/repos/rizinorg/rizin/pulls/1');
  assert.equal(calls[0].opts.headers.Authorization, 'Bearer gh-dummy');
  assert.equal(calls[1].opts.headers.Authorization, undefined);
  const call = calls[2];
  assert.equal(call.url, 'https://api.z.ai/api/paas/v4/chat/completions');
  assert.equal(call.opts.headers.Authorization, 'Bearer zai-dummy');
  assert(!call.opts.body.includes('dummy'));
  const payload = JSON.parse(call.opts.body);
  assert.equal(payload.max_tokens, 1200);
  assert.equal(payload.tools, undefined);
  assert.deepEqual(payload.messages.map(m => m.content), ['policy', 'screened data']);
  assert(calls.every(c => c.opts.redirect === 'error' && c.opts.signal instanceof AbortSignal));
});

test('HTTP and decode errors do not disclose upstream response data', async t => {
  const fail = t.mock.method(globalThis, 'fetch', async () => new Response('dummy-secret', { status: 403 }));
  await assert.rejects(model('dummy', '', ''), e => e.message.includes('403') && !e.message.includes('dummy-secret'));
  assert.equal(fail.mock.callCount(), 1);
  fail.mock.mockImplementation(async () => new Response('dummy-secret'));
  await assert.rejects(github('/known'), /Invalid upstream JSON/);
  await assert.rejects(readBytes(new Response('123456'), 5), /size limit/);
});

test('invalid UTF-8 cannot silently change patch bytes before screening', async t => {
  const invalid = Uint8Array.of(0x22, 0xff, 0x22);
  t.mock.method(globalThis, 'fetch', async () => new Response(invalid));
  await assert.rejects(github('/known'), /Invalid upstream JSON/);
});

test('failed and oversized responses cancel the upstream stream', async t => {
  let cancelled = 0;
  const stream = () => new ReadableStream({
    pull(controller) { controller.enqueue(Uint8Array.of(1, 2, 3)); },
    cancel() { cancelled++; },
  });
  t.mock.method(globalThis, 'fetch', async () => new Response(stream(), { status: 503 }));
  await assert.rejects(github('/known'), /HTTP failure \(503\)/);
  await assert.rejects(readBytes(new Response(stream()), 4), /size limit/);
  assert.equal(cancelled, 2);
});
