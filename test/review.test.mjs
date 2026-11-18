// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { digest, parseFindings, prepareFiles, screenText } from '../src/policy.mjs';
import { readTarget, runStage } from '../src/review.mjs';

const head = 'a'.repeat(40);
const base = 'b'.repeat(40);
const repo = 'rizinorg/rizin';
const event = { sender: { type: 'User', login: 'reviewer' }, repository: { full_name: repo, private: false, visibility: 'public' },
  inputs: { pr: '13', head, base } };
const context = { GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_RUN_ATTEMPT: '1', GITHUB_REF: 'refs/heads/dev',
  GITHUB_REF_PROTECTED: 'true', GITHUB_API_URL: 'https://api.github.com', GITHUB_REPOSITORY: repo, GITHUB_ACTOR: 'reviewer' };
const target = readTarget(context, event);
const file = { filename: 'librz/arch/sample.c', status: 'modified', patch: '@@ -12,2 +12,3 @@\n context\n-old\n+first\n+second',
  additions: 2, deletions: 1 };
const finding = { file: 0, line: 13, related: 14, category: 'bounds' };
const provider = { choices: [{ finish_reason: 'stop', message: { content: JSON.stringify({ findings: [finding] }) } }] };

function fixture() {
  const h = {
    files: [structuredClone(file)], role: 'write', user: 'reviewer', modelCalls: 0, scans: 0, posts: [], requests: [],
    pr: { number: 13, state: 'open', draft: false, changed_files: 1, head: { sha: head, repo: { private: false } },
      base: { sha: base, ref: 'dev', repo: { full_name: repo, private: false } } },
    response: structuredClone(provider),
    io: {
      async model(key, system, user) {
        assert.equal(key, 'only-model-key');
        assert.equal(system.includes('concrete defects'), true);
        assert.equal(JSON.parse(user)[0].patch, h.files[0].patch);
        h.modelCalls++;
        return h.response;
      },
      async screenFiles() { h.scans++; },
      async github(path, token, body) {
        h.requests.push({ path, token });
        if (path.endsWith('/permission')) return { permission: h.role, user: { login: h.user } };
        if (path === '/repos/' + repo + '/pulls/13') return h.pr;
        if (path === '/repos/' + repo + '/compare/' + base + '...' + head + '?per_page=1&page=1') {
          assert.equal(token, undefined);
          const response = { base_commit: { sha: base }, files: h.files };
          h.afterCompare?.();
          return response;
        }
        if (path.endsWith('/reviews') && token === 'publisher') { h.posts.push(body); return { id: 31 }; }
        assert.fail('Unexpected GitHub route');
      },
    },
    async screen() { return (await runStage('screen', target, {}, h.io)).fingerprint; },
    async infer(fingerprint) {
      return (await runStage('infer', target, { REVIEW_FINGERPRINT: fingerprint, ZAI_API_KEY: 'only-model-key' }, h.io)).result;
    },
    async publish(fingerprint, result) {
      return runStage('publish', target, { REVIEW_FINGERPRINT: fingerprint, REVIEW_RESULT: result, REVIEW_GITHUB_TOKEN: 'publisher' }, h.io);
    },
  };
  return h;
}

test('one advisory-only review for the exact screened revision', async () => {
  const h = fixture();
  await runStage('authorize', target, { REVIEW_GITHUB_TOKEN: 'reader' }, h.io);
  const fingerprint = await h.screen();
  const result = await h.infer(fingerprint);
  await h.publish(fingerprint, result);
  assert.match(fingerprint, /^[0-9a-f]{64}$/);
  assert.equal(h.scans, 1);
  assert.equal(h.modelCalls, 1);
  assert.equal(h.posts.length, 1);
  assert.equal(h.posts[0].commit_id, head);
  assert.equal(h.posts[0].event, 'COMMENT');
  assert.deepEqual(h.posts[0].comments, [{ path: file.filename, line: 13, side: 'RIGHT',
    body: 'Check that the access stays within the buffer on every path. Also inspect line 14.' }]);
  assert(!result.includes('sample.c'));
  assert(!result.includes('context'));
  assert.deepEqual(new Set(h.requests.map(r => r.token)), new Set(['reader', undefined, 'publisher']));
});

test('valid completion with no findings stays advisory', async () => {
  const h = fixture();
  h.response.choices[0].message.content = '{"findings":[]}';
  const fingerprint = await h.screen();
  await h.publish(fingerprint, await h.infer(fingerprint));
  assert.equal(h.posts[0].comments.length, 0);
  assert.match(h.posts[0].body, /model reported no findings/);
});

test('only the first human dispatch on protected dev for a public repository is eligible', () => {
  for (const override of [{ GITHUB_EVENT_NAME: 'pull_request_target' }, { GITHUB_EVENT_NAME: 'issue_comment' },
    { GITHUB_RUN_ATTEMPT: '2' }, { GITHUB_REF_PROTECTED: 'false' }, { GITHUB_REF: 'refs/heads/topic' },
    { GITHUB_ACTOR: 'other' }, { GITHUB_REPOSITORY: 'another/repo' }]) {
    assert.throws(() => readTarget({ ...context, ...override }, event));
  }
  for (const overrides of [{ sender: { type: 'Bot', login: 'reviewer' } },
    { repository: { ...event.repository, private: true } }, { inputs: { ...event.inputs, pr: '-1' } },
    { inputs: { ...event.inputs, head: 'latest' } }]) assert.throws(() => readTarget(context, { ...event, ...overrides }));
});

test('authorization checks effective repository permission and identity', async () => {
  const h = fixture();
  for (const role of ['read', 'triage', 'none', undefined]) {
    h.role = role;
    await assert.rejects(runStage('authorize', target, { REVIEW_GITHUB_TOKEN: 'reader' }, h.io));
  }
  h.role = 'write'; h.user = 'somebody-else';
  await assert.rejects(runStage('authorize', target, { REVIEW_GITHUB_TOKEN: 'reader' }, h.io));
  assert.equal(h.modelCalls, 0);
});

test('raw detections anywhere in a hunk withhold the entire request', async () => {
  const marker = 'ghp_' + 'A'.repeat(36);
  for (const prefix of ['+first', '-old', ' context']) {
    const h = fixture();
    h.files[0].patch = file.patch.replace(prefix, prefix + marker);
    await assert.rejects(h.screen(), err => /credential/.test(err.message) && !err.message.includes(marker));
    assert.equal(h.modelCalls, 0);
    assert.equal(h.posts.length, 0);
  }
  assert.throws(() => screenText('api_key = "example12345"'));
});

test('private, closed, stale and draft requests stop before model access', async () => {
  for (const edit of [pr => { pr.state = 'closed'; }, pr => { pr.draft = true; },
    pr => { pr.head.sha = base; }, pr => { pr.base.sha = head; },
    pr => { pr.base.repo.private = true; }, pr => { pr.head.repo = null; }, pr => { pr.head.repo.private = true; }]) {
    const h = fixture();
    edit(h.pr);
    await assert.rejects(h.infer('unused'));
    assert.equal(h.modelCalls, 0);
  }
});

test('scanner, fingerprint, budget and service failures cannot publish a review', async () => {
  const h = fixture();
  h.io.screenFiles = async () => { throw Error('scanner unavailable'); };
  await assert.rejects(h.screen());
  await assert.rejects(h.infer(''));
  await assert.rejects(h.infer(digest('different content')));
  assert.equal(h.modelCalls, 0);
  const good = fixture();
  const fingerprint = await good.screen();
  good.files[0].patch = file.patch.replace('first', 'updated');
  await assert.rejects(good.infer(fingerprint));
  assert.equal(good.modelCalls, 0);
  good.files[0].patch = file.patch;
  good.io.model = async () => { good.modelCalls++; throw Error('service unavailable'); };
  await assert.rejects(good.infer(fingerprint));
  assert.equal(good.modelCalls, 1);
  assert.equal(good.posts.length, 0);
});

test('a head or base change during retrieval blocks inference and publishing', async () => {
  for (const ref of ['head', 'base']) {
    const h = fixture();
    const fingerprint = await h.screen();
    h.afterCompare = () => { h.pr[ref].sha = 'd'.repeat(40); };
    await assert.rejects(h.infer(fingerprint));
    assert.equal(h.modelCalls, 0);
    h.pr[ref].sha = target[ref];
    await assert.rejects(h.publish(fingerprint, '{"findings":[]}'));
    assert.equal(h.posts.length, 0);
  }
});

test('malformed, out-of-diff, unsolicited text and incomplete model replies stop publication', async () => {
  const files = prepareFiles([file], 1);
  for (const contents of ['null', '{}', 'not JSON', '{"findings": null}', '{"findings":[],"note":"text"}',
    ...[{ ...finding, line: 12 }, { ...finding, file: 1 }, { ...finding, related: 999 },
      { ...finding, category: 'constructor' }, { ...finding, text: 'model prose' }].map(
      f => JSON.stringify({ findings: [f] })), JSON.stringify({ findings: [finding, finding] })]) {
    assert.throws(() => parseFindings(contents, files));
    const h = fixture(); const fp = await h.screen();
    await assert.rejects(h.publish(fp, contents));
    assert.equal(h.posts.length, 0);
  }
  for (const choice of [{ finish_reason: 'length', message: { content: '{"findings":[]}' } },
    { finish_reason: 'stop', message: { refusal: 'refused', content: '{"findings":[]}' } }]) {
    const h = fixture(); h.response = { choices: [choice] };
    await assert.rejects(h.infer(await h.screen()));
  }
});
