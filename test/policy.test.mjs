// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import test from 'node:test';
import { prepareFiles, parseFindings } from '../src/policy.mjs';

const file = { filename: 'librz/arch/sample.c', status: 'modified', patch: '@@ -12,2 +12,3 @@\n context\n-old\n+first\n+second',
  additions: 2, deletions: 1 };

test('the whole PR must have eligible old and new paths and complete patches', () => {
  const valid = prepareFiles([file], 1);
  assert.deepEqual(valid[0].added, [13, 14]);
  for (const change of [{ filename: '.github/workflows/ci.yml' }, { filename: 'librz/x/../test.c' },
    { filename: 'librz/x/config.secret.h' }, { filename: 'librz/x/.tmp.c' }, { patch: null },
    { previous_filename: 'private/data.c', status: 'renamed' }, { status: 'renamed' },
    { patch: '@@ -12,2 +12,3 @@\n context\n-old\n+first' }, { additions: 1 }, { deletions: 0 },
    { patch: file.patch + '\n+' + 'a'.repeat(25000) }]) {
    assert.throws(() => prepareFiles([{ ...file, ...change }], 1));
  }
  assert.throws(() => prepareFiles([file, file], 2));
  assert.throws(() => prepareFiles([file], 2));
  const many = Array.from({ length: 13 }, (_, i) => ({ ...file, filename: 'librz/m' + i + '.c' }));
  assert.throws(() => prepareFiles(many, many.length));
  assert.equal(prepareFiles([{ ...file, status: 'renamed', previous_filename: 'binrz/old.c' }], 1).length, 1);
  const multi = { ...file, patch: '@@ -0,0 +1 @@\n+a\n@@ -20 +21 @@ f\n-old\n+new\n\\ No newline at end of file' };
  assert.deepEqual(prepareFiles([multi], 1)[0].added, [1, 21]);
});

test('published findings require exactly the four named fields and an added line', () => {
  const files = prepareFiles([file], 1);
  const parse = item => parseFindings(JSON.stringify({ findings: [item] }), files);
  const valid = { file: 0, line: 13, category: 'bounds', related: null };
  assert.deepEqual(parse(valid), [valid]);
  for (const item of [null, { ...valid, line: 12 }, { ...valid, extra: 1 },
    { file: 0, line: 13, 'category,related': 'bounds' }]) {
    assert.throws(() => parse(item));
  }
});
