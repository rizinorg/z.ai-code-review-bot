// SPDX-License-Identifier: MIT
import { createHash } from 'node:crypto';

export class ReviewError extends Error {}
export function requireReview(condition, message) {
  if (!condition) throw new ReviewError(message);
}

export const MAX_FILES = 32;
export const MAX_PATCH_BYTES = 240_000;
export const MAX_FINDINGS = 16;
export const shaPattern = /^[0-9a-f]{40}$/;
export function digest(text) {
  return createHash('sha256').update(text).digest('hex');
}

// Only these maintainer-written messages can reach GitHub. The model picks a
// category and locations. Arbitrary model text never enters an Actions output.
export const categories = {
  bounds: 'Check that the access stays within the buffer on every path.',
  integer: 'Check the operand widths, sign conversions and arithmetic bounds.',
  lifetime: 'Check how long the referenced object remains valid.',
  ownership: 'Check ownership transfer and cleanup on success and failure.',
  nullability: 'Check that this value can be used when its producer fails or returns null.',
  initialization: 'Check that every path initializes the value before it is read.',
  parser: 'Check the input length and offset before consuming this field.',
  endian: 'Check byte order and alignment on each supported target.',
  portability: 'Check the platform and compiler assumptions at this line.',
  concurrency: 'Check synchronization and the lifetime of shared state.',
  error: 'Check how errors affect the return value and any partial updates.',
  logic: 'Check the branch condition or state transition against the intended behavior.',
};

function allowedPath(path) {
  if (typeof path !== 'string' || path.length > 220) return false;
  if (!/^(?:librz|binrz|test\/(?:unit|integration))\/[A-Za-z0-9_./-]+\.(?:c|h|cpp|hpp)$/.test(path)) return false;
  return path.split('/').every(part =>
    /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/.test(part) &&
    !/(?:secret|credential|private[-_]?key|embargo|advisory|security[-_]report)/i.test(part));
}

// In addition to Gitleaks, reject common credentials even when a fixture or
// a vendor rule suppresses a low-entropy example. Screen names and all lines.
export function screenText(text) {
  const signatures = [
    /(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,})/,
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    /\b(?:Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{8,}/i,
    /\b(?:api[_-]?key|(?:access|auth|refresh)[_-]?token|client[_-]?secret|password|passwd)\b["']?\s*[:=]\s*["'][^"'\r\n]{6,}["']/i,
    /\b[a-z][a-z0-9+.-]*:\/\/[^\s/@:]+:[^\s/@]+@/i,
  ];
  requireReview(!signatures.some(pattern => pattern.test(text)), 'Review withheld by credential screening.');
}

function parseHunks(patch, expectedAdds, expectedDeletes) {
  const added = [];
  let deletes = 0;
  let oldLeft = 0;
  let newLeft = 0;
  let nextLine = 0;
  let haveHunk = false;
  const lines = patch.split('\n');
  if (lines.at(-1) === '') lines.pop();
  for (const line of lines) {
    const hunk = /^@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@(?: .*)?$/.exec(line);
    if (hunk) {
      requireReview(!oldLeft && !newLeft, 'Incomplete diff hunk.');
      oldLeft = Number(hunk[2] ?? 1);
      nextLine = Number(hunk[3]);
      newLeft = Number(hunk[4] ?? 1);
      haveHunk = true;
      continue;
    }
    if (haveHunk && line === '\\ No newline at end of file') continue;
    requireReview(haveHunk && ['+', '-', ' '].includes(line[0]), 'Unrecognized diff.');
    if (line[0] !== '+') oldLeft--;
    if (line[0] === '-') deletes++;
    else {
      if (line[0] === '+') added.push(nextLine);
      nextLine++;
      newLeft--;
    }
    requireReview(oldLeft >= 0 && newLeft >= 0, 'Inconsistent diff hunk.');
  }
  requireReview(haveHunk && !oldLeft && !newLeft && added.length === expectedAdds &&
    deletes === expectedDeletes, 'Incomplete patch coverage.');
  return added;
}

export function prepareFiles(files, count) {
  requireReview(Array.isArray(files) && count > 0 && files.length === count && count <= MAX_FILES,
    'File count exceeded the pilot limit or changed.');
  const paths = new Set();
  let bytes = 0;
  return files.map(file => {
    requireReview(file && allowedPath(file.filename) && !paths.has(file.filename) &&
      ['added', 'modified', 'removed', 'renamed'].includes(file.status), 'Ineligible file or change type.');
    if (file.status === 'renamed' || file.previous_filename !== undefined) {
      requireReview(allowedPath(file.previous_filename), 'Ineligible previous filename.');
    }
    paths.add(file.filename);
    requireReview(typeof file.patch === 'string' && file.patch.length > 0 &&
      !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(file.patch),
      'Missing, binary or unsupported patch.');
    bytes += Buffer.byteLength(file.patch);
    requireReview(bytes <= MAX_PATCH_BYTES, 'Diff exceeds the review budget.');
    const patch = file.patch.replace(/\r\n/g, '\n');
    requireReview(!patch.includes('\r'), 'Unsupported line endings.');
    const added = parseHunks(patch, file.additions, file.deletions);
    const record = { path: file.filename, previous: file.previous_filename ?? null, status: file.status, patch, added };
    screenText([record.path, record.previous, patch].join('\n'));
    return record;
  });
}

export function parseFindings(raw, files) {
  requireReview(typeof raw === 'string' && Buffer.byteLength(raw) <= 4096, 'Invalid model output size.');
  let result;
  try { result = JSON.parse(raw); } catch { throw new ReviewError('Invalid model JSON.'); }
  requireReview(result && Object.keys(result).length === 1 && Array.isArray(result.findings) &&
    result.findings.length <= MAX_FINDINGS, 'Invalid findings envelope.');
  const seen = new Set();
  return result.findings.map(item => {
    requireReview(item && Object.keys(item).length === 4 &&
      ['file', 'line', 'category', 'related'].every(key => Object.hasOwn(item, key)) &&
      Number.isInteger(item.file) && typeof item.category === 'string' && Object.hasOwn(categories, item.category),
      'Invalid finding schema.');
    const file = files[item.file];
    requireReview(file && file.added.includes(item.line) && (item.related === null ||
      (item.related !== item.line && file.added.includes(item.related))), 'Finding outside the approved additions.');
    const key = [item.file, item.line, item.category].join('/');
    requireReview(!seen.has(key), 'Duplicate finding.');
    seen.add(key);
    return { file: item.file, line: item.line, category: item.category, related: item.related };
  });
}
