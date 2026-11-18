// SPDX-License-Identifier: MIT
import { requireReview, ReviewError } from './policy.mjs';

export async function readBytes(response, limit) {
  requireReview(response.body, 'Upstream response has no body.');
  const chunks = [];
  let total = 0;
  for await (const chunk of response.body) {
    total += chunk.byteLength;
    requireReview(total <= limit, 'Upstream response exceeds its size limit.');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

export async function requestJson(url, options, limit) {
  const response = await fetch(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(60_000) });
  if (!response.ok) {
    await response.body?.cancel();
    throw new ReviewError('Upstream HTTP failure (' + response.status + ').');
  }
  const bytes = await readBytes(response, limit);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new ReviewError('Invalid upstream JSON.');
  }
}

export function github(path, token, body) {
  const headers = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
  if (token) headers.Authorization = 'Bearer ' + token;
  const options = { headers };
  if (body !== undefined) {
    options.method = 'POST';
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  return requestJson('https://api.github.com' + path, options, 1_000_000);
}

export function model(key, system, user) {
  requireReview(typeof key === 'string' && key.trim() !== '', 'Missing standard Model API key.');
  return requestJson('https://api.z.ai/api/paas/v4/chat/completions', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'glm-5.3', max_tokens: 1200, thinking: { type: 'disabled' },
      response_format: { type: 'json_object' },
      messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
    }),
  }, 32_768);
}
