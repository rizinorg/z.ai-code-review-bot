// SPDX-License-Identifier: MIT
import { appendFile, readFile } from 'node:fs/promises';
import { readTarget, runStage } from './review.mjs';
import { ReviewError } from './policy.mjs';

try {
  const event = JSON.parse(await readFile(process.env.GITHUB_EVENT_PATH, 'utf8'));
  const target = readTarget(process.env, event);
  const outputs = await runStage(process.env.INPUT_STAGE, target, process.env);
  for (const [name, value] of Object.entries(outputs)) {
    await appendFile(process.env.GITHUB_OUTPUT, name + '=' + value + '\n');
  }
} catch (err) {
  // Remote errors and input data can contain credentials or workflow commands.
  console.error(err instanceof ReviewError ? err.message : 'Review stopped after an I/O or service failure.');
  process.exitCode = 1;
}
