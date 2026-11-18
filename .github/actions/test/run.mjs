// SPDX-License-Identifier: MIT
import { spawnSync } from 'node:child_process';

// Use the interpreter GitHub selected for the action, including its exact patch version.
const result = spawnSync(process.execPath, ['--test', 'test/*.test.mjs'], { stdio: 'inherit' });
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
