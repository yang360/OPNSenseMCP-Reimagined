// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

import { it, expect } from '@jest/globals';
import ssh from '../../../src/features/ssh.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const run = async (codes: number[], asked = codes.length) => featureHarness(ssh, { ssh: {
  executeBatch: async () => ({ success: codes.every(c => c === 0), totalDuration: 0, results: codes.map(exitCode => ({ success: exitCode === 0, exitCode, stdout: '0', stderr: '' })) }),
} as any }).text('ssh_batch_execute', { commands: Array.from({ length: asked }, () => 'grep -c x /tmp/y') });

it('ssh_batch_execute counts the commands that returned non-zero, and does not call the batch failed', async () => {
  expect(await run([0, 0])).toMatch(/^All 2 commands returned 0:/);
  const text = await run([0, 1, 1, 0]);
  expect(text).toMatch(/^2 of 4 commands returned non-zero or did not run:/);
  expect(text).not.toMatch(/failed/i);
  expect(await run([0, 1], 4)).toMatch(/^1 of 4 commands .*; stopped there, so 2 were not tried:/);
});
