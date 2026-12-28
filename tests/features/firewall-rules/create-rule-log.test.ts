// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

import { it, expect } from '@jest/globals';
import firewallRules from '../../../src/features/firewall-rules.js';
import { featureHarness } from '../../helpers/feature-harness.js';

it.each([[{ log: true }, '1'], [{ log: false }, '0'], [{}, '0']])('create_firewall_rule with %j sends log=%s', async (extra, log) => {
  const h = featureHarness(firewallRules, { api: { 'POST /firewall/filter/addRule': { result: 'saved', uuid: 'u' }, 'POST /firewall/filter/apply': { status: 'ok' } } });
  await h.text('create_firewall_rule', { confirm: true, action: 'pass', interface: 'lan', direction: 'in', protocol: 'any', source: 'any', destination: 'any', ...extra });
  expect(h.requests.find(r => r.path === '/firewall/filter/addRule')?.body.rule.log).toBe(log);
});
