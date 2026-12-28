// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

// update_firewall_rule: action and protocol, and the settings that stop a protocol from fitting.
import { describe, it, expect } from '@jest/globals';
import rules from '../../../src/features/firewall-rules.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const UUID = '00000000-0000-4000-8000-000000000001';
const opt = (selected: string, ...all: string[]) => Object.fromEntries([selected, ...all].map(k => [k, { value: k, selected: k === selected ? 1 : 0 }]));
const PROTOCOLS = ['any', 'TCP', 'UDP', 'TCP/UDP', 'ICMP', 'IPV6-ICMP', 'ESP'];

async function update(stored: Record<string, unknown>, args: Record<string, unknown>) {
  const { protocol = 'TCP', ...rest } = stored;
  const rule = { enabled: '1', action: opt('pass', 'block'), protocol: opt(protocol as string, ...PROTOCOLS), ipprotocol: opt('inet'), source_port: '', destination_port: '', ...rest };
  const h = featureHarness(rules, { api: {
    'GET /firewall/filter/getRule': { rule }, [`GET /firewall/filter/getRule/${UUID}`]: { rule },
    [`POST /firewall/filter/setRule/${UUID}`]: { result: 'saved' }, 'POST /firewall/filter/apply': { status: 'ok' },
  } });
  const text = await h.text('update_firewall_rule', { uuid: UUID, confirm: true, ...args });
  return { text, sent: h.requests.find(r => r.path.includes('setRule'))?.body.rule };
}

describe('update_firewall_rule', () => {
  it.each([[{ action: 'reject' }, { action: 'reject' }], [{ protocol: 'udp' }, { protocol: 'UDP' }], [{ protocol: 'tcp/udp' }, { protocol: 'TCP/UDP' }],
    [{ protocol: 'icmpv6' }, { protocol: 'IPV6-ICMP' }], [{ protocol: 'Any' }, { protocol: 'any' }]])('%j sends %j', async (args, sent) => {
    expect((await update({}, args)).sent).toEqual(sent);
  });

  it('refuses a protocol without ports while the rule has any, unless they go too', async () => {
    const refused = await update({ destination_port: '443' }, { protocol: 'icmp' });
    expect(refused.text).toMatch(/Nothing was changed: the rule has the destination port 443.*Set destinationPort to ""/);
    expect(refused.sent).toBeUndefined();
    expect((await update({ destination_port: '443' }, { protocol: 'icmp', destinationPort: '' })).sent).toEqual({ protocol: 'ICMP', destination_port: '' });
  });

  it('refuses a port on a rule whose protocol has none', async () => {
    expect((await update({ protocol: 'any' }, { sourcePort: '53' })).text).toMatch(/source port 53.*not any/);
  });

  it.each([
    [{ protocol: 'ICMP', icmptype: opt('echoreq') }, 'udp', /ICMP type echoreq/],
    [{ protocol: 'IPV6-ICMP', icmp6type: opt('echoreq') }, 'tcp', /ICMPv6 type echoreq/],
    [{ 'max-src-conn': '10' }, 'udp', /TCP only \(max-src-conn\)/],
  ])('refuses to leave settings behind that do not fit: %j', async (stored, protocol, message) => {
    const { text, sent } = await update(stored, { protocol });
    expect(text).toMatch(message);
    expect(sent).toBeUndefined();
  });

  it('refuses a protocol OPNsense does not have', async () => {
    expect((await update({}, { protocol: 'tpc' })).text).toMatch(/There is no protocol "tpc"/);
  });

  it('leaves other changes to a rule alone, whatever its settings', async () => {
    expect((await update({ protocol: 'any', destination_port: '443' }, { enabled: false })).sent).toEqual({ enabled: '0' });
  });
});
