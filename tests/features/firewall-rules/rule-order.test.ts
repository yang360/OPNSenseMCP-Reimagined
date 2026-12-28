// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import firewallRules from '../../../src/features/firewall-rules.js';
import { featureHarness } from '../../helpers/feature-harness.js';
import { RuleOrderResource, tierOf } from '../../../src/resources/firewall/rule-order.js';

describe('tierOf', () => {
  it.each([
    ['000001.1000001', 'automatic'], ['010000.0000003', 'automatic'], ['200000.0000002', 'floating'],
    ['300000.0000010', 'group'], ['300005.0000010', 'group'], ['600000.0000010', 'not applied'], ['400000.0000100', 'interface'], ['500000.1', 'other'], ['', 'other'],
  ])('%s -> %s', (so, tier) => expect(tierOf(so)).toBe(tier));
});

describe('RuleOrderResource', () => {
  const rows = [
    { uuid: 'iface-pass', sort_order: '400000.0000001', sequence: '1', enabled: '1', '%action': 'Pass', '%interface': 'IoT', description: 'iot pass' },
    { uuid: 'group-block', sort_order: '300000.0000050', sequence: '50', enabled: '1', '%action': 'Block', interface: 'trust_iot', description: 'group block' },
    { uuid: 'auto', sort_order: '000001.1', enabled: '1', action: 'block' },
    { uuid: 'other-iface', sort_order: '400000.0000002', sequence: '2', enabled: '1', '%interface': 'LAN', description: 'lan' },
  ];
  const client = {
    get search() { return this.post; },
    post: jest.fn(async () => ({ rows })),
    get: jest.fn(async () => ({ stats: { 'iface-pass': { packets: 0, states: 0 }, 'group-block': { packets: 12, states: 1 } } })),
  };

  it('orders by tier before sequence and drops automatic rules by default', async () => {
    const { rules } = await new RuleOrderResource(client as any).list();
    expect(rules.map(r => r.uuid)).toEqual(['group-block', 'iface-pass', 'other-iface']);
    expect(rules[0]).toMatchObject({ tier: 'group', packets: 12 });
  });

  it('filters to unused rules', async () => {
    expect((await new RuleOrderResource(client as any).list({ unusedOnly: true })).rules.map(x => x.uuid)).toEqual(['iface-pass']);
  });
});

describe('RuleOrderResource on 25.1.5 - 26.1.0', () => {
  it('fetches the single-interface rules that search_rule without an interface leaves out', async () => {
    const floating = { uuid: 'float', sort_order: '200000.0000001', enabled: '1', description: 'floating' };
    const wanRule = { uuid: 'wan-rule', sort_order: '400000.0000001', enabled: '1', description: 'on wan' };
    const post = jest.fn(async (_p: string, body: any) => ({ rows: body.interface === 'wan' ? [wanRule, floating] : [floating] }));
    const get = jest.fn(async (p: string) => p === '/firewall/filter/get'
      ? { filter: { rules: { rule: {
          float: { interface: { wan: { selected: 1 }, lan: { selected: 1 } } },
          'wan-rule': { interface: { wan: { value: 'WAN', selected: 1 }, lan: { value: 'LAN', selected: 0 } } },
        } } } }
      : { stats: {} });
    const { rules } = await new RuleOrderResource({ post, get, search: post } as any).list();
    expect(rules.map(r => r.uuid)).toEqual(['float', 'wan-rule']);
    expect(post.mock.calls.filter(([, b]: any) => b.interface === 'wan')).toHaveLength(1);
  });
});

describe('list_firewall_rule_order for one interface', () => {
  const row = (uuid: string, order: string, iface: string, name: string, extra = {}) => ({ uuid, sort_order: order, enabled: '1', interface: iface, '%interface': name, ...extra });
  const RULES = [
    row('everywhere', '200000.0000001', '', ''),
    row('float-dmz-guest', '200000.0000002', 'opt1,opt2', 'DMZ, Guest net'),
    row('float-lan', '200000.0000003', 'wan,lan', 'WAN, LAN'),
    row('float-inside', '200000.0000004', 'inside,wan', 'inside, WAN'),
    row('all-but-guest', '200000.0000005', 'opt2', 'Guest net', { interfacenot: '1' }),
    row('all-but-dmz', '200000.0000006', 'opt1', 'DMZ', { interfacenot: '1' }),
    row('group-inside', '300000.0000001', 'inside', 'inside'),
    row('group-servers', '300001.0000001', 'servers', 'servers'),
    row('group-vpn', '300010.0000001', 'wireguard', 'WireGuard (Group)'),
    row('dmz-own', '400000.0000001', 'opt1', 'DMZ'),
    row('guest-own', '400000.0000002', 'opt2', 'Guest net'),
    row('tunnel-own', '400000.0000003', 'opt3', 'Tunnel'),
  ];
  const OPTIONS = { wan: 'WAN', lan: 'LAN', opt1: 'DMZ', opt2: 'Guest net', opt3: 'Tunnel', inside: 'inside', servers: 'servers', wireguard: 'WireGuard (Group)' };
  const api = {
    'GET /firewall/filter/search_rule': { rows: RULES }, 'GET /firewall/filter/get': {}, 'GET /firewall/filter_util/rule_stats': { stats: {} },
    'GET /firewall/filter/getRule': { rule: { interface: Object.fromEntries(Object.entries(OPTIONS).map(([k, value]) => [k, { value, selected: 0 }])) } },
    'GET /firewall/group/searchItem': { rows: [
      { uuid: '00000000-0000-4000-8000-000000000001', ifname: 'inside', members: 'lan,opt1', '%members': 'LAN, DMZ' },
      { uuid: '00000000-0000-4000-8000-000000000002', ifname: 'servers', members: 'lan', '%members': 'LAN' },
      { uuid: 'wireguard', ifname: 'wireguard', members: '' },
    ] },
    'GET /interfaces/overview/interfacesInfo': { rows: [{ identifier: 'opt1', device: 'vlan01' }, { identifier: 'opt2', device: 'vlan02' }, { identifier: 'opt3', device: 'wg1' }] },
  };
  const ask = async (iface: string, allowed?: RegExp) => {
    const text = await featureHarness(firewallRules, { api, allowed }).text('list_firewall_rule_order', { interface: iface });
    try { return JSON.parse(text) as { rules: Array<{ uuid: string; position: number }>; note: string }; } catch { throw new Error(text); }
  };
  const names = async (iface: string) => (await ask(iface)).rules.map(r => r.uuid);

  it.each(['opt1', 'DMZ', 'dmz'])('%s: its own rules, floating ones that include it, and those of its groups', async iface => {
    expect(await names(iface)).toEqual(['everywhere', 'float-dmz-guest', 'float-inside', 'all-but-guest', 'group-inside', 'dmz-own']);
  });
  it('leaves out groups it is not in', async () => {
    expect(await names('Guest net')).toEqual(['everywhere', 'float-dmz-guest', 'all-but-dmz', 'guest-own']);
  });
  it('knows by its device that a tunnel is in the WireGuard group', async () => {
    expect(await names('opt3')).toEqual(['everywhere', 'all-but-guest', 'all-but-dmz', 'group-vpn', 'tunnel-own']);
    expect((await ask('opt3')).note).toMatch(/opt3 \(Tunnel\), which is in the interface group wireguard/);
  });
  it('takes a group', async () => {
    expect(await names('inside')).toEqual(['everywhere', 'float-inside', 'all-but-guest', 'all-but-dmz', 'group-inside']);
  });
  it('keeps the place a rule has among all rules', async () => {
    expect((await ask('opt1')).rules.at(-1)).toMatchObject({ uuid: 'dmz-own', position: 10 });
  });
  it('refuses an interface that does not exist, and names the ones that do', async () => {
    await expect(ask('opt9')).rejects.toThrow(/There is no interface "opt9"\. Known: .*opt1 \(DMZ\)/);
  });
  it('keeps group rules it cannot judge, and says so', async () => {
    const { rules, note } = await ask('opt2', /\/firewall\/filter/);
    expect(rules.map(r => r.uuid)).toEqual(expect.arrayContaining(['guest-own', 'group-inside', 'group-servers', 'group-vpn']));
    expect(rules.map(r => r.uuid)).not.toContain('dmz-own');
    expect(note).toMatch(/4 rule\(s\) on an interface group are included although/);
  });
});
