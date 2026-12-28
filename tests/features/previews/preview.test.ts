// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

// Rules, NAT and aliases show a change and send nothing until confirm=true.
import { describe, it, expect, jest } from '@jest/globals';
import aliases from '../../../src/features/firewall-aliases.js';
import nat from '../../../src/features/nat.js';
import rules from '../../../src/features/firewall-rules.js';
import { defineFeature } from '../../../src/features/define.js';
import { registerFeatures } from '../../../src/features/registry.js';
import SSHExecutor from '../../../src/resources/ssh/executor.js';
import { previewScope, type PlannedRequest } from '../../../src/utils/preview.js';
import { featureHarness } from '../../helpers/feature-harness.js';
import { fakeRules, id } from '../../helpers/fake-rules.js';

const NEW = { action: 'block', interface: 'lan', direction: 'in', protocol: 'any', source: 'any', destination: 'any' };
const sent = (h: ReturnType<typeof featureHarness>) => h.requests.filter(r => r.method !== 'GET').map(r => r.path);
const EXISTING: Parameters<typeof fakeRules>[0] = [[1, 'lan', 100], [2, 'lan', 200], [3, 'lan', 201]];
const PF = id(501);
const OUT = id(502);
const ALIAS = id(503);
const NAT_API = {
  'GET /firewall/source_nat/search_rule': { rows: [{ uuid: OUT, enabled: '1', interface: 'wan', source_net: 'lan', description: 'lan out' }] },
  'GET /firewall/d_nat/search_rule': { rows: [{ uuid: PF, disabled: '0', interface: 'wan', protocol: 'tcp', 'destination.network': 'wanip', 'destination.port': '443', target: '192.0.2.10', 'local-port': '443', log: '1', natreflection: 'purenat', pass: 'rule', descr: 'web' }] },
  'GET /firewall/source_nat/get': { filter: { general: { snat_mode: { hybrid: { selected: 1 }, automatic: { selected: 0 } } } } },
  'GET /firewall/d_nat/get_rule': { rule: { interface: { wan: { value: 'WAN' }, lan: { value: 'LAN' }, opt1: { value: 'DMZ' }, trusted: { value: 'trusted' } } } },
  'POST /firewall/d_nat/add_rule': { result: 'saved', uuid: PF }, 'POST /firewall/d_nat/apply': { status: 'OK' },
  [`POST /firewall/d_nat/del_rule/${PF}`]: { result: 'deleted' },
};
const ALIAS_API = {
  'GET /firewall/alias/getAliasUUID/cams': { uuid: ALIAS }, 'GET /firewall/alias/getAliasUUID/fresh': [],
  [`GET /firewall/alias/getItem/${ALIAS}`]: { alias: { enabled: '1', name: 'cams', type: { host: { value: 'Host', selected: 1 } }, description: 'cameras',
    content: { '192.0.2.1': { value: '192.0.2.1', selected: 1 }, '192.0.2.2': { value: '192.0.2.2', selected: 1 } } } },
};

describe('which tools preview', () => {
  const previewed = [rules, nat, aliases].flatMap(f => registerFeatures([f])).filter(t => t.definition.inputSchema.properties?.confirm).map(t => t.definition.name);

  it('every tool that changes rules, NAT or stored aliases', () => {
    const writes = [rules, nat, aliases].flatMap(f => registerFeatures([f])).filter(t => t.writes === 'firewall').map(t => t.definition.name);
    // Categories only label rules, and alias_table_* are for blocking an address right now.
    expect(writes.filter(n => !previewed.includes(n)).sort()).toEqual(
      ['alias_table_add', 'alias_table_flush', 'alias_table_remove', 'create_firewall_category', 'delete_firewall_category']);
  });

  it('says so in the description', () => {
    const [tool] = registerFeatures([aliases]).filter(t => t.definition.name === 'create_firewall_alias');
    expect(tool.definition.description).toMatch(/alias_table_add\. Shows the change first; confirm=true applies it\.$/);
  });

  it('refuses a preview on a tool that changes nothing, or that has its own confirm', () => {
    const tool = (over: object) => [defineFeature({ name: 'x', title: 'X', resources: () => ({}), tools: [{
      name: 'x', description: 'x', inputSchema: { type: 'object', properties: {} }, writes: 'firewall', json: async () => 1, preview: async () => ({ action: '', effect: '' }), ...over,
    } as any] })];
    expect(() => registerFeatures(tool({ writes: 'none' }))).toThrow(/does not change the firewall/);
    expect(() => registerFeatures(tool({ inputSchema: { type: 'object', properties: { confirm: {} } } }))).toThrow(/confirm is added/);
  });
});

describe.each<[string, any, any, Record<string, unknown>]>([
  ['create_firewall_rule', rules, () => fakeRules(EXISTING).api, NEW],
  ['create_firewall_preset', rules, () => fakeRules(EXISTING).api, { preset: 'block-all', interface: 'DMZ' }],
  ['update_firewall_rule', rules, () => fakeRules(EXISTING).api, { uuid: id(1), description: 'x' }],
  ['delete_firewall_rule', rules, () => fakeRules(EXISTING).api, { uuid: id(1) }],
  ['toggle_firewall_rule', rules, () => fakeRules(EXISTING).api, { uuid: id(1) }],
  ['toggle_firewall_rule_log', rules, () => fakeRules(EXISTING).api, { uuid: id(1), enable: true }],
  ['move_firewall_rule', rules, () => fakeRules(EXISTING).api, { uuid: id(1), before: id(3) }],
  ['nat_set_mode', nat, () => NAT_API, { mode: 'automatic' }],
  ['nat_create_outbound_rule', nat, () => NAT_API, { interface: 'wan', source_net: 'lan', destination_net: 'any' }],
  ['nat_delete_outbound_rule', nat, () => NAT_API, { description: 'lan out' }],
  ['nat_create_port_forward', nat, () => NAT_API, { interface: 'wan', protocol: 'tcp', destination_port: '443', target: '192.0.2.10' }],
  ['nat_delete_port_forward', nat, () => NAT_API, { uuid: PF }],
  ['nat_apply_changes', nat, () => NAT_API, {}],
  ['create_firewall_alias', aliases, () => ALIAS_API, { name: 'fresh', type: 'host', content: ['192.0.2.9'] }],
  ['update_firewall_alias', aliases, () => ALIAS_API, { alias: 'cams', addEntries: ['192.0.2.3'] }],
  ['delete_firewall_alias', aliases, () => ALIAS_API, { alias: 'cams' }],
])('%s', (name, feature, api, args) => {
  it.each([[{}], [{ confirm: false }]])('sends no write with %j', async extra => {
    const h = featureHarness(feature, { api: api() });
    const answer = JSON.parse(await h.text(name, { ...args, ...extra }));
    expect(answer).toMatchObject({ preview: true, action: expect.any(String), effect: expect.stringMatching(/live at once/), next: expect.stringMatching(/confirm=true/) });
    expect(sent(h)).toEqual([]);
  });
  it('is a dry run, not a preview, with confirm in dry-run mode', async () => {
    const h = featureHarness(feature, { api: api(), dryRun: true });
    expect(await h.text(name, { ...args, confirm: true })).not.toContain('"preview"');
    expect(sent(h)).toEqual([]);
  });
  it('is refused in read-only mode', async () => {
    const h = featureHarness(feature, { api: api(), readOnly: true });
    expect(await h.text(name, args)).toMatch(/read-only mode/);
    expect(sent(h)).toEqual([]);
  });
});

describe('what a rule preview shows', () => {
  const preview = async (name: string, args: Record<string, unknown>) => JSON.parse(await featureHarness(rules, { api: fakeRules(EXISTING).api }).text(name, args));

  it('the whole rule, before and after, with interface names', async () => {
    const p = await preview('update_firewall_rule', { uuid: id(1), interface: 'DMZ', log: true });
    expect(p.before).toMatchObject({ uuid: id(1), interface: 'lan (LAN)', description: 'rule 1', enabled: '1' });
    expect(p.after).toMatchObject({ uuid: id(1), interface: 'opt1 (DMZ)', description: 'rule 1', log: '1' });
  });
  it('null for what is not there', async () => {
    expect(await preview('create_firewall_rule', NEW)).toMatchObject({ before: null, after: { action: 'block', interface: 'lan (LAN)' } });
    expect(await preview('delete_firewall_rule', { uuid: id(2) })).toMatchObject({ before: { description: 'rule 2' }, after: null });
  });
  it('that a rule is floating, IPv4 only, or has addresses of the other family', async () => {
    const { interface: _lan, ...floating } = NEW;
    const p = await preview('create_firewall_rule', { ...floating, floating: true, destination: '2001:db8::1' });
    expect(p.after.interface).toBe('every interface (floating)');
    expect(p.warnings.join('\n')).toMatch(/IPv4 only[\s\S]*floating rule[\s\S]*2001:db8::1 is an IPv6 address, so ipprotocol must be inet6/);
  });
  it('the rules a move renumbers, by their sequence', async () => {
    const p = await preview('move_firewall_rule', { uuid: id(1), before: id(3) });
    expect(p.before).toContainEqual({ uuid: id(1), description: 'rule 1', sequence: '100' });
    expect(p.after).toHaveLength(p.before.length);
    expect(p.warnings.join()).toMatch(/other rule/);
  });
  it('refuses a rule that is not there', async () => {
    const h = featureHarness(rules, { api: { [`GET /firewall/filter/getRule/${id(9)}`]: [] } });
    expect(await h.text('delete_firewall_rule', { uuid: id(9) })).toMatch(/not found/);
  });
  it('says when there is nothing to change', async () => {
    expect((await preview('update_firewall_rule', { uuid: id(1) })).next).toMatch(/Nothing to change/);
    expect((await preview('move_firewall_rule', { uuid: id(1), before: id(2) })).next).toMatch(/Nothing to change/);
  });
});

describe('what alias and NAT previews show', () => {
  it('the entries an alias gains and loses', async () => {
    const p = JSON.parse(await featureHarness(aliases, { api: ALIAS_API }).text('update_firewall_alias', { alias: 'cams', addEntries: ['192.0.2.3'], removeEntries: ['192.0.2.1'] }));
    expect(p).toMatchObject({ before: { entries: 2 }, after: { content: ['192.0.2.2', '192.0.2.3'], added: ['192.0.2.3'], removed: ['192.0.2.1'] } });
  });
  it('an empty alias, a name in use, a long list', async () => {
    const h = featureHarness(aliases, { api: ALIAS_API });
    expect(JSON.parse(await h.text('update_firewall_alias', { alias: 'cams', content: [] })).warnings[0]).toMatch(/will be empty/);
    expect(await h.text('create_firewall_alias', { name: 'cams', type: 'host' })).toMatch(/already an alias called cams/);
    const long = JSON.parse(await h.text('create_firewall_alias', { name: 'fresh', type: 'host', content: Array.from({ length: 60 }, (_, i) => `198.51.100.${i}`) }));
    expect(long.after.entries).toBe(60);
    expect(long.after.content.at(-1)).toBe('... and 10 more');
  });
  it('the present NAT mode and what the new one does', async () => {
    const p = JSON.parse(await featureHarness(nat, { api: NAT_API }).text('nat_set_mode', { mode: 'advanced' }));
    expect(p).toMatchObject({ before: { mode: 'hybrid' }, after: { mode: 'manual' }, warnings: [expect.stringMatching(/lose Internet access/)] });
  });
  it('the NAT rule that goes', async () => {
    const h = featureHarness(nat, { api: NAT_API });
    expect(JSON.parse(await h.text('nat_delete_port_forward', { uuid: 'web' })).before).toMatchObject({ uuid: PF, log: '1', nat_reflection: 'enable', filter_rule: 'rule' });
    expect(await h.text('nat_delete_port_forward', { uuid: id(999) })).toMatch(/No port forward .* is listed/);
  });
});

describe('SSH in a preview', () => {
  it('holds back commands and scripts that change something', async () => {
    const ssh = new SSHExecutor({ host: '192.0.2.1', username: 'u', password: 'p' } as any);
    const connect = jest.spyOn(ssh, 'connect').mockRejectedValue(new Error('must not connect') as never);
    const planned: PlannedRequest[] = [];
    await previewScope.run({ planned }, async () => {
      expect((await ssh.execute('configctl filter reload')).stdout).toMatch(/^DRY RUN/);
      expect((await ssh.runScript('/usr/local/bin/php', 'x', { mutating: true })).stdout).toMatch(/^DRY RUN/);
      expect((await ssh.backupConfig('a.xml')).stdout).toMatch(/^DRY RUN/);
    });
    expect(planned.map(p => p.method)).toEqual(['SSH', 'SSH', 'SSH']);
    expect(connect).not.toHaveBeenCalled();
  });
});
