// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

// nat_create_port_forward: source, destination, family, logging, reflection and the filter rule.
import { describe, it, expect, jest } from '@jest/globals';
import nat from '../../../src/features/nat.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const UUID = '00000000-0000-4000-8000-000000000001';
const API = {
  'GET /firewall/d_nat/search_rule': { rows: [] },
  'GET /firewall/d_nat/get_rule': { rule: { interface: { wan: { value: 'Uplink' }, lan: { value: 'LAN' }, opt1: { value: 'DMZ' }, trusted: { value: 'trusted' } } } },
  'POST /firewall/d_nat/add_rule': { result: 'saved', uuid: UUID }, 'POST /firewall/d_nat/apply': { status: 'OK' },
};
const BASE = { interface: 'wan', protocol: 'tcp', destination_port: '443', target: '192.0.2.10' };
async function create(args: Record<string, unknown>) {
  const h = featureHarness(nat, { api: API });
  const text = await h.text('nat_create_port_forward', { ...BASE, confirm: true, ...args });
  return { text, sent: h.requests.find(r => r.path.endsWith('/add_rule'))?.body.rule };
}
const preview = async (args: Record<string, unknown>) => JSON.parse(await featureHarness(nat, { api: API }).text('nat_create_port_forward', { ...BASE, ...args }));

describe('nat_create_port_forward', () => {
  it('sends what it always did when no option is given', async () => {
    expect((await create({ description: 'web' })).sent).toEqual({
      disabled: '0', interface: 'wan', ipprotocol: 'inet', protocol: 'tcp', source: { network: 'any' }, destination: { network: 'wanip', port: '443' },
      target: '192.0.2.10', 'local-port': '443', log: '0', descr: 'web',
    });
  });

  it('sends every option', async () => {
    const { sent } = await create({
      interface: 'dmz', source_net: 'cams', source_not: true, source_port: '1024-65535', destination_net: 'dns_servers', destination_not: true,
      log: true, nat_reflection: 'enable', filter_rule: 'rule', enabled: '0',
    });
    expect(sent).toMatchObject({
      disabled: '1', interface: 'opt1', source: { network: 'cams', not: '1', port: '1024-65535' }, destination: { network: 'dns_servers', not: '1', port: '443' },
      log: '1', natreflection: 'purenat', pass: 'rule',
    });
    expect((await create({ nat_reflection: 'disable', filter_rule: 'pass' })).sent).toMatchObject({ natreflection: 'disable', pass: 'pass' });
  });

  it('takes the interface by name, for the default destination too', async () => {
    expect((await create({ interface: 'Uplink' })).sent).toMatchObject({ interface: 'wan', destination: { network: 'wanip' } });
    expect((await create({ interface: 'nope' })).text).toMatch(/There is no interface "nope"/);
  });

  it('needs a destination for a group or several interfaces', async () => {
    expect((await create({ interface: 'trusted' })).text).toMatch(/destination_net is required/);
    expect((await create({ interface: 'wan,lan' })).text).toMatch(/destination_net is required/);
    expect((await create({ interface: 'wan,lan', destination_net: '198.51.100.1' })).sent).toMatchObject({ interface: 'wan,lan' });
  });

  it('follows the family of the addresses, and refuses a mix', async () => {
    expect((await create({ target: '2001:db8::10' })).sent.ipprotocol).toBe('inet6');
    expect((await create({ target: 'web_server', destination_net: '2001:db8::1' })).sent.ipprotocol).toBe('inet6');
    const mixed = await create({ target: '2001:db8::10', source_net: '192.0.2.0/24' });
    expect(mixed.text).toMatch(/192\.0\.2\.0\/24 is not an IPv6 address/);
    expect(mixed.sent).toBeUndefined();
    expect((await create({ target: '2001:db8::10', ipprotocol: 'inet' })).text).toMatch(/not an IPv4 address/);
  });

  it('previews the forward as it is listed, and what the filter does with it', async () => {
    const none = await preview({ source_net: 'cams', source_not: true });
    expect(none.after).toMatchObject({ enabled: '1', interface: 'wan', source_net: '!cams', destination_net: 'wanip', filter_rule: 'none', nat_reflection: 'default', log: '0' });
    expect(none.after).not.toHaveProperty('uuid');
    expect(none.warnings[0]).toMatch(/stays blocked until a rule.*passes tcp to 192\.0\.2\.10:443/);
    expect((await preview({ filter_rule: 'rule', local_port: '8443' })).warnings[0]).toMatch(/192\.0\.2\.10:8443.*after all other rules/);
    expect((await preview({ filter_rule: 'pass' })).warnings[0]).toMatch(/skips the firewall rules/);
  });
});

describe('before 26.1, over SSH', () => {
  const runScript = jest.fn(async () => ({ success: true, stdout: '{"ok":true,"id":"#1"}', stderr: '', exitCode: 0 }));
  const h = () => featureHarness(nat, { ssh: { runScript } as any });

  it('refuses what the helper cannot write', async () => {
    const text = await h().text('nat_create_port_forward', { ...BASE, confirm: true, description: 'web', source_port: '1', nat_reflection: 'enable', filter_rule: 'rule', ipprotocol: 'inet6' });
    expect(text).toMatch(/source_port, ipprotocol, nat_reflection, filter_rule: needs OPNsense 26\.1/);
    expect(runScript).not.toHaveBeenCalled();
  });
  it('still creates a plain one', async () => {
    expect(await h().text('nat_create_port_forward', { ...BASE, confirm: true, description: 'web', filter_rule: 'pass' })).toContain('#1');
  });
});
