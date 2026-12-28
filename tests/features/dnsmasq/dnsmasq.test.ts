// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

import { describe, it, expect } from '@jest/globals';
import dnsmasq from '../../../src/features/dnsmasq.js';
import { featureHarness, type HarnessOptions } from '../../helpers/feature-harness.js';

// One row holding IPv4, partial IPv6 and a DUID, as a dual-stack host has it.
const HV = {
  uuid: 'hv', host: 'hv', domain: 'example.net', ip: '192.0.2.10,::17', hwaddr: '00:00:5E:00:53:01', client_id: '00:01:aa:bb', set_tag: 't-1',
  '%set_tag': 'servers', lease_time: '', ignore: '0', descr: 'Hypervisor', comments: 'keep', aliases: 'alias.example.net', cnames: 'c.example.net',
};
const CAM = { uuid: 'cam', host: 'cam', domain: '', ip: '192.0.2.11', hwaddr: '00:00:5e:00:53:02', client_id: '', set_tag: '', lease_time: '600', ignore: '0', descr: '' };
const DNS_ONLY = { uuid: 'dns', host: 'www', domain: 'example.net', ip: '192.0.2.99', hwaddr: '', client_id: '' };
const LAN = { uuid: 'r-lan', interface: 'lan', '%interface': 'LAN', start_addr: '192.0.2.100', end_addr: '192.0.2.199', mode: '', ra_mode: '', set_tag: '' };
const LAN6 = { uuid: 'r-lan6', interface: 'lan', '%interface': 'LAN', start_addr: '::1000', end_addr: '::ffff', constructor: 'lan', mode: 'static', ra_mode: 'slaac,ra-names', set_tag: '' };

/** A dnsmasq that remembers what is saved. */
function setup(opts: Partial<HarnessOptions> = {}) {
  const hosts: any[] = structuredClone([HV, CAM, DNS_ONLY]);
  const ranges: any[] = structuredClone([LAN, LAN6]);
  const S = '/dnsmasq/settings';
  const crud = (name: string, list: any[]) => ({
    [`GET ${S}/search_${name}`]: () => ({ rows: list }),
    [`POST ${S}/add_${name}`]: (b: any) => { list.push({ uuid: 'new', ...b[name] }); return { result: 'saved', uuid: 'new' }; },
    ...Object.fromEntries(list.flatMap(x => [
      [`POST ${S}/set_${name}/${x.uuid}`, (b: any) => { Object.assign(x, b[name]); return { result: 'saved' }; }],
      [`POST ${S}/del_${name}/${x.uuid}`, () => { list.splice(list.indexOf(x), 1); return { result: 'deleted' }; }],
    ])),
  });
  const h = featureHarness(dnsmasq, {
    ...opts,
    api: {
      ...crud('host', hosts), ...crud('range', ranges),
      'GET /dnsmasq/leases/search': { rows: [{ address: '192.0.2.50', hwaddr: '00:00:5e:00:53:50', client_id: '', hostname: 'laptop' }] },
      [`GET ${S}/get_tag_list`]: { tags: { items: [{ value: 't-1', label: 'servers' }] }, interfaces: { items: [{ value: 'lan', label: 'LAN' }, { value: 'opt2', label: 'SRV' }] } },
      [`GET ${S}/search_tag`]: { rows: [{ uuid: 't-1', tag: 'servers' }] },
      [`GET ${S}/search_option`]: { rows: [{ uuid: 'o', type: 'set', option: '6', '%option': 'dns-server [6]', interface: 'opt2', '%interface': 'SRV', value: '192.0.2.53', force: '1' }] },
      'POST /dnsmasq/service/reconfigure': { status: 'ok' },
      ...opts.api,
    },
  });
  const writes = () => h.requests.filter(r => r.method !== 'GET');
  const json = async (tool: string, args: Record<string, unknown> = {}) => JSON.parse(await h.text(tool, args));
  return { ...h, text: (t: string, a?: Record<string, unknown>) => h.text(t, a), writes, json, hosts, ranges };
}

describe('dnsmasq reservations', () => {
  it('lists reservations, without DNS-only host overrides', async () => {
    const { json } = setup();
    const all = await json('list_dnsmasq_reservations');
    expect(all.map((r: any) => r.uuid)).toEqual(['hv', 'cam']);
    expect(all[0]).toEqual({
      uuid: 'hv', hostname: 'hv', domain: 'example.net', ip: ['192.0.2.10', '::17'], mac: ['00:00:5E:00:53:01'], clientId: '00:01:aa:bb',
      tag: 'servers', leaseTime: null, ignore: false, description: 'Hypervisor',
    });
    expect(await json('list_dnsmasq_reservations', { search: 'HYPER 192.0.2' })).toHaveLength(1);
  });

  it('previews without sending a write, and says how to apply', async () => {
    const { json, writes } = setup();
    const out = await json('create_dnsmasq_reservation', { ip: ['192.0.2.20'], mac: ['00-00-5E-00-53-20'], hostname: 'tv' });
    expect(out).toMatchObject({ preview: true, before: null, after: { ip: ['192.0.2.20'], mac: ['00:00:5e:00:53:20'], hostname: 'tv' } });
    expect(out.effect).toMatch(/restarts dnsmasq.*firewall filter/);
    expect(out.next).toMatch(/confirm=true/);
    expect(writes()).toEqual([]);
  });

  it('creates and applies with confirm, and answers what is stored', async () => {
    const { json, writes } = setup();
    const out = await json('create_dnsmasq_reservation', { ip: ['192.0.2.20'], mac: ['00005e005320'], tag: 'Servers', leaseTime: 900, confirm: true });
    expect(writes()).toEqual([
      { method: 'POST', path: '/dnsmasq/settings/add_host', body: { host: { ip: '192.0.2.20', hwaddr: '00:00:5e:00:53:20', set_tag: 't-1', lease_time: '900' } } },
      { method: 'POST', path: '/dnsmasq/service/reconfigure', body: {} },
    ]);
    expect(out).toMatchObject({ applied: true, after: { uuid: 'new', ip: ['192.0.2.20'], leaseTime: 900 } });
  });

  it.each([
    [{ ip: ['192.0.2.10'], mac: ['00:00:5e:00:53:20'] }, /192\.0\.2\.10 is already reserved for hv/],
    [{ ip: ['192.0.2.20'], mac: ['00:00:5e:00:53:01'] }, /already has a reservation: hv.*allowDuplicateMac/],
    [{ ip: ['192.0.2.300'], mac: ['00:00:5e:00:53:20'] }, /not an IP address/],
    [{ ip: ['192.0.2.20', '192.0.2.21'], mac: ['00:00:5e:00:53:20'] }, /only one IPv4/],
    [{ ip: ['192.0.2.20'], mac: ['nope'] }, /not a MAC/],
    [{ ip: ['192.0.2.20'] }, /mac or clientId is required/],
    [{ mac: ['00:00:5e:00:53:20'] }, /ip or hostname is required/],
    [{ ip: ['192.0.2.20'], mac: ['00:00:5e:00:53:20'], tag: 'x' }, /no dnsmasq tag is called x\. There are: servers/],
  ])('refuses %j', async (args, message) => {
    const { text, writes } = setup();
    expect(await text('create_dnsmasq_reservation', { ...args, confirm: true })).toMatch(message);
    expect(writes()).toEqual([]);
  });

  it('allows a partial IPv6 address twice, and a second MAC entry when asked', async () => {
    const { json } = setup();
    const out = await json('create_dnsmasq_reservation', { ip: ['::17'], mac: ['00:00:5e:00:53:01'], allowDuplicateMac: true });
    expect(out.warnings).toEqual([expect.stringMatching(/already has a reservation: hv/)]);
  });

  it('warns when another client holds the address now', async () => {
    const { json } = setup();
    expect((await json('create_dnsmasq_reservation', { ip: ['192.0.2.50'], mac: ['00:00:5e:00:53:20'] })).warnings)
      .toEqual([expect.stringMatching(/leased right now to laptop/)]);
    expect((await json('create_dnsmasq_reservation', { ip: ['192.0.2.50'], mac: ['00:00:5e:00:53:50'] })).warnings).toBeUndefined();
  });

  it('updates only the fields given, so a dual-stack row keeps its IPv6 address, DUID and aliases', async () => {
    const { json, writes, hosts } = setup();
    const out = await json('update_dnsmasq_reservation', { reservation: '00:00:5e:00:53:01', description: 'Host', confirm: true });
    expect(writes()[0]).toEqual({ method: 'POST', path: '/dnsmasq/settings/set_host/hv', body: { host: { descr: 'Host' } } });
    expect(out.after).toMatchObject({ ip: ['192.0.2.10', '::17'], clientId: '00:01:aa:bb', tag: 'servers', description: 'Host' });
    expect(hosts[0]).toMatchObject({ comments: 'keep', aliases: 'alias.example.net', cnames: 'c.example.net' });
  });

  it('warns when a new address list drops one', async () => {
    const { json } = setup();
    const out = await json('update_dnsmasq_reservation', { reservation: '192.0.2.10', ip: ['192.0.2.12'] });
    expect(out).toMatchObject({ preview: true, before: { ip: ['192.0.2.10', '::17'] }, after: { ip: ['192.0.2.12'] } });
    expect(out.warnings).toEqual([expect.stringMatching(/drops 192\.0\.2\.10 and ::17/)]);
  });

  it.each([
    [{ reservation: 'cam', mac: [] }, /needs a mac or clientId/],
    [{ reservation: 'cam' }, /nothing to change/],
    [{ reservation: 'www', description: 'x' }, /no dnsmasq reservation matches www/],
    [{ reservation: 'cam', ip: ['192.0.2.10'] }, /already reserved for hv/],
  ])('refuses the update %j', async (args, message) => {
    const { text, writes } = setup();
    expect(await text('update_dnsmasq_reservation', { ...args, confirm: true })).toMatch(message);
    expect(writes()).toEqual([]);
  });

  it('deletes by hostname, only with confirm', async () => {
    const { json, writes } = setup();
    expect(await json('delete_dnsmasq_reservation', { reservation: 'cam' })).toMatchObject({ preview: true, before: { uuid: 'cam' }, after: null });
    expect(writes()).toEqual([]);
    expect(await json('delete_dnsmasq_reservation', { reservation: 'cam', confirm: true })).toMatchObject({ applied: true, after: null });
    expect(writes().map(w => w.path)).toEqual(['/dnsmasq/settings/del_host/cam', '/dnsmasq/service/reconfigure']);
  });

  it('reports a refused save, and a save that was not applied', async () => {
    const args = { ip: ['192.0.2.20'], mac: ['00:00:5e:00:53:20'], confirm: true };
    const refused = setup({ api: { 'POST /dnsmasq/settings/add_host': { result: 'failed', validations: { 'host.ip': 'bad' } } } });
    expect(await refused.text('create_dnsmasq_reservation', args)).toMatch(/host\.ip: bad/);
    expect(refused.writes()).toHaveLength(1);
    const stuck = setup({ api: { 'POST /dnsmasq/service/reconfigure': { status: 'failed' } } });
    expect(await stuck.text('create_dnsmasq_reservation', args)).toMatch(/saved but NOT applied/);
  });

  it('sends nothing in dry-run mode, even with confirm', async () => {
    const { text, requests } = setup({ dryRun: true });
    expect(await text('delete_dnsmasq_reservation', { reservation: 'cam', confirm: true })).toMatch(/^DRY RUN: nothing was sent/);
    expect(requests.every(r => r.method === 'GET')).toBe(true);
  });
});

describe('dnsmasq ranges', () => {
  it('lists IPv4 and IPv6 ranges; a row without a constructor has none', async () => {
    const [lan, lan6] = await setup().json('list_dnsmasq_ranges');
    expect(lan).toMatchObject({ interface: 'lan', interfaceName: 'LAN', constructor6: '', staticOnly: false, raModes: [] });
    expect(lan6).toMatchObject({ constructor6: 'lan', staticOnly: true, raModes: ['slaac', 'ra-names'] });
  });

  it('creates one, finding interfaces by description', async () => {
    const { json, writes } = setup();
    const out = await json('create_dnsmasq_range', { interface: 'srv', start: '::1', end: '::ff', constructor6: 'SRV', raModes: ['slaac'], confirm: true });
    expect(writes()[0].body).toEqual({ range: { interface: 'opt2', start_addr: '::1', end_addr: '::ff', constructor: 'opt2', ra_mode: 'slaac' } });
    expect(out.applied).toBe(true);
  });

  it('sends no constructor when none is given', async () => {
    const { json, writes } = setup();
    const out = await json('create_dnsmasq_range', { start: '192.0.2.150', end: '192.0.2.160', confirm: true });
    expect(Object.keys(writes()[0].body.range)).toEqual(['start_addr', 'end_addr']);
    expect(out.warnings).toEqual([expect.stringMatching(/overlaps the range 192\.0\.2\.100 - 192\.0\.2\.199 on LAN/)]);
  });

  it.each([
    [{ start: '192.0.2.20', end: '192.0.2.10' }, /ends .* before it starts/],
    [{ start: '192.0.2.20', end: '::1' }, /both be IPv4 or both IPv6/],
    [{ start: '192.0.2.20', interface: 'dmz' }, /no interface is called dmz\. There are: lan \(LAN\), opt2 \(SRV\)/],
  ])('refuses %j', async (args, message) => {
    const { text, writes } = setup();
    expect(await text('create_dnsmasq_range', { ...args, confirm: true })).toMatch(message);
    expect(writes()).toEqual([]);
  });

  it('updates by start address and deletes by uuid, applying each once', async () => {
    const { json, writes } = setup();
    expect(await json('update_dnsmasq_range', { range: '192.0.2.100', end: '192.0.2.180', confirm: true })).toMatchObject({ after: { start: '192.0.2.100', end: '192.0.2.180' } });
    expect(writes()[0]).toEqual({ method: 'POST', path: '/dnsmasq/settings/set_range/r-lan', body: { range: { end_addr: '192.0.2.180' } } });
    expect(await json('delete_dnsmasq_range', { range: 'r-lan6', confirm: true })).toMatchObject({ applied: true, after: null });
    expect(writes().filter(w => w.path.endsWith('reconfigure'))).toHaveLength(2);
  });
});

it('lists options and tags with the names the GUI shows', async () => {
  const { json } = setup();
  expect(await json('list_dnsmasq_options')).toEqual([expect.objectContaining({ option: 'dns-server [6]', interfaceName: 'SRV', value: '192.0.2.53', force: true })]);
  expect(await json('list_dnsmasq_tags')).toEqual([{ uuid: 't-1', tag: 'servers' }]);
});
