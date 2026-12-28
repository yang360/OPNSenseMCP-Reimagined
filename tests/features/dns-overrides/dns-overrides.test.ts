// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

import { describe, it, expect } from '@jest/globals';
import overrides from '../../../src/features/dns-overrides.js';
import { featureHarness, type HarnessOptions } from '../../helpers/feature-harness.js';

const WWW = { uuid: 'www', enabled: '1', hostname: 'www', domain: 'example.net', rr: 'A', '%rr': 'A (IPv4 address)', server: '192.0.2.5', mx: '', mxprio: '', txtdata: '', ttl: '', addptr: '1', description: 'site' };
// As releases before 26.x answer: the text the GUI shows.
const OLD = { uuid: 'old', enabled: '0', hostname: '', domain: 'example.org', rr: 'AAAA (IPv6 address)', server: '2001:db8::5', description: '' };

function setup(opts: Partial<HarnessOptions> = {}) {
  const rows: any[] = structuredClone([WWW, OLD]);
  const S = '/unbound/settings';
  const h = featureHarness(overrides, {
    ...opts,
    api: {
      [`GET ${S}/search_host_override`]: () => ({ rows }),
      [`GET ${S}/search_host_alias`]: (b: any) => ({ rows: b.host === 'www' ? [{ hostname: 'web', domain: 'example.net' }] : [] }),
      [`POST ${S}/add_host_override`]: (b: any) => { rows.push({ uuid: 'new', ...b.host }); return { result: 'saved', uuid: 'new' }; },
      ...Object.fromEntries(rows.flatMap(r => [
        [`POST ${S}/set_host_override/${r.uuid}`, (b: any) => { Object.assign(r, b.host); return { result: 'saved' }; }],
        [`POST ${S}/del_host_override/${r.uuid}`, () => { rows.splice(rows.indexOf(r), 1); return { result: 'deleted' }; }],
      ])),
      'POST /unbound/service/reconfigure': { status: 'ok' },
      ...opts.api,
    },
  });
  return { ...h, text: (t: string, a?: Record<string, unknown>) => h.text(t, a), writes: () => h.requests.filter(r => r.method !== 'GET'), json: async (t: string, a: Record<string, unknown> = {}) => JSON.parse(await h.text(t, a)) };
}

describe('Unbound host overrides', () => {
  it('lists records, reading the type on every release', async () => {
    const all = await setup().json('list_unbound_host_overrides');
    expect(all[0]).toMatchObject({ type: 'A', ip: '192.0.2.5', enabled: true, ttl: null, addPtr: true });
    expect(all[1]).toMatchObject({ type: 'AAAA', hostname: '', domain: 'example.org', enabled: false });
  });

  it('previews without a write, then creates and applies', async () => {
    const { json, writes } = setup();
    const args = { hostname: 'nas', domain: 'example.net', ip: '2001:db8::7' };
    const preview = await json('create_unbound_host_override', args);
    expect(preview).toMatchObject({ preview: true, after: { type: 'AAAA', enabled: true } });
    expect(preview.effect).toMatch(/restarts Unbound/);
    expect(writes()).toEqual([]);
    expect(await json('create_unbound_host_override', { ...args, confirm: true })).toMatchObject({ applied: true, after: { uuid: 'new', type: 'AAAA' } });
    expect(writes()).toEqual([
      { method: 'POST', path: '/unbound/settings/add_host_override', body: { host: { enabled: '1', hostname: 'nas', domain: 'example.net', rr: 'AAAA', server: '2001:db8::7', addptr: '1' } } },
      { method: 'POST', path: '/unbound/service/reconfigure', body: {} },
    ]);
  });

  it.each([
    [{ hostname: 'www', domain: 'example.net', ip: '192.0.2.5' }, /exists already/],
    [{ hostname: 'x', domain: 'example.net', type: 'A', ip: '2001:db8::1' }, /A record needs an IPv4/],
    [{ hostname: 'x', domain: 'example.net', type: 'MX', mx: 'mail.example.net' }, /mxPriority/],
    [{ hostname: 'x', domain: 'example.net' }, /IPv4 address in ip/],
  ])('refuses %j', async (args, message) => {
    const { text, writes } = setup();
    expect(await text('create_unbound_host_override', { ...args, confirm: true })).toMatch(message);
    expect(writes()).toEqual([]);
  });

  it('warns when the name has another record', async () => {
    expect((await setup().json('create_unbound_host_override', { hostname: 'www', domain: 'example.net', ip: '192.0.2.6' })).warnings)
      .toEqual([expect.stringMatching(/another A record: 192\.0\.2\.5/)]);
  });

  it('disables and changes one, sending only what was given', async () => {
    const { json, writes } = setup();
    expect(await json('update_unbound_host_override', { override: 'WWW.example.net', enabled: false, confirm: true })).toMatchObject({ before: { enabled: true }, after: { enabled: false } });
    expect(writes()[0]).toEqual({ method: 'POST', path: '/unbound/settings/set_host_override/www', body: { host: { enabled: '0' } } });
    expect(await setup().text('update_unbound_host_override', { override: 'www.example.net', type: 'AAAA' })).toMatch(/AAAA record needs/);
    expect(await setup().text('update_unbound_host_override', { override: 'nope.example.net', enabled: true })).toMatch(/no host override matches/);
  });

  it('names the aliases that go with a deleted one', async () => {
    const { json, writes } = setup();
    expect((await json('delete_unbound_host_override', { override: 'www' })).warnings).toEqual([expect.stringMatching(/web\.example\.net/)]);
    expect(writes()).toEqual([]);
    expect(await json('delete_unbound_host_override', { override: 'www', confirm: true })).toMatchObject({ applied: true, after: null });
  });
});
