// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

// Unbound host overrides (Services: Unbound DNS: Overrides): the records the
// firewall's resolver answers itself. The blocklist tools use the same table.
import { isIP } from 'node:net';
import type { OPNSenseAPIClient } from '../../../api/client.js';
import { formatCidr, parseCidr } from '../../firewall/alias.js';
import { bit, exactlyOne, hasWords, on, previewOrApply, type AppliesTo } from '../previewed-change.js';

const SETTINGS = '/unbound/settings';
const UNBOUND: AppliesTo = {
  reconfigure: '/unbound/service/reconfigure',
  effect: 'Applying restarts Unbound: DNS from the firewall stops for a moment and its cache is lost. ' +
    'It also applies Unbound changes that someone else saved but did not apply yet.',
};

export const RECORD_TYPES = ['A', 'AAAA', 'MX', 'TXT'] as const;

export interface HostOverride {
  uuid: string;
  enabled: boolean;
  hostname: string;
  domain: string;
  type: string;
  ip: string;
  mx: string;
  mxPriority: number | null;
  txt: string;
  ttl: number | null;
  addPtr: boolean;
  description: string;
}

/** Fields to set. Left out: unchanged. */
export type HostOverrideFields = Partial<Omit<HostOverride, 'uuid' | 'mxPriority' | 'ttl'>> & { mxPriority?: number; ttl?: number };

const number = (v: unknown): number | null => (v === undefined || v === null || v === '' ? null : Number(v));
const fqdn = (o: { hostname: string; domain: string }): string => (o.hostname ? `${o.hostname}.${o.domain}` : o.domain).toLowerCase();
const label = (o: HostOverride): string => `${fqdn(o)} ${o.type} ${o.ip || o.mx || o.txt}`;
const canonical = (ip: string): string => { const c = parseCidr(ip); return c ? formatCidr(c) : ip; };

/** What makes a record invalid; OPNsense does not check that A holds IPv4 and AAAA IPv6. */
function problem(o: HostOverride): string | null {
  if (!o.domain) return 'domain is required';
  if (!(RECORD_TYPES as readonly string[]).includes(o.type)) return `type must be one of ${RECORD_TYPES.join(', ')}`;
  if (o.type === 'A' && isIP(o.ip) !== 4) return 'an A record needs an IPv4 address in ip';
  if (o.type === 'AAAA' && (isIP(o.ip) !== 6 || o.ip.includes('%'))) return 'an AAAA record needs an IPv6 address in ip';
  if (o.type === 'MX' && (!o.mx || o.mxPriority === null)) return 'an MX record needs mx and mxPriority';
  if (o.type === 'TXT' && !o.txt) return 'a TXT record needs txt';
  return null;
}

function body(f: HostOverrideFields): Record<string, string> {
  const out: Record<string, string> = {};
  if (f.enabled !== undefined) out.enabled = bit(f.enabled);
  if (f.hostname !== undefined) out.hostname = f.hostname;
  if (f.domain !== undefined) out.domain = f.domain;
  if (f.type !== undefined) out.rr = f.type;
  if (f.ip !== undefined) out.server = f.ip;
  if (f.mx !== undefined) out.mx = f.mx;
  if (f.mxPriority !== undefined) out.mxprio = String(f.mxPriority);
  if (f.txt !== undefined) out.txtdata = f.txt;
  if (f.ttl !== undefined) out.ttl = String(f.ttl);
  if (f.addPtr !== undefined) out.addptr = bit(f.addPtr);
  if (f.description !== undefined) out.description = f.description;
  return out;
}

export class HostOverrideResource {
  constructor(private client: OPNSenseAPIClient) {}

  async list(search = ''): Promise<HostOverride[]> {
    const res: any = await this.client.search(`${SETTINGS}/search_host_override`);
    if (!Array.isArray(res?.rows)) throw new Error('unexpected answer to the search for host overrides');
    return (res.rows as any[]).map(r => ({
      uuid: String(r.uuid), enabled: on(r.enabled), hostname: String(r.hostname ?? ''), domain: String(r.domain ?? ''),
      // Older releases send the text the GUI shows: "A (IPv4 address)".
      type: String(r.rr ?? '').split(' ')[0], ip: String(r.server ?? ''), mx: String(r.mx ?? ''), mxPriority: number(r.mxprio),
      txt: String(r.txtdata ?? ''), ttl: number(r.ttl), addPtr: on(r.addptr), description: String(r.description ?? ''),
    })).filter(o => hasWords(o, search));
  }

  private read = async (uuid: string) => (await this.list()).find(o => o.uuid === uuid) ?? null;
  private pick = (all: HostOverride[], wanted: string) =>
    exactlyOne(all, o => o.uuid === wanted || fqdn(o) === wanted.toLowerCase(), 'host override', wanted, label);

  private sameName(o: HostOverride, others: HostOverride[]): string[] {
    const same = others.filter(x => fqdn(x) === fqdn(o) && x.type === o.type);
    const twin = same.find(x => canonical(x.ip) === canonical(o.ip) && x.mx === o.mx && x.txt === o.txt);
    if (twin) throw new Error(`this record exists already: ${label(twin)} (uuid ${twin.uuid}${twin.enabled ? '' : ', disabled'})`);
    return same.map(x => `${fqdn(o)} has another ${o.type} record: ${x.ip || x.mx || x.txt} (uuid ${x.uuid}${x.enabled ? '' : ', disabled'}); Unbound answers with every enabled one`);
  }

  async create(f: HostOverrideFields, confirm = false) {
    const after: HostOverride = {
      uuid: '(new)', enabled: true, hostname: '', domain: '', type: isIP(f.ip ?? '') === 6 ? 'AAAA' : 'A', ip: '', mx: '', mxPriority: null,
      txt: '', ttl: null, addPtr: true, description: '', ...f,
    };
    const wrong = problem(after);
    if (wrong) throw new Error(wrong);
    return previewOrApply(this.client, {
      action: 'create Unbound host override', before: null, after, warnings: this.sameName(after, await this.list()),
      send: { path: `${SETTINGS}/add_host_override`, body: { host: body({ ...f, enabled: after.enabled, type: after.type, addPtr: after.addPtr }) } },
      readBack: this.read,
    }, UNBOUND, confirm);
  }

  async update(wanted: string, f: HostOverrideFields, confirm = false) {
    const all = await this.list();
    const before = this.pick(all, wanted);
    const send = body(f);
    if (!Object.keys(send).length) throw new Error('nothing to change: give at least one field');
    const after: HostOverride = { ...before, ...f };
    const wrong = problem(after);
    if (wrong) throw new Error(wrong);
    return previewOrApply(this.client, {
      action: 'update Unbound host override', before, after, warnings: this.sameName(after, all.filter(o => o.uuid !== before.uuid)),
      send: { path: `${SETTINGS}/set_host_override/${before.uuid}`, body: { host: send } }, readBack: this.read,
    }, UNBOUND, confirm);
  }

  async delete(wanted: string, confirm = false) {
    const before = this.pick(await this.list(), wanted);
    const res: any = await this.client.search(`${SETTINGS}/search_host_alias`, { host: before.uuid });
    const aliases = ((res?.rows ?? []) as any[]).map(a => fqdn({ hostname: String(a.hostname ?? ''), domain: String(a.domain ?? '') }));
    return previewOrApply(this.client, {
      action: 'delete Unbound host override', before, after: null,
      warnings: aliases.length ? [`its aliases are deleted with it: ${aliases.join(', ')}`] : [],
      send: { path: `${SETTINGS}/del_host_override/${before.uuid}`, body: {} }, readBack: this.read,
    }, UNBOUND, confirm);
  }
}
