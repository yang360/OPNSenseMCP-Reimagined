// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

// dnsmasq DHCP (Services: Dnsmasq DNS & DHCP): host reservations, ranges,
// options and tags. The default DHCP server on new installs since 25.7; the
// DHCP API exists from 25.1.6. Leases are handled by list_dhcp_leases.
import { isIP } from 'node:net';
import type { OPNSenseAPIClient } from '../../../api/client.js';
import { formatCidr, parseCidr } from '../../firewall/alias.js';
import { bit, csv, exactlyOne, hasWords, on, previewOrApply, type AppliesTo } from '../previewed-change.js';
import { KeaDhcpResource } from './kea.js';

const SETTINGS = '/dnsmasq/settings';
const DNSMASQ: AppliesTo = {
  reconfigure: '/dnsmasq/service/reconfigure',
  effect: 'Applying restarts dnsmasq (DHCP, router advertisements and any DNS it serves) and reloads the firewall filter. ' +
    'It also applies dnsmasq changes that someone else saved but did not apply yet.',
};

export interface DnsmasqReservation {
  uuid: string;
  hostname: string;
  domain: string;
  ip: string[];
  mac: string[];
  /** DHCP client identifier or DHCPv6 DUID. */
  clientId: string;
  tag: string;
  leaseTime: number | null;
  ignore: boolean;
  description: string;
}

/** Fields to set. Left out: unchanged. Empty: cleared. */
export interface ReservationFields {
  hostname?: string;
  domain?: string;
  ip?: string[];
  mac?: string[];
  clientId?: string;
  tag?: string;
  leaseTime?: number;
  ignore?: boolean;
  description?: string;
}

export interface DnsmasqRange {
  uuid: string;
  interface: string;
  interfaceName: string;
  start: string;
  end: string;
  subnetMask: string;
  constructor6: string;
  prefixLength: number | null;
  staticOnly: boolean;
  leaseTime: number | null;
  domain: string;
  raModes: string[];
  tag: string;
  description: string;
}

export interface RangeFields {
  interface?: string;
  start?: string;
  end?: string;
  subnetMask?: string;
  constructor6?: string;
  prefixLength?: number;
  staticOnly?: boolean;
  leaseTime?: number;
  domain?: string;
  raModes?: string[];
  tag?: string;
  description?: string;
}

const number = (v: unknown): number | null => (v === undefined || v === null || v === '' ? null : Number(v));
/** What the GUI shows for a field: `%field` on releases that send it, else the field itself. */
const shown = (row: any, field: string): string => String(row[`%${field}`] ?? row[field] ?? '');
/** An address in its shortest form, to compare; other text unchanged. */
const canonical = (ip: string): string => { const c = parseCidr(ip); return c ? formatCidr(c) : ip.toLowerCase(); };
const label = (r: DnsmasqReservation): string => `${r.hostname || r.description || 'no name'} ${[...r.ip, ...r.mac].join(' ')}`.trim();
const v4 = (ip: string): bigint | null => (isIP(ip) === 4 ? parseCidr(ip)!.n : null);

function checkedIps(ips: string[]): string[] {
  for (const ip of ips) if (!isIP(ip) || ip.includes('%')) throw new Error(`"${ip}" is not an IP address`);
  if (ips.filter(ip => isIP(ip) === 4).length > 1) throw new Error('a reservation can have only one IPv4 address');
  return ips;
}

function checkedMacs(macs: string[]): string[] {
  return macs.map(m => {
    const mac = KeaDhcpResource.normalizeMac(m);
    if (!mac) throw new Error(`"${m}" is not a MAC address`);
    return mac;
  });
}

export class DnsmasqDhcpResource {
  constructor(private client: OPNSenseAPIClient) {}

  private async rows(path: string): Promise<any[]> {
    const res: any = await this.client.search(path);
    if (!Array.isArray(res?.rows)) throw new Error(`unexpected answer from ${path}`);
    return res.rows;
  }

  // --- reservations ---

  /** Reservations: hosts with a MAC or client id. dnsmasq's DNS-only host overrides share the table and are left out. */
  async listReservations(search = ''): Promise<DnsmasqReservation[]> {
    return (await this.rows(`${SETTINGS}/search_host`))
      .filter(r => r.hwaddr || r.client_id)
      .map(r => ({
        uuid: r.uuid, hostname: String(r.host ?? ''), domain: String(r.domain ?? ''), ip: csv(r.ip), mac: csv(r.hwaddr),
        clientId: String(r.client_id ?? ''), tag: shown(r, 'set_tag'), leaseTime: number(r.lease_time), ignore: on(r.ignore),
        description: String(r.descr ?? ''),
      }))
      .filter(r => hasWords(r, search));
  }

  private pick(all: DnsmasqReservation[], wanted: string): DnsmasqReservation {
    const mac = KeaDhcpResource.normalizeMac(wanted);
    const ip = isIP(wanted) ? canonical(wanted) : null;
    const name = wanted.toLowerCase();
    return exactlyOne(all, r => r.uuid === wanted
      || (mac !== null && r.mac.some(m => KeaDhcpResource.normalizeMac(m) === mac))
      || (ip !== null && r.ip.some(a => canonical(a) === ip))
      || (!mac && !ip && (r.hostname.toLowerCase() === name || `${r.hostname}.${r.domain}`.toLowerCase() === name)),
    'dnsmasq reservation', wanted, label);
  }

  /** The fields in OPNsense's names, checked. Only the ones that are given. */
  private async hostBody(f: ReservationFields): Promise<Record<string, string>> {
    const body: Record<string, string> = {};
    if (f.hostname !== undefined) {
      if (f.hostname.includes('*')) throw new Error('a reservation cannot have a wildcard hostname');
      body.host = f.hostname;
    }
    if (f.domain !== undefined) body.domain = f.domain;
    if (f.ip !== undefined) body.ip = checkedIps(f.ip).join(',');
    if (f.mac !== undefined) body.hwaddr = checkedMacs(f.mac).join(',');
    if (f.clientId !== undefined) body.client_id = f.clientId;
    if (f.tag !== undefined) body.set_tag = f.tag && (await this.lookUp('tags', f.tag)).value;
    if (f.leaseTime !== undefined) body.lease_time = String(f.leaseTime);
    if (f.ignore !== undefined) body.ignore = bit(f.ignore);
    if (f.description !== undefined) body.descr = f.description;
    return body;
  }

  /** Refuses an address or MAC another reservation has; returns what else is worth knowing. */
  private async clashes(others: DnsmasqReservation[], f: ReservationFields, self: { mac: string[]; clientId: string }, allowDuplicateMac: boolean): Promise<string[]> {
    const warnings: string[] = [];
    for (const ip of f.ip ?? []) {
      // OPNsense allows the same partial IPv6 address (::17) on several networks.
      const taken = ip.startsWith('::') ? undefined : others.find(r => r.ip.some(a => canonical(a) === canonical(ip)));
      if (taken) throw new Error(`${ip} is already reserved for ${label(taken)} (uuid ${taken.uuid})`);
    }
    for (const mac of checkedMacs(f.mac ?? [])) {
      const taken = others.find(r => r.mac.some(m => KeaDhcpResource.normalizeMac(m) === mac));
      if (!taken) continue;
      const text = `${mac} already has a reservation: ${label(taken)} (uuid ${taken.uuid})`;
      if (!allowDuplicateMac) throw new Error(`${text}. Update that one, or set allowDuplicateMac for one MAC on several networks`);
      warnings.push(text);
    }
    const name = f.hostname?.toLowerCase();
    const sameName = name ? others.find(r => r.hostname.toLowerCase() === name) : undefined;
    if (sameName) warnings.push(`the hostname ${f.hostname} is also used by ${label(sameName)}`);
    if (f.ip?.length) {
      const leases: any[] = await this.rows('/dnsmasq/leases/search').catch(() => {
        warnings.push('could not read the current leases, so not checked whether the address is in use');
        return [];
      });
      for (const l of leases) {
        const holder = String(l.hwaddr ?? '').toLowerCase();
        const own = self.mac.some(m => m.toLowerCase() === holder) || (self.clientId !== '' && String(l.client_id ?? '').toLowerCase() === self.clientId.toLowerCase());
        if (holder && !own && f.ip.some(ip => canonical(ip) === canonical(String(l.address)))) {
          warnings.push(`${l.address} is leased right now to ${l.hostname || 'an unnamed client'} (${holder}); the reserved client gets it only once that lease ends`);
        }
      }
    }
    return warnings;
  }

  private readReservation = async (uuid: string) => (await this.listReservations()).find(r => r.uuid === uuid) ?? null;

  async createReservation(f: ReservationFields, opts: { confirm?: boolean; allowDuplicateMac?: boolean } = {}) {
    if (!f.mac?.length && !f.clientId) throw new Error('mac or clientId is required');
    if (!f.ip?.length && !f.hostname) throw new Error('ip or hostname is required');
    const body = await this.hostBody(f);
    const warnings = await this.clashes(await this.listReservations(), f, { mac: csv(body.hwaddr), clientId: f.clientId ?? '' }, opts.allowDuplicateMac ?? false);
    return previewOrApply(this.client, {
      action: 'create dnsmasq reservation', before: null, warnings,
      after: {
        uuid: '(new)', hostname: f.hostname ?? '', domain: f.domain ?? '', ip: f.ip ?? [], mac: csv(body.hwaddr), clientId: f.clientId ?? '',
        tag: f.tag ?? '', leaseTime: f.leaseTime ?? null, ignore: f.ignore ?? false, description: f.description ?? '',
      },
      send: { path: `${SETTINGS}/add_host`, body: { host: body } }, readBack: this.readReservation,
    }, DNSMASQ, opts.confirm ?? false);
  }

  /** Changes only the fields given, so addresses, DUIDs and aliases that are not mentioned stay. */
  async updateReservation(wanted: string, f: ReservationFields, opts: { confirm?: boolean; allowDuplicateMac?: boolean } = {}) {
    const all = await this.listReservations();
    const before = this.pick(all, wanted);
    const body = await this.hostBody(f);
    if (!Object.keys(body).length) throw new Error('nothing to change: give at least one field');
    const after: DnsmasqReservation = { ...before, ...f, mac: f.mac ? csv(body.hwaddr) : before.mac };
    if (!after.mac.length && !after.clientId) throw new Error('a reservation needs a mac or clientId; use delete_dnsmasq_reservation to remove it');
    if (!after.ip.length && !after.hostname) throw new Error('a reservation needs an ip or hostname');
    const warnings = await this.clashes(all.filter(r => r.uuid !== before.uuid), f, after, opts.allowDuplicateMac ?? false);
    const dropped = f.ip ? before.ip.filter(a => !f.ip!.some(b => canonical(a) === canonical(b))) : [];
    if (dropped.length) warnings.push(`this drops ${dropped.join(' and ')}: ip replaces the whole list`);
    return previewOrApply(this.client, {
      action: 'update dnsmasq reservation', before, after, warnings,
      send: { path: `${SETTINGS}/set_host/${before.uuid}`, body: { host: body } }, readBack: this.readReservation,
    }, DNSMASQ, opts.confirm ?? false);
  }

  async deleteReservation(wanted: string, confirm = false) {
    const before = this.pick(await this.listReservations(), wanted);
    return previewOrApply(this.client, {
      action: 'delete dnsmasq reservation', before, after: null, warnings: [],
      send: { path: `${SETTINGS}/del_host/${before.uuid}`, body: {} }, readBack: this.readReservation,
    }, DNSMASQ, confirm);
  }

  // --- ranges ---

  async listRanges(search = ''): Promise<DnsmasqRange[]> {
    return (await this.rows(`${SETTINGS}/search_range`)).map(r => ({
      uuid: r.uuid, interface: String(r.interface ?? ''), interfaceName: shown(r, 'interface'), start: String(r.start_addr ?? ''),
      end: String(r.end_addr ?? ''), subnetMask: String(r.subnet_mask ?? ''), constructor6: Object.hasOwn(r, 'constructor') ? String(r.constructor) : '',
      prefixLength: number(r.prefix_len), staticOnly: csv(r.mode).includes('static'), leaseTime: number(r.lease_time),
      domain: String(r.domain ?? ''), raModes: csv(r.ra_mode), tag: shown(r, 'set_tag'), description: String(r.description ?? ''),
    })).filter(r => hasWords(r, search));
  }

  private async rangeBody(f: RangeFields): Promise<{ body: Record<string, string>; interfaceName?: string; constructor6?: string }> {
    const body: Record<string, string> = {};
    // Kept apart: `body.constructor` is Object's own until it is set.
    let constructor6: string | undefined;
    let interfaceName: string | undefined;
    if (f.interface !== undefined) {
      const found = f.interface ? await this.lookUp('interfaces', f.interface) : { value: '', label: 'Any' };
      body.interface = found.value;
      interfaceName = found.label;
    }
    for (const [key, field] of [['start', 'start_addr'], ['end', 'end_addr']] as const) {
      const ip = f[key];
      if (ip === undefined) continue;
      if (ip !== '' && (!isIP(ip) || ip.includes('%'))) throw new Error(`${key}: "${ip}" is not an IP address`);
      body[field] = ip;
    }
    if (f.start === '') throw new Error('a range needs a start address');
    if (f.subnetMask !== undefined) body.subnet_mask = f.subnetMask;
    if (f.constructor6 !== undefined) {
      constructor6 = f.constructor6 && (await this.lookUp('interfaces', f.constructor6)).value;
      Object.assign(body, { constructor: constructor6 });
    }
    if (f.prefixLength !== undefined) body.prefix_len = String(f.prefixLength);
    if (f.staticOnly !== undefined) body.mode = f.staticOnly ? 'static' : '';
    if (f.leaseTime !== undefined) body.lease_time = String(f.leaseTime);
    if (f.domain !== undefined) body.domain = f.domain;
    if (f.raModes !== undefined) body.ra_mode = f.raModes.join(',');
    if (f.tag !== undefined) body.set_tag = f.tag && (await this.lookUp('tags', f.tag)).value;
    if (f.description !== undefined) body.description = f.description;
    return { body, interfaceName, constructor6 };
  }

  /** Refuses an impossible range; warns about one that overlaps another on its interface. */
  private rangeWarnings(range: DnsmasqRange, others: DnsmasqRange[]): string[] {
    if (range.start && range.end && isIP(range.start) !== isIP(range.end)) throw new Error('start and end must both be IPv4 or both IPv6');
    const from = v4(range.start), to = v4(range.end);
    if (from === null || to === null) return [];
    if (to < from) throw new Error(`the range ends (${range.end}) before it starts (${range.start})`);
    return others.filter(o => {
      const a = v4(o.start), b = v4(o.end);
      return a !== null && b !== null && a <= to && from <= b;
    }).map(o => `it overlaps the range ${o.start} - ${o.end} on ${o.interfaceName || 'any interface'} (uuid ${o.uuid})`);
  }

  private readRange = async (uuid: string) => (await this.listRanges()).find(r => r.uuid === uuid) ?? null;
  private pickRange = (all: DnsmasqRange[], wanted: string) => exactlyOne(all,
    r => r.uuid === wanted || (isIP(wanted) !== 0 && canonical(r.start) === canonical(wanted)),
    'dnsmasq range', wanted, r => `${r.start} - ${r.end} on ${r.interfaceName}`);

  async createRange(f: RangeFields, confirm = false) {
    if (!f.start) throw new Error('start is required');
    const { body, interfaceName, constructor6 } = await this.rangeBody(f);
    const after: DnsmasqRange = {
      uuid: '(new)', start: f.start, end: f.end ?? '', subnetMask: f.subnetMask ?? '', constructor6: constructor6 ?? '',
      interface: body.interface ?? '', interfaceName: interfaceName ?? 'Any', prefixLength: f.prefixLength ?? null, staticOnly: f.staticOnly ?? false,
      leaseTime: f.leaseTime ?? null, domain: f.domain ?? '', raModes: f.raModes ?? [], tag: f.tag ?? '', description: f.description ?? '',
    };
    return previewOrApply(this.client, {
      action: 'create dnsmasq range', before: null, after, warnings: this.rangeWarnings(after, await this.listRanges()),
      send: { path: `${SETTINGS}/add_range`, body: { range: body } }, readBack: this.readRange,
    }, DNSMASQ, confirm);
  }

  async updateRange(wanted: string, f: RangeFields, confirm = false) {
    const all = await this.listRanges();
    const before = this.pickRange(all, wanted);
    const { body, interfaceName, constructor6 } = await this.rangeBody(f);
    if (!Object.keys(body).length) throw new Error('nothing to change: give at least one field');
    const after: DnsmasqRange = {
      ...before, ...f, interface: body.interface ?? before.interface, interfaceName: interfaceName ?? before.interfaceName,
      constructor6: constructor6 ?? before.constructor6,
    };
    return previewOrApply(this.client, {
      action: 'update dnsmasq range', before, after, warnings: this.rangeWarnings(after, all.filter(r => r.uuid !== before.uuid)),
      send: { path: `${SETTINGS}/set_range/${before.uuid}`, body: { range: body } }, readBack: this.readRange,
    }, DNSMASQ, confirm);
  }

  async deleteRange(wanted: string, confirm = false) {
    const before = this.pickRange(await this.listRanges(), wanted);
    return previewOrApply(this.client, {
      action: 'delete dnsmasq range', before, after: null,
      warnings: ['clients with a lease from this range cannot renew it once it is gone'],
      send: { path: `${SETTINGS}/del_range/${before.uuid}`, body: {} }, readBack: this.readRange,
    }, DNSMASQ, confirm);
  }

  // --- options and tags ---

  async listOptions(search = '') {
    return (await this.rows(`${SETTINGS}/search_option`)).map(r => ({
      uuid: String(r.uuid), type: String(r.type ?? ''), option: shown(r, 'option'), option6: shown(r, 'option6'),
      interface: String(r.interface ?? ''), interfaceName: shown(r, 'interface'), tag: shown(r, 'tag'), setTag: shown(r, 'set_tag'),
      value: String(r.value ?? ''), force: on(r.force), description: String(r.description ?? ''),
    })).filter(r => hasWords(r, search));
  }

  async listTags() {
    return (await this.rows(`${SETTINGS}/search_tag`)).map(r => ({ uuid: String(r.uuid), tag: String(r.tag ?? '') }));
  }

  /** A tag or interface by its id or the name the GUI shows. */
  private async lookUp(kind: 'tags' | 'interfaces', wanted: string): Promise<{ value: string; label: string }> {
    const res: any = await this.client.get(`${SETTINGS}/get_tag_list`);
    const items: Array<{ value: string; label: string }> = res?.[kind]?.items ?? [];
    const want = wanted.toLowerCase();
    const hits = items.filter(i => i.value.toLowerCase() === want || i.label.toLowerCase() === want);
    if (hits.length === 1) return hits[0];
    const names = items.map(i => (kind === 'tags' ? i.label : `${i.value} (${i.label})`)).join(', ') || 'none';
    throw new Error(`${hits.length ? 'more than one' : 'no'} ${kind === 'tags' ? 'dnsmasq tag' : 'interface'} is called ${wanted}. There are: ${names}`);
  }
}
