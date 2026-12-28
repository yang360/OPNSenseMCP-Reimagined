// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The order OPNsense evaluates filter rules in, with pf hit counters.
//
// pf runs rules top to bottom and the first "quick" match wins. OPNsense
// sorts rules by sort_order, whose first six digits are a priority group
// that outranks the per-rule sequence number:
//   000001-010000  automatic/system rules
//   200000         floating: no interface, or several interfaces/groups
//   300000-399999  exactly one interface group (300000 + the group's own sequence)
//   400000         exactly one interface
//   600000         its interfaces no longer exist; not loaded into pf (26.7)
// So a block on a group (300000) beats a pass on a member interface
// (400000) whatever their sequence numbers.
import { OPNSenseAPIClient } from '../../api/client.js';
import { customInterfaceNames } from '../../utils/interface-mapper.js';
import { InterfaceGroupResource } from './interface-group.js';
import { choose } from './rule.js';

export type RuleTier = 'automatic' | 'floating' | 'group' | 'interface' | 'not applied' | 'other';

export interface OrderedRule {
  position: number;
  tier: RuleTier;
  sequence: string;
  uuid: string;
  enabled: boolean;
  action: string;
  quick: boolean;
  interface: string;
  direction: string;
  source: string;
  destination: string;
  port: string;
  description: string;
  packets: number | null;   // since the ruleset was last loaded; null if pf has no counters for it
  states: number | null;
}

export function tierOf(sortOrder: string): RuleTier {
  const head = String(sortOrder ?? '').split('.')[0];
  const group = /^\d+$/.test(head) ? Number(head) : NaN;
  if (!Number.isFinite(group) || group < 1) return 'other';
  if (group <= 10000) return 'automatic';
  if (group === 200000) return 'floating';
  if (group >= 300000 && group < 400000) return 'group';
  if (group === 400000) return 'interface';
  if (group === 600000) return 'not applied';
  return 'other';
}

/** Identifiers of single interfaces; anything else a rule can be on is a group. */
const INTERFACE_ID = /^(wan|lan|opt\d+|lo0)$/;
/** Groups OPNsense fills by itself, by the start of the device name; it does not list their members. */
const BUILT_IN_GROUPS: Record<string, RegExp> = { wireguard: /^wg\d/, openvpn: /^ovpn/ };

/** What decides whether a rule applies to an interface. */
interface AppliesTo {
  /** The interface and the groups it is in, by identifier. */
  names: Set<string>;
  /** The identifier of an interface or group, from its identifier or description. */
  identify: (name: string) => string;
  /** Whether it could not be read if the interface is in this group. */
  unsure: (name: string) => boolean;
  note: string;
}

const neg = (not: unknown, v: unknown) => `${String(not) === '1' ? '!' : ''}${v ?? ''}`;

export class RuleOrderResource {
  constructor(private client: OPNSenseAPIClient) {}

  /**
   * From 25.1.5 until 26.1.1, search_rule without an `interface` returns only
   * floating and multi-interface rules. Find the stored rules it left out
   * (filter/get has them all) and fetch their interfaces one by one.
   */
  private async completeRows(rows: any[]): Promise<any[]> {
    const key = (r: any) => String(r.uuid ?? `${r.sort_order}|${r.description}`);
    const have = new Set(rows.map(key));
    let stored: Record<string, any>;
    try { stored = (await this.client.get('/firewall/filter/get'))?.filter?.rules?.rule ?? {}; } catch { return rows; }
    const missing = new Set<string>();
    for (const [uuid, r] of Object.entries<any>(stored)) {
      if (have.has(uuid)) continue;
      const ifs = r?.interface && typeof r.interface === 'object'
        ? Object.keys(r.interface).filter(k => Number(r.interface[k]?.selected) === 1)
        : String(r?.interface ?? '').split(',').filter(Boolean);
      if (ifs.length === 1) missing.add(ifs[0]);
    }
    const out = [...rows];
    for (const iface of missing) {
      const res: any = await this.client.search('/firewall/filter/search_rule', { current: 1, rowCount: -1, interface: iface });
      for (const r of res?.rows ?? []) if (!have.has(key(r))) { have.add(key(r)); out.push(r); }
    }
    return out;
  }

  /** The interface called `name`, by identifier or description, with its groups. An error when there is none. */
  private async appliesTo(name: string): Promise<AppliesTo> {
    const options: Record<string, { value?: unknown }> = (await this.client.get('/firewall/filter/getRule'))?.rule?.interface ?? {};
    const custom = customInterfaceNames();
    const id = choose('interface', custom[name] ?? custom[name.toLowerCase()] ?? name.trim(), options);
    const byName = new Map(Object.entries(options).map(([k, o]) => [String(o?.value ?? k).toLowerCase(), k]));
    // An API user for the rules alone may read neither groups nor devices: then `unsure` keeps the rules in question.
    const groups = await new InterfaceGroupResource(this.client).list().catch(() => null);
    const names = new Set([id, ...(groups ?? []).filter(g => g.members.some(m => m.id === id)).map(g => g.name)]);
    const unknown = new Set<string>();
    if (INTERFACE_ID.test(id)) {
      let device: string | undefined;
      try {
        const rows = (await this.client.search<any>('/interfaces/overview/interfacesInfo', { current: 1, rowCount: -1 }))?.rows ?? [];
        device = rows.find((r: any) => r.identifier === id)?.device;
      } catch { /* device stays unknown */ }
      for (const [group, devices] of Object.entries(BUILT_IN_GROUPS)) {
        if (device === undefined) unknown.add(group);
        else if (devices.test(device)) names.add(group);
      }
    }
    const about = [...names].slice(1);
    return {
      names,
      unsure: n => unknown.has(n) || (!groups && !INTERFACE_ID.test(n)),
      identify: n => Object.hasOwn(options, n) ? n : byName.get(n.toLowerCase()) ?? n,
      note: `Only rules that apply to ${id}${options[id]?.value && options[id].value !== id ? ` (${options[id].value})` : ''}` +
        `${about.length ? `, which is in the interface group${about.length > 1 ? 's' : ''} ${about.join(', ')}` : ''}. `,
    };
  }

  async list(opts: { interface?: string; unusedOnly?: boolean; includeAutomatic?: boolean } = {}): Promise<{
    rules: OrderedRule[]; note: string;
  }> {
    const [rulesRes, statsRes]: any[] = await Promise.all([
      this.client.search('/firewall/filter/search_rule', { current: 1, rowCount: -1 }),
      this.client.get('/firewall/filter_util/rule_stats').catch(() => ({ stats: {} })),
    ]);
    const stats = statsRes?.stats ?? {};
    const rows = await this.completeRows(rulesRes?.rows ?? []);
    rows.sort((a, b) =>
      String(a.sort_order ?? '').localeCompare(String(b.sort_order ?? ''), 'en', { numeric: true }));

    const to = opts.interface ? await this.appliesTo(opts.interface) : null;
    let kept = 0;
    const applies = (r: any): boolean => {
      if (!to) return true;
      const on = String(r.interface || r['%interface'] || '').split(',').map(n => to.identify(n.trim())).filter(Boolean);
      if (!on.length) return true;   // floating, on every interface
      const hit = on.some(n => to.names.has(n));
      if (String(r.interfacenot ?? '') === '1') return !hit;   // on every interface but these
      if (hit || !on.some(to.unsure)) return hit;
      kept++;
      return true;
    };
    // The position is the rule's place among all rules, so number them before leaving any out.
    let rules: OrderedRule[] = rows.map((r: any, i: number) => ({ r, i })).filter(({ r }) => applies(r)).map(({ r, i }) => {
      const st = stats[r.uuid];
      return {
        position: i + 1,
        tier: tierOf(r.sort_order),
        sequence: String(r.sequence ?? ''),
        uuid: String(r.uuid),
        enabled: String(r.enabled ?? '1') === '1',
        action: String(r['%action'] ?? r.action ?? ''),
        quick: String(r.quick ?? '1') === '1',
        interface: String(r['%interface'] ?? r.interface ?? ''),
        direction: String(r['%direction'] ?? r.direction ?? ''),
        source: neg(r.source_not, r.source_net),
        destination: neg(r.destination_not, r.destination_net),
        port: String(r.destination_port ?? ''),
        description: String(r.description ?? r.descr ?? ''),
        packets: st ? Number(st.packets ?? 0) : null,
        states: st ? Number(st.states ?? 0) : null,
      };
    });

    if (!opts.includeAutomatic) rules = rules.filter(r => r.tier !== 'automatic');
    if (opts.unusedOnly) rules = rules.filter(r => r.enabled && r.packets === 0);

    return {
      rules,
      note: (to?.note ?? '') +
        (kept ? `${kept} rule(s) on an interface group are included although it is not known whether the interface is in it: that needs the privileges "Firewall: Groups" and "Status: Interfaces". ` : '') +
        'Rules are in evaluation order: the tier (automatic, floating, group, interface) outranks the sequence ' +
        'number. Packet counters count since the ruleset was last loaded, so a 0 after a recent reload ' +
        'or reboot does not prove a rule is unused.',
    };
  }
}
