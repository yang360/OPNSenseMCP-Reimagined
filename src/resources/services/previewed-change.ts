// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

import { isDryRunResponse, type OPNSenseAPIClient } from '../../api/client.js';

/** A change to one stored item, worked out but not sent yet. */
export interface PlannedChange<V> {
  /** What it does, e.g. "create dnsmasq reservation". */
  action: string;
  /** The item as it is now; null when it is created. */
  before: V | null;
  /** The item as it will be; null when it is deleted. */
  after: V | null;
  warnings: string[];
  /** The request that saves the change. */
  send: { path: string; body: Record<string, unknown> };
  /** Reads the item back once applied. */
  readBack: (uuid: string) => Promise<V | null>;
}

/** The service that has to load the saved change. */
export interface AppliesTo {
  reconfigure: string;
  /** What applying does to the network, for the preview. */
  effect: string;
}

/**
 * Shows a change, or with `confirm` saves and applies it. OPNsense saves and
 * applies in two requests, so a change that is saved but not applied is an
 * error that says so: it goes live with the next apply, whoever does that.
 */
export async function previewOrApply<V extends { uuid: string }>(
  client: OPNSenseAPIClient, change: PlannedChange<V>, service: AppliesTo, confirm: boolean,
): Promise<Record<string, unknown>> {
  const { action, before, after, warnings } = change;
  const shown = { action, before, after, ...(warnings.length ? { warnings } : {}) };
  if (!confirm) {
    return {
      preview: true, ...shown, effect: service.effect,
      next: 'Nothing was changed. To save and apply this, call again with the same arguments and confirm=true.',
    };
  }

  const res = await client.post<any>(change.send.path, change.send.body);
  if (isDryRunResponse(res)) return { dryRun: true, detail: shown };
  if (res?.result !== (after ? 'saved' : 'deleted')) {
    throw new Error(`could not ${action}, nothing was saved: ${JSON.stringify(res?.validations ?? res)}`);
  }

  const notApplied = 'It is saved but NOT applied: it goes live with the next apply or restart of the service.';
  let applied: any;
  try {
    applied = await client.post<any>(service.reconfigure, {});
  } catch (e) {
    throw new Error(`${action}: applying failed: ${(e as Error).message}. ${notApplied}`);
  }
  if (String(applied?.status ?? '').trim().toLowerCase() !== 'ok') {
    throw new Error(`${action}: applying failed: ${JSON.stringify(applied)}. ${notApplied}`);
  }

  const uuid = before?.uuid ?? String(res.uuid ?? '');
  const now = await change.readBack(uuid);
  if (after ? !now : now) throw new Error(`${action}: applied, but reading ${uuid} back shows it is ${after ? 'missing' : 'still there'}`);
  return { applied: true, action, before, after: now, ...(warnings.length ? { warnings } : {}) };
}

/** The one item `matches` picks from `items`; an error that lists the candidates when it is not exactly one. */
export function exactlyOne<V extends { uuid: string }>(items: V[], matches: (v: V) => boolean, what: string, wanted: string, label: (v: V) => string): V {
  const hits = items.filter(matches);
  if (hits.length === 1) return hits[0];
  if (!hits.length) throw new Error(`no ${what} matches ${wanted}`);
  throw new Error(`${wanted} matches ${hits.length} ${what}s; pass the uuid: ${hits.map(h => `${label(h)} (${h.uuid})`).join(', ')}`);
}

/** A comma-separated model value as a list. */
export const csv = (value: unknown): string[] => String(value ?? '').split(',').map(s => s.trim()).filter(Boolean);
/** OPNsense's "1"/"0" as a boolean. */
export const on = (value: unknown): boolean => String(value ?? '') === '1';
/** A boolean in OPNsense's form. */
export const bit = (value: boolean): string => (value ? '1' : '0');
/** Whether every word of `search` is somewhere in `item`. */
export function hasWords(item: unknown, search = ''): boolean {
  const text = JSON.stringify(item).toLowerCase();
  return search.toLowerCase().split(/\s+/).filter(Boolean).every(w => text.includes(w));
}
