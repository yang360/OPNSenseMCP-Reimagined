// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

// Tools: dnsmasq DHCP reservations, ranges, options and tags.
import { DnsmasqDhcpResource, type RangeFields, type ReservationFields } from '../resources/services/dhcp/dnsmasq.js';
import { defineFeature, given, required } from './define.js';

const CONFIRM = { type: 'boolean', description: 'Save and apply. Without it the call only shows the change, before and after', default: false } as const;
const SEARCH = { type: 'string', description: 'Only entries with all these words, in any field' } as const;
const requires = { minVersion: '25.1.6' };  // dnsmasq/settings/*Range, dnsmasq/leases

const RESERVATION = {
  hostname: { type: 'string', description: 'Hostname, without the domain' },
  domain: { type: 'string', description: 'Domain of the host' },
  ip: { type: 'array', items: { type: 'string' }, description: 'Addresses: at most one IPv4, and IPv6 ones; a partial IPv6 address such as ::17 takes the prefix of the range' },
  mac: { type: 'array', items: { type: 'string' }, description: 'MAC addresses of the client' },
  clientId: { type: 'string', description: 'DHCP client identifier, or the DUID for DHCPv6, as 00:01:... or *' },
  tag: { type: 'string', description: 'Tag to set for this client; see list_dnsmasq_tags' },
  leaseTime: { type: 'number', description: 'Lease time in seconds' },
  ignore: { type: 'boolean', description: 'Do not answer this client at all' },
  description: { type: 'string', description: 'Description' },
} as const;
const ALLOW_DUPLICATE_MAC = { type: 'boolean', description: 'Allow a MAC that has a reservation already, e.g. one card on several VLANs', default: false } as const;
const WHICH = { type: 'string', description: 'Reservation uuid, MAC, reserved IP or hostname' } as const;

const RANGE = {
  interface: { type: 'string', description: 'Interface, by id (opt3) or description; empty for any' },
  start: { type: 'string', description: 'First address; for IPv6 with constructor6 a partial one such as ::1000' },
  end: { type: 'string', description: 'Last address' },
  subnetMask: { type: 'string', description: 'IPv4 subnet mask, only for a network the firewall has no address in (25.7 and later)' },
  constructor6: { type: 'string', description: 'IPv6: interface whose prefix completes a partial start and end address' },
  prefixLength: { type: 'number', description: 'IPv6 prefix length' },
  staticOnly: { type: 'boolean', description: 'Only answer clients with a reservation' },
  leaseTime: { type: 'number', description: 'Lease time in seconds' },
  domain: { type: 'string', description: 'Domain handed to clients of this range' },
  raModes: { type: 'array', items: { type: 'string', enum: ['ra-only', 'slaac', 'ra-names', 'ra-stateless', 'ra-advrouter', 'off-link'] }, description: 'IPv6 router advertisement modes' },
  tag: { type: 'string', description: 'Tag to set for clients of this range; see list_dnsmasq_tags' },
  description: { type: 'string', description: 'Description' },
} as const;
const WHICH_RANGE = { type: 'string', description: 'Range uuid or its start address' } as const;

export default defineFeature({
  name: 'dnsmasq',
  title: 'DHCP (dnsmasq)',
  resources: ({ client }) => ({ dnsmasq: new DnsmasqDhcpResource(client) }),
  tools: [
    {
      name: 'list_dnsmasq_reservations',
      description: 'List dnsmasq DHCP reservations: addresses, MACs, DUID, hostname, tag. For current leases use list_dhcp_leases.',
      inputSchema: { type: 'object', properties: { search: SEARCH } },
      writes: 'none', requires,
      json: ({ res, args }) => res.dnsmasq.listReservations(args.search as string | undefined),
    },
    {
      name: 'create_dnsmasq_reservation',
      description: 'Reserve an address or hostname for a client in dnsmasq DHCP. Needs mac or clientId, and ip or hostname. Refuses an address or MAC that is already reserved. Shows the change first; confirm=true applies it.',
      inputSchema: { type: 'object', properties: { ...RESERVATION, allowDuplicateMac: ALLOW_DUPLICATE_MAC, confirm: CONFIRM } },
      writes: 'firewall', requires,
      json: ({ res, args }) => res.dnsmasq.createReservation(given<ReservationFields>(args, Object.keys(RESERVATION)),
        { confirm: args.confirm === true, allowDuplicateMac: args.allowDuplicateMac === true }),
    },
    {
      name: 'update_dnsmasq_reservation',
      description: 'Change a dnsmasq DHCP reservation. Fields left out stay as they are; an empty one is cleared; ip and mac replace the whole list. Shows the change first; confirm=true applies it.',
      inputSchema: { type: 'object', properties: { reservation: WHICH, ...RESERVATION, allowDuplicateMac: ALLOW_DUPLICATE_MAC, confirm: CONFIRM }, required: ['reservation'] },
      writes: 'firewall', requires,
      json: ({ res, args }) => res.dnsmasq.updateReservation(required(args, 'reservation'), given<ReservationFields>(args, Object.keys(RESERVATION)),
        { confirm: args.confirm === true, allowDuplicateMac: args.allowDuplicateMac === true }),
    },
    {
      name: 'delete_dnsmasq_reservation',
      description: 'Delete a dnsmasq DHCP reservation. Shows it first; confirm=true deletes it.',
      inputSchema: { type: 'object', properties: { reservation: WHICH, confirm: CONFIRM }, required: ['reservation'] },
      writes: 'firewall', requires,
      json: ({ res, args }) => res.dnsmasq.deleteReservation(required(args, 'reservation'), args.confirm === true),
    },
    {
      name: 'list_dnsmasq_ranges',
      description: 'List dnsmasq DHCP ranges, IPv4 and IPv6, with their router advertisement modes',
      inputSchema: { type: 'object', properties: { search: SEARCH } },
      writes: 'none', requires,
      json: ({ res, args }) => res.dnsmasq.listRanges(args.search as string | undefined),
    },
    {
      name: 'create_dnsmasq_range',
      description: 'Add a dnsmasq DHCP range. Warns when it overlaps another. Shows the change first; confirm=true applies it.',
      inputSchema: { type: 'object', properties: { ...RANGE, confirm: CONFIRM }, required: ['start'] },
      writes: 'firewall', requires,
      json: ({ res, args }) => res.dnsmasq.createRange(given<RangeFields>(args, Object.keys(RANGE)), args.confirm === true),
    },
    {
      name: 'update_dnsmasq_range',
      description: 'Change a dnsmasq DHCP range. Fields left out stay as they are. Shows the change first; confirm=true applies it.',
      inputSchema: { type: 'object', properties: { range: WHICH_RANGE, ...RANGE, confirm: CONFIRM }, required: ['range'] },
      writes: 'firewall', requires,
      json: ({ res, args }) => res.dnsmasq.updateRange(required(args, 'range'), given<RangeFields>(args, Object.keys(RANGE)), args.confirm === true),
    },
    {
      name: 'delete_dnsmasq_range',
      description: 'Delete a dnsmasq DHCP range. Shows it first; confirm=true deletes it.',
      inputSchema: { type: 'object', properties: { range: WHICH_RANGE, confirm: CONFIRM }, required: ['range'] },
      writes: 'firewall', requires,
      json: ({ res, args }) => res.dnsmasq.deleteRange(required(args, 'range'), args.confirm === true),
    },
    {
      name: 'list_dnsmasq_options',
      description: 'List the DHCP options dnsmasq sends (DNS servers, routers, vendor options), with their interface and tags',
      inputSchema: { type: 'object', properties: { search: SEARCH } },
      writes: 'none', requires,
      json: ({ res, args }) => res.dnsmasq.listOptions(args.search as string | undefined),
    },
    {
      name: 'list_dnsmasq_tags',
      description: 'List the tags dnsmasq DHCP uses to pick ranges and options',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none', requires,
      json: ({ res }) => res.dnsmasq.listTags(),
    },
  ],
});
