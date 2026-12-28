// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

// Tools: Unbound host overrides.
import { HostOverrideResource, RECORD_TYPES, type HostOverrideFields } from '../resources/services/dns/host-overrides.js';
import { defineFeature, given, required } from './define.js';

const CONFIRM = { type: 'boolean', description: 'Save and apply. Without it the call only shows the change, before and after', default: false } as const;
const requires = { minVersion: '22.1.5' };  // unbound/settings/*HostOverride
const WHICH = { type: 'string', description: 'Override uuid, or its full name when only one record has it' } as const;

const FIELDS = {
  hostname: { type: 'string', description: 'Host part, * for a wildcard; empty for the domain itself' },
  domain: { type: 'string', description: 'Domain, e.g. example.net' },
  type: { type: 'string', enum: [...RECORD_TYPES], description: 'Record type. New ones default to A, or AAAA for an IPv6 address' },
  ip: { type: 'string', description: 'Address (A and AAAA)' },
  mx: { type: 'string', description: 'Mail server (MX)' },
  mxPriority: { type: 'number', description: 'Priority (MX)' },
  txt: { type: 'string', description: 'Text (TXT)' },
  ttl: { type: 'number', description: 'Time to live in seconds (recent releases)' },
  addPtr: { type: 'boolean', description: 'Also answer the reverse lookup (recent releases). New ones default to true' },
  description: { type: 'string', description: 'Description' },
  enabled: { type: 'boolean', description: 'Whether Unbound answers with it. New ones default to true' },
} as const;

export default defineFeature({
  name: 'dns-overrides',
  title: 'DNS host overrides (Unbound)',
  resources: ({ client }) => ({ overrides: new HostOverrideResource(client) }),
  tools: [
    {
      name: 'list_unbound_host_overrides',
      description: 'List Unbound host overrides: the A, AAAA, MX and TXT records the firewall answers itself',
      inputSchema: { type: 'object', properties: { search: { type: 'string', description: 'Only entries with all these words, in any field' } } },
      writes: 'none', requires,
      json: ({ res, args }) => res.overrides.list(args.search as string | undefined),
    },
    {
      name: 'create_unbound_host_override',
      description: 'Add an Unbound host override (a local DNS record). Refuses one that exists; warns when the name has other records. Shows the change first; confirm=true applies it.',
      inputSchema: { type: 'object', properties: { ...FIELDS, confirm: CONFIRM }, required: ['domain'] },
      writes: 'firewall', requires,
      json: ({ res, args }) => res.overrides.create(given<HostOverrideFields>(args, Object.keys(FIELDS)), args.confirm === true),
    },
    {
      name: 'update_unbound_host_override',
      description: 'Change, enable or disable an Unbound host override. Fields left out stay as they are. Shows the change first; confirm=true applies it.',
      inputSchema: { type: 'object', properties: { override: WHICH, ...FIELDS, confirm: CONFIRM }, required: ['override'] },
      writes: 'firewall', requires,
      json: ({ res, args }) => res.overrides.update(required(args, 'override'), given<HostOverrideFields>(args, Object.keys(FIELDS)), args.confirm === true),
    },
    {
      name: 'delete_unbound_host_override',
      description: 'Delete an Unbound host override and its aliases. Shows it first; confirm=true deletes it.',
      inputSchema: { type: 'object', properties: { override: WHICH, confirm: CONFIRM }, required: ['override'] },
      writes: 'firewall', requires,
      json: ({ res, args }) => res.overrides.delete(required(args, 'override'), args.confirm === true),
    },
  ],
});
