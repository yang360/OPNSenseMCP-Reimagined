// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: NAT: outbound, one-to-one, NPT and port forwards.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { flag } from '../utils/flag.js';
import { NATResource } from '../resources/firewall/nat.js';
import type { FilterRule, NatReflection } from '../resources/firewall/nat-api.js';
import { RULES_EFFECT } from '../utils/preview.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'nat',
  title: 'NAT',
  resources: ({ client, ssh }) => ({ nat: new NATResource(client, ssh) }),
  tools: [
    {
      name: 'nat_list_outbound',
      description: 'List outbound (source) NAT rules, including the ones OPNsense generates automatically (automatic: true). Before 26.1 this also lists the rules from Firewall > NAT > Outbound (legacy: true, uuid "#<n>"), read from the config backup API. From 26.1.11, in automatic or disabled mode, manual rules are not in effect and the NAT API hides them; they are listed from the config backup API with inactive: true.',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { configReadBefore: '26.1' },
      handler: async ({ res }) => {
        try {
          const { rules, note } = await res.nat.listOutbound();
          return {
            content: [
              { type: 'text', text: JSON.stringify(rules, null, 2) },
              ...(note ? [{ type: 'text' as const, text: `Note: ${note}` }] : []),
            ]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to list outbound NAT rules: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_list_one_to_one',
      description: 'List 1:1 NAT rules (OPNsense API)',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '24.1.9' },  // firewall/one_to_one and firewall/npt: API-only listings
      json: ({ res }) => res.nat.listOneToOneRules(),
    },
    {
      name: 'nat_list_npt',
      description: 'List IPv6 network prefix translation (NPTv6) rules (OPNsense API)',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '24.1' },  // firewall/one_to_one and firewall/npt: API-only listings
      json: ({ res }) => res.nat.listNPTRules(),
    },
    {
      name: 'nat_list_port_forwards',
      description: 'List all port forward rules, with logging, NAT reflection and how their traffic gets past the filter (filter_rule). API from OPNsense 26.1; before that read from the config backup API (legacy: true, uuid "#<n>").',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { configReadBefore: '26.1' },
      handler: async ({ res }) => {
        try {
          const rules = await res.nat.listPortForwards();
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(rules, null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to list port forward rules: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_get_mode',
      description: 'Get current outbound NAT mode (automatic, hybrid, manual, disabled). API from 26.1.11, config backup API before.',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { configReadBefore: '26.1.11' },
      handler: async ({ res }) => {
        try {
          const mode = await res.nat.getOutboundMode();
          return {
            content: [{
              type: 'text',
              text: `Current NAT mode: ${mode}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to get NAT mode: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_set_mode',
      description: 'Set outbound NAT mode (automatic, hybrid, manual, disabled). API from 26.1.11; SSH before.',
      inputSchema: {
        type: 'object',
        properties: {
          mode: {
            type: 'string',
            enum: ['automatic', 'hybrid', 'manual', 'advanced', 'disabled'],
            description: "NAT mode to set ('advanced' is OPNsense's name for manual)"
          }
        },
        required: ['mode']
      },
      writes: 'firewall',
      requires: { sshBefore: '26.1.11' },
      preview: async ({ res, args }) => {
        const mode = args.mode === 'advanced' ? 'manual' : args.mode as string;
        return {
          action: 'set the outbound NAT mode', before: { mode: await res.nat.getOutboundMode() }, after: { mode },
          warnings: {
            automatic: ['Manual outbound rules are not in effect in this mode'],
            manual: ['OPNsense makes no outbound rules by itself in this mode: networks without a manual rule lose Internet access'],
            disabled: ['No outbound NAT at all: networks with private addresses lose Internet access'],
          }[mode] ?? [],
          effect: RULES_EFFECT,
        };
      },
      handler: async ({ res, args, ctx }) => {
        if (!args || !args.mode) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'mode parameter is required'
          );
        }

        try {
          const success = await res.nat.setOutboundMode(args.mode as any);
          return {
            content: [{
              type: 'text',
              text: success ? 
                ctx.writeDone(`NAT mode set to: ${args.mode}`) :
                `❌ Failed to set NAT mode to: ${args.mode}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to set NAT mode: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_create_outbound_rule',
      description: 'Create an outbound NAT rule',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { type: 'string', description: 'Outbound interface (e.g., wan)' },
          source_net: { type: 'string', description: 'Source network (e.g., 192.168.1.0/24)' },
          destination_net: { type: 'string', description: 'Destination network (e.g., any)' },
          target: { type: 'string', description: 'NAT target IP (empty for no NAT)' },
          nonat: { type: 'string', description: 'Set to "1" (or true) for no NAT (exception rule)' },
          description: { type: 'string', description: 'Rule description' },
          enabled: { type: 'string', description: '1 (or true) to enable, 0 (or false) to disable', default: '1' }
        },
        required: ['interface', 'source_net', 'destination_net']
      },
      writes: 'firewall',
      preview: async ({ args }, planned) => ({ action: 'create outbound NAT rule', before: null, after: planned[0].data?.rule ?? args, effect: RULES_EFFECT }),
      handler: async ({ res, args, ctx }) => {
        if (!args || !args.interface || !args.source_net || !args.destination_net) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'interface, source_net, and destination_net parameters are required'
          );
        }

        try {
          const result = await res.nat.createOutboundRule({
            interface: args.interface as string,
            source_net: args.source_net as string,
            destination_net: args.destination_net as string,
            target: args.target as string,
            nonat: flag(args.nonat, '0'),
            description: args.description as string,
            enabled: flag(args.enabled, '1')
          });

          return {
            content: [{
              type: 'text',
              text: ctx.writeDone(`Created outbound NAT rule with UUID: ${result.uuid}`)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to create outbound NAT rule: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_delete_outbound_rule',
      description: 'Delete a manual outbound NAT rule by uuid, "#<n>" for a legacy rule (before 26.1, needs SSH), or its exact description if that is unique',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'NAT rule UUID (for API mode)' },
          description: { type: 'string', description: 'Exact rule description (used when no uuid is given)' }
        }
      },
      writes: 'firewall',
      requires: { partlySshBefore: '26.1' },
      preview: async ({ res, args }, planned) => ({
        action: 'delete outbound NAT rule', effect: RULES_EFFECT, after: null,
        before: await res.nat.plannedDelete(planned, 'source_nat', String(args.description || args.uuid)),
      }),
      handler: async ({ res, args, ctx }) => {
        if (!args || (!args.uuid && !args.description)) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'Either uuid (for API mode) or description (for SSH mode) parameter is required'
          );
        }

        try {
          // Use description for SSH mode, UUID for API mode
          const identifier = args.description || args.uuid;
          await res.nat.deleteOutboundRule(identifier as string);
          return {
            content: [{
              type: 'text',
              text: ctx.writeDone(`Deleted outbound NAT rule: ${identifier}`)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to delete outbound NAT rule: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_create_port_forward',
      description: 'Create a port forward rule. From OPNsense 26.1 its traffic stays blocked until a rule passes it: set filter_rule, or create one with create_firewall_rule. API from 26.1; before that over SSH, where a unique description is required and the forward passes its own traffic.',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { type: 'string', description: 'Inbound interface (e.g., wan), by identifier or, from 26.1, description' },
          protocol: { type: 'string', enum: ['tcp', 'udp', 'tcp/udp'], description: 'Protocol' },
          source_net: { type: 'string', description: 'Only from this source: address, network or alias (default any)' },
          source_not: { type: 'boolean', description: 'Invert the source match: anything that is NOT source_net (26.1)', default: false },
          source_port: { type: 'string', description: 'Only from this source port; clients normally use a random one, so rarely right (26.1)' },
          destination_net: { type: 'string', description: "Address the traffic is sent to: address, network or alias (default: the interface's own address)" },
          destination_not: { type: 'boolean', description: 'Invert the destination match: anything that is NOT destination_net, e.g. to redirect DNS that goes to other servers (26.1)', default: false },
          destination_port: { type: 'string', description: 'External port(s)' },
          target: { type: 'string', description: 'Internal target IP' },
          local_port: { type: 'string', description: 'Internal port(s)' },
          ipprotocol: { type: 'string', enum: ['inet', 'inet6', 'inet46'], description: 'Address family (default: that of the addresses given, else inet). inet6 and inet46 need 26.1' },
          log: { type: 'boolean', description: 'Log packets that match', default: false },
          nat_reflection: { type: 'string', enum: ['default', 'enable', 'disable'], description: "Whether inside hosts can use the forward through the outside address; default is the firewall's own setting (26.1)" },
          filter_rule: { type: 'string', enum: ['none', 'rule', 'pass'], description: 'none (default from 26.1): make no rule. rule: OPNsense adds a matching pass rule after all other rules, so a block rule still wins. pass: matching traffic skips the firewall rules' },
          description: { type: 'string', description: 'Rule description' },
          enabled: { type: 'string', description: '1 (or true) to enable, 0 (or false) to disable', default: '1' }
        },
        required: ['interface', 'protocol', 'destination_port', 'target']
      },
      writes: 'firewall',
      requires: { sshBefore: '26.1' },
      preview: async ({ args }, planned) => {
        const after = NATResource.plannedPortForward(planned);
        const to = `${args.target}:${args.local_port || args.destination_port}`;
        const warning = after && {
          none: `No firewall rule is made: the traffic stays blocked until a rule on this interface passes ${args.protocol} to ${to}. Set filter_rule to "rule" to have OPNsense add one`,
          rule: `OPNsense adds a rule that passes ${args.protocol} to ${to}. It comes after all other rules, so a block rule that matches still wins`,
          pass: 'Matching traffic skips the firewall rules: no block rule applies to it',
        }[after.filter_rule as FilterRule];
        return { action: 'create port forward', before: null, after: after ?? args, warnings: warning ? [warning] : [], effect: RULES_EFFECT };
      },
      handler: async ({ res, args, ctx }) => {
        if (!args || !args.interface || !args.protocol || !args.destination_port || !args.target) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'interface, protocol, destination_port, and target parameters are required'
          );
        }

        try {
          const result = await res.nat.createPortForward({
            interface: args.interface as string,
            protocol: args.protocol as string,
            destination_port: args.destination_port as string,
            target: args.target as string,
            local_port: args.local_port as string || args.destination_port as string,
            source_net: args.source_net as string || undefined,
            source_not: args.source_not === true,
            source_port: args.source_port as string || undefined,
            destination_net: args.destination_net as string || undefined,
            destination_not: args.destination_not === true,
            ipprotocol: args.ipprotocol as string || undefined,
            log: args.log === true,
            reflection: args.nat_reflection as NatReflection || undefined,
            filter_rule: args.filter_rule as FilterRule || undefined,
            description: args.description as string,
            enabled: flag(args.enabled, '1') !== '0'
          });

          return {
            content: [{
              type: 'text',
              text: ctx.writeDone(`Created port forward rule with UUID: ${result.uuid}`)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to create port forward: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_delete_port_forward',
      description: 'Delete a port forward rule. API from OPNsense 26.1; SSH before.',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Port forward uuid, "#<n>" from nat_list_port_forwards before 26.1, or its exact unique description' }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      requires: { sshBefore: '26.1' },
      preview: async ({ res, args }, planned) => ({
        action: 'delete port forward', effect: RULES_EFFECT, after: null, before: await res.nat.plannedDelete(planned, 'd_nat', String(args.uuid)),
      }),
      handler: async ({ res, args, ctx }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.nat.deletePortForward(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: ctx.writeDone(`Deleted port forward rule: ${args.uuid}`)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to delete port forward: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_analyze_config',
      description: 'Analyze NAT configuration for issues',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { configReadBefore: '26.1.11' },
      handler: async ({ res }) => {
        try {
          const analysis = await res.nat.analyzeNATConfiguration();
          return {
            content: [{
              type: 'text',
              text: `NAT Configuration Analysis:
                
Mode: ${analysis.mode}

Rules:
- Outbound: ${analysis.rules.outbound}
- Port Forwards: ${analysis.rules.portForwards}
- One-to-One: ${analysis.rules.oneToOne}
- NPT (IPv6): ${analysis.rules.npt}

Issues:
${analysis.issues.length > 0 ? analysis.issues.map(i => `- ${i}`).join('\n') : '- No issues detected'}

Recommendations:
${analysis.recommendations.length > 0 ? analysis.recommendations.map(r => `- ${r}`).join('\n') : '- No recommendations'}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to analyze NAT configuration: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_apply_changes',
      description: 'Apply NAT configuration changes',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'firewall',
      preview: async () => ({ action: 'apply the saved NAT and firewall rules', effect: RULES_EFFECT }),
      handler: async ({ res, ctx }) => {
        try {
          await res.nat.applyNATChanges();
          return {
            content: [{
              type: 'text',
              text: ctx.writeDone('NAT configuration changes applied')
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to apply NAT changes: ${error.message}`
          );
        }
      },
    },
  ],
});
