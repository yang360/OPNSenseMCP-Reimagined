// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// No secrets in what a tool returns or a macro records (#238).
import { describe, it, expect } from '@jest/globals';
import { REDACTED, holdsPlaceholder, isSecretField, scrubSecrets, scrubSecretsInText, scrubUrls } from '../../src/utils/scrub-secrets.js';

describe('scrubSecrets', () => {
  it('replaces the values of secret fields, at any depth', () => {
    const wg = { rows: [{ name: 'wg0', privkey: 'AAAA', pubkey: 'BBBB', psk: 'CCCC', peers: [{ presharedkey: 'DDDD' }] }] };
    expect(scrubSecrets(wg)).toEqual({ rows: [{ name: 'wg0', privkey: REDACTED, pubkey: 'BBBB', psk: REDACTED, peers: [{ presharedkey: REDACTED }] }] });
    expect(scrubSecrets({ alias: { password: 'p', username: 'u', content: 'https://x' } })).toEqual({ alias: { password: REDACTED, username: 'u', content: 'https://x' } });
    expect(scrubSecrets({ cert: { prv: '-----BEGIN', crt: 'pub', keyid: 'k' } })).toEqual({ cert: { prv: REDACTED, crt: 'pub', keyid: 'k' } });
    expect(scrubSecrets({ ddns: { tsig_key: 'x', key_secret: 'y', key_name: 'n' }, monit: { auth_pass: 'z' } }))
      .toEqual({ ddns: { tsig_key: REDACTED, key_secret: REDACTED, key_name: 'n' }, monit: { auth_pass: REDACTED } });
  });

  it('keeps an empty value, and fields that only mention a key or a password', () => {
    expect(scrubSecrets({ password: '', pubkey: 'p', key_type: 'rsa', bypass: 'x', password_set: true })).toEqual({ password: '', pubkey: 'p', key_type: 'rsa', bypass: 'x', password_set: true });
  });
});

describe('scrubSecretsInText', () => {
  it('scrubs JSON answers and keeps their formatting', () => {
    const answer = JSON.stringify({ instances: [{ privkey: 'AAAA', name: 'wg0' }] }, null, 2);
    expect(scrubSecretsInText(answer)).toBe(JSON.stringify({ instances: [{ privkey: REDACTED, name: 'wg0' }] }, null, 2));
  });

  it('scrubs "field": "value" pairs inside other text', () => {
    expect(scrubSecretsInText('Created: {"name":"x","secret":"s3cr\\"et"} ok')).toBe(`Created: {"name":"x","secret":"${REDACTED}"} ok`);
    expect(scrubSecretsInText('nothing secret here')).toBe('nothing secret here');
  });
});

describe('a tool answer', () => {
  it('reaches the caller without secrets, JSON or text tool alike', async () => {
    const { featureHarness } = await import('../helpers/feature-harness.js');
    const feature: any = {
      name: 'scrub-test', title: 'Scrub test', resources: ({ client }: any) => ({ client }),
      tools: [
        { name: 'json_tool', description: 'x', inputSchema: { type: 'object', properties: {} }, writes: 'none',
          json: async ({ res }: any) => res.client.get('/wireguard/server/get') },
        { name: 'text_tool', description: 'x', inputSchema: { type: 'object', properties: {} }, writes: 'none',
          handler: async ({ res }: any) => ({ content: [{ type: 'text', text: `Server: ${JSON.stringify(await res.client.get('/wireguard/server/get'))}` }] }) },
      ],
    };
    const fw = featureHarness(feature, { api: { 'GET /wireguard/server/get': { server: { privkey: 'AAAA', pubkey: 'BBBB' } } } });
    for (const tool of ['json_tool', 'text_tool']) {
      const text = await fw.text(tool);
      expect(text).not.toContain('AAAA');
      expect(text).toContain('BBBB');
    }
  });
});

describe('Kea DDNS secret (a viewer keeps Kea)', () => {
  it('is scrubbed from a Kea settings answer', () => {
    const out = scrubSecrets({ dhcpv4: { subnets: { subnet4: { a: { ddns_domain_key_name: 'k1', ddns_domain_key_secret: 'c2VjcmV0' } } } } }) as any;
    expect(out.dhcpv4.subnets.subnet4.a).toEqual({ ddns_domain_key_name: 'k1', ddns_domain_key_secret: '[redacted]' });
  });
});

describe('secret field names (review of 1.4.2)', () => {
  it.each(['clientSecret', 'sshPassword', 'basicAuthPassword', 'authToken', 'ldap_bindpw', 'otp_seed', 'smtp_pass', 'ddns_domain_key_secret', 'privkey'])('%s is a secret', n =>
    expect(isSecretField(n)).toBe(true));
  it.each(['pubkey', 'keyid', 'key_type', 'bypass', 'passthrough', 'tokenUrl', 'hostname', 'description', 'seedling', 'pass'])('%s is not', n =>
    expect(isSecretField(n)).toBe(false));
});

describe('secrets inside URLs', () => {
  const GEOIP = 'https://download.example.com/geoip?edition_id=Country-CSV&license_key=k3yV4lue&suffix=zip';
  it.each([
    [GEOIP, `https://download.example.com/geoip?edition_id=Country-CSV&license_key=${REDACTED}&suffix=zip`],
    [GEOIP.replaceAll('&', '&amp;'), `https://download.example.com/geoip?edition_id=Country-CSV&amp;license_key=${REDACTED}&amp;suffix=zip`],
    [GEOIP.replaceAll('&', '\\u0026'), `https://download.example.com/geoip?edition_id=Country-CSV\\u0026license_key=${REDACTED}\\u0026suffix=zip`],
    ['https://lists.example.net/a?key=abc', `https://lists.example.net/a?key=${REDACTED}`],
    ['https://lists.example.net/a?accessToken=a=b%3D#top', `https://lists.example.net/a?accessToken=${REDACTED}#top`],
    ['https://lists.example.net/a#access_token=abc&type=x', `https://lists.example.net/a#access_token=${REDACTED}&type=x`],
    ['https://u:p%40ss@lists.example.net/a', `https://u:${REDACTED}@lists.example.net/a`],
    ['two: https://a.example/?sig=1 and https://b.example/?apikey=2.', `two: https://a.example/?sig=${REDACTED} and https://b.example/?apikey=${REDACTED}`],
  ])('%s', (text, scrubbed) => expect(scrubUrls(text)).toBe(scrubbed));

  it.each(['https://a.example/list?keyboard=us&monkey=1&page=2', 'https://a.example:8443/x@y?q=1', 'https://[2001:db8::1]:443/a', 'https://user@a.example/', 'license_key=abc without a URL', 'https://a.example/?token='])('leaves %s alone', text =>
    expect(scrubUrls(text)).toBe(text));

  it('are blanked in a config diff, in JSON and in plain text', () => {
    const line = `<url>${GEOIP.replaceAll('&', '&amp;')}</url>`;
    for (const text of [JSON.stringify({ lines: [` ${line}`] }), `Output:\n${line}`, `Alias: {"content":["${GEOIP}"]}`]) {
      const out = scrubSecretsInText(text);
      expect(out).not.toContain('k3yV4lue');
      expect(out).toContain('edition_id=Country-CSV');
    }
  });

  it('are not recorded in a macro, and a macro that needs one is not replayed', async () => {
    const { redactSecrets, containsRedacted } = await import('../../src/macro/redact.js');
    const recorded = redactSecrets({ geoip: { url: GEOIP } });
    expect(JSON.stringify(recorded)).not.toContain('k3yV4lue');
    expect(containsRedacted(recorded)).toBe(true);
    expect(containsRedacted({ geoip: { url: 'https://a.example/' } })).toBe(false);
  });

  it('cannot be written back as a placeholder', async () => {
    const { featureHarness } = await import('../helpers/feature-harness.js');
    const { default: aliases } = await import('../../src/features/firewall-aliases.js');
    expect(holdsPlaceholder({ a: ['x', 'https://a.example/?key=[REDACTED]'] })).toBe(true);
    expect(holdsPlaceholder({ a: ['x'], b: null, c: 1 })).toBe(false);
    for (const confirm of [false, true]) {
      const h = featureHarness(aliases);
      expect(await h.text('update_firewall_alias', { alias: 'feeds', content: [scrubUrls(GEOIP)], confirm })).toMatch(/was not run: an argument contains "\[redacted\]"/);
      expect(h.requests).toEqual([]);
    }
  });
});
