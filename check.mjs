// TDA's daily check of the free TV channel lists.
// From GitHub's servers, every server named in the free lists (its streams, its channel pictures, its guides) is
// greeted once over a secure connection, and nothing is downloaded from it. A server whose certificate is broken
// (expired, revoked, made for another name, signed by itself) or whose name no longer exists is written to
// status.json. TDA reads that file and never connects to those servers from its users' computers, so their security
// software has nothing to warn about.
// Servers are written as fingerprints (the first 16 letters of a SHA-1), not as addresses.
import tls from 'node:tls';
import dns from 'node:dns/promises';
import crypto from 'node:crypto';
import fs from 'node:fs';

const LISTS = [
  'https://iptv-org.github.io/iptv/index.m3u',
  'https://raw.githubusercontent.com/Free-TV/IPTV/master/playlist.m3u8',
  'https://raw.githubusercontent.com/BuddyChewChew/app-m3u-generator/main/playlists/plutotv_all.m3u',
  'https://raw.githubusercontent.com/BuddyChewChew/app-m3u-generator/main/playlists/samsungtvplus_all.m3u',
  'https://raw.githubusercontent.com/BuddyChewChew/app-m3u-generator/main/playlists/plex_all.m3u',
  'https://raw.githubusercontent.com/Izanami1618/AdultChannels/main/%2B18%20Channels',
  'https://raw.githubusercontent.com/playem69/iptv/main/playlist.m3u',
];
const WAIT = 10000, AT_ONCE = 64;

export const fp = s => crypto.createHash('sha1').update(String(s).toLowerCase()).digest('hex').slice(0, 16);
export const siteOf = h => { h = String(h).toLowerCase(); if (/^[\d.]+$|:/.test(h)) return h; const p = h.split('.'); return p.slice(-(p.length > 2 && p[p.length - 1].length === 2 && p[p.length - 2].length <= 3 ? 3 : 2)).join('.'); };

// every address in a list: streams, pictures (tvg-logo) and guides (x-tvg-url, url-tvg)
export function addresses(text) {
  const out = []; const t = String(text || '');
  for (const m of t.matchAll(/(?:tvg-logo|x-tvg-url|url-tvg)="([^"]+)"/gi)) m[1].split(',').forEach(u => out.push(u.trim()));
  for (const line of t.replace(/\r/g, '').split('\n')) { const l = line.trim(); if (/^https?:\/\//i.test(l)) out.push(l); }
  return out;
}

// a certificate that cannot be trusted, by Node's own names for it
const BAD_CERT = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|ALTNAME|HOSTNAME|REVOKED|EXPIRED|NOT_YET_VALID/i;
export function greet(host, port) {
  return new Promise(done => {
    let over = false; const end = v => { if (over) return; over = true; clearTimeout(tm); try { s.destroy(); } catch (e) { /* gone */ } done(v); };
    const s = tls.connect({ host, port, servername: /^[\d.]+$|:/.test(host) ? undefined : host, rejectUnauthorized: true, ALPNProtocols: ['http/1.1'] });
    const tm = setTimeout(() => end({ v: '?', why: 'no answer' }), WAIT);
    s.once('secureConnect', () => end({ v: 'ok' }));
    s.once('error', e => { const code = String(e.code || e.message || ''); end(BAD_CERT.test(code) ? { v: 'c', why: code } : { v: '?', why: code }); });
  });
}
async function exists(host) {
  if (/^[\d.]+$|:/.test(host)) return true;
  try { await dns.lookup(host); return true; } catch (e) { return e.code !== 'ENOTFOUND'; }
}

async function main() {
  const hosts = new Map(); let read = 0;
  for (const url of LISTS) {
    try { const r = await fetch(url, { signal: AbortSignal.timeout(60000), headers: { 'User-Agent': 'TDA channel check' } });
      if (!r.ok) { console.log('list answered', r.status, url); continue; }
      const text = await r.text(); read++; let n = 0;
      for (const a of addresses(text)) { let u; try { u = new URL(a); } catch (e) { continue; } if (u.protocol !== 'https:' && u.protocol !== 'http:') continue;
        const key = u.hostname.toLowerCase() + ':' + (u.port || (u.protocol === 'https:' ? 443 : 80)); if (!hosts.has(key)) hosts.set(key, { host: u.hostname.toLowerCase(), port: Number(u.port) || (u.protocol === 'https:' ? 443 : 80), https: u.protocol === 'https:' }); n++; }
      console.log('read', n, 'addresses from', url);
    } catch (e) { console.log('list failed', url, e.message); }
  }
  if (read < 3) throw new Error('Too few lists could be read; the old status.json is kept');
  const all = [...hosts.values()]; console.log(all.length, 'servers to greet');
  const verdict = new Map(); let i = 0;
  await Promise.all(Array.from({ length: AT_ONCE }, async () => {
    while (i < all.length) { const h = all[i++];
      if (!(await exists(h.host))) { verdict.set(h, { v: 'g', why: 'name does not exist' }); continue; }
      verdict.set(h, h.https ? await greet(h.host, h.port) : { v: 'ok' }); }
  }));
  // a server that gave no clear answer is greeted once more, slowly
  const unsure = [...verdict].filter(([h, r]) => r.v === '?' && h.https).map(([h]) => h); let j = 0;
  await Promise.all(Array.from({ length: 16 }, async () => { while (j < unsure.length) { const h = unsure[j++]; const r = await greet(h.host, h.port); if (r.v !== '?') verdict.set(h, r); } }));
  console.log('greeted again', unsure.length, 'unsure servers');
  // a whole site is marked only when it has two or more servers and every one of them has a broken certificate
  const bySite = new Map();
  for (const [h, r] of verdict) { if (!h.https) continue; const s = siteOf(h.host); const x = bySite.get(s) || { n: 0, bad: 0, ok: 0, unsure: 0 }; x.n++; if (r.v === 'c') x.bad++; if (r.v === 'ok') x.ok++; if (r.v === '?') x.unsure++; bySite.set(s, x); }
  for (const [s, x] of bySite) if (x.bad && x.bad < x.n) console.log('mixed site', s, JSON.stringify(x));
  const out = { v: 1, at: new Date().toISOString(), servers: all.length, hosts: {}, sites: {} };
  const count = { ok: 0, c: 0, g: 0, '?': 0 };
  for (const [h, r] of verdict) { count[r.v]++; if (r.v === 'c' || r.v === 'g') out.hosts[fp(h.host)] = r.v; }
  for (const [s, x] of bySite) if (x.n >= 2 && x.bad === x.n) out.sites[fp(s)] = 'c';
  fs.writeFileSync('status.json', JSON.stringify(out));
  console.log('answered', count.ok, '· broken certificate', count.c, '· name gone', count.g, '· not sure (left out)', count['?'], '· whole sites', Object.keys(out.sites).length);
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) main().catch(e => { console.error(e.message); process.exit(1); });
