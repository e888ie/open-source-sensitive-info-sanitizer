
(function (global) {
'use strict';

// Sensitive argument names. Union of three sources:
//   1. help.mikrotik.com "List of menus with sensitive parameters" (snapshot 2026-12-01);
//   2. RouterOS changelogs 7.16/7.19/7.21/7.22/7.24 — the sanitizer cannot assume
//      the exporting RouterOS release already hid a value, so it scrubs more
//      than any single release does;
//   3. /console/inspect 7.25 dictionary (probes by path, never whole read).
// BASE_KEYS: unambiguous compound names, safe to scrub in any menu.
// Ambiguous bare names (key/identity/pin/name/value/env/user/ssid/contact/
// location) are menu-scoped in MENU_KEYS; menus with no rule fall back to BASE.
const BASE_KEYS = [
  'password', 'new-password', 'old-password', 'confirm-new-password',
  'authentication-password', 'encryption-password',
  'eap-password', 'security.eap-password', 'mac-auth-password',
  'radius-password', 'smb-password', 'smb-server-password',
  'socks5-password', 'sshfs-password', 'ovpn-password', 'mschapv2-password',
  'web-private-password', 'paypal-password', 'connection-request-password',
  'nvme-tcp-password', 'nvme-tcp-server-password', 'self-encryption-password',
  'encryption-key', 'shared-secret', 'cak',
  'loid-password', 'ploam-password',
  'passphrase', 'security.passphrase', 'key-passphrase',
  'export-passphrase', 'challenge-passphrase', 'challenge-password',
  'private-passphrase', 'multi-passphrase', 'multi-passphrase-group',
  'auth-key', 'enc-key', 'gre-key', 'inkey', 'key-val', 'remote-key',
  'tcp-md5-key', 'preshared-key', 'pre-shared-key', 'pre-shared-key-xauth',
  'nv2-preshared-key', 'private-pre-shared-key',
  'wpa-pre-shared-key', 'wpa2-pre-shared-key',
  'static-key-0', 'static-key-1', 'static-key-2', 'static-key-3',
  'static-sta-private-key', 'management-protection-key',
  'vpn-private-key', 'vpn-peer-private-key',
  'private-key', 'public-key', 'eab-hmac-key', 'eab-key-b64', 'lacp-user-key',
  'hkdf-secret', 'ipsec-secret', 'ppk-secret', 'otp-secret', 'l2tp-secret',
  'sim-pin', 'secret', 'secrets', 'community', 'trap-community'
];
const MENU_KEYS = {
  '/container/envs': ['value'],
  '/container': ['env'],
  '/zerotier': ['identity'],
  '/iot': ['key'],
  '/ip/ipsec': ['key'],
  '/radius': ['secret'],
  '/ppp/l2tp-secret': ['secret'],
  '/tool/sms': ['secret'],
  '/certificate': ['pin'],
  '/interface/lte': ['pin', 'user'],
  '/interface/ppp-client': ['pin', 'user'],
  '/interface/pppoe-client': ['user'],
  '/interface/sstp-client': ['user'],
  '/interface/ovpn-client': ['user'],
  '/interface/pptp-client': ['user'],
  '/interface/l2tp-client': ['user'],
  '/snmp/community': ['name'],
  '/snmp': ['contact', 'location'],
  '/system/identity': ['name'],
  '/ip/dns/static': ['name'],
  '/interface/wireless': ['ssid'],
  '/interface/wifi': ['ssid'],
  '/caps-man': ['ssid']
};
const CMT_KEYS = ['serial number', 'software id'];
const KEYWORDS = {
  'auth-key': ['none'],
  'preshared-key': ['auto'],
  'private-key': ['auto'],
  'radius-password': ['empty', 'same-as-user'],
  'trap-community': ['public'],
  'ssid': ['Mikrotik', 'MikroTik'],
  'name': ['MikroTik', 'Mikrotik', 'public']
};
const PERSONAL_KEYS = new Set(['user', 'ssid', 'name', 'contact', 'location']);
let REDACTED = false;
const URL_KEY = 'url';
const VAR_NAME_RE = /pass|token|key|secret|pwd/i;
const VERBS = new Set(('add set get remove enable disable print export edit move reset import ' +
  'monitor watch test install uninstall upgrade decrypt encrypt check dump fetch put ' +
  'regenerate revoke sign verify scan connect disconnect login logout backup restore ' +
  'save load generate convert find').split(' '));

const JUNK = 'bcdfghjkmpqvwxzBCDGHJKMPQVWXZ';
const B64  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const DIG  = '0123456789';
const HEX  = '0123456789abcdef';
const TEXT_LEN = 12;
const WG_RE = /^[A-Za-z0-9+/]{43}=$/;

function rand32() {
  const c = typeof crypto !== 'undefined' ? crypto : null;
  if (c && typeof c.getRandomValues === 'function') {
    const b = new Uint32Array(1);
    c.getRandomValues(b);
    return b[0];
  }
  let v = 0;
  for (let k = 0; k < 3; k++) v = (v + Math.floor(Math.random() * 0x100000000)) % 0x100000000;
  return v >>> 0;
}
function randBits(nb) {
  let v = 0n;
  for (let b = 0; b < nb; b += 32) v = (v << 32n) | BigInt(rand32());
  return v & ((1n << BigInt(nb)) - 1n);
}
function wgKey() {
  let s = '';
  for (let k = 0; k < 43; k++) s += B64[rand32() % 64];
  return s + '=';
}
const WG_MEMO = new Map();
function wgVal(raw) {
  if (WG_MEMO.has(raw)) return WG_MEMO.get(raw);
  const k = wgKey();
  WG_MEMO.set(raw, k);
  return k;
}
function valKind(raw) {
  if (/^\d+$/.test(raw)) return 'digits';
  if (/^[0-9a-fA-F]+$/.test(raw)) return 'hex';
  return 'text';
}
function junkOf(kind, len) {
  let s = '';
  for (let k = 0; k < len; k++) {
    if (kind === 'digits') s += DIG[rand32() % 10];
    else if (kind === 'hex') s += HEX[rand32() % 16];
    else s += JUNK[rand32() % JUNK.length];
  }
  return s;
}
// Junked values: text gets a FIXED length (never reveals the original length);
// digits and hex keep the original length (fixed-width by nature, and the
// validator type-checks them — keeps the report identical); WireGuard keys
// stay valid base64-44.
function junkVal(raw) {
  if (!raw) return raw;
  if (REDACTED) return '[Redacted]';
  if (WG_RE.test(raw)) return wgVal(raw);
  const kind = valKind(raw);
  const len = kind === 'text' ? TEXT_LEN : raw.length;
  return junkOf(kind, len);
}

function int4(s) {
  const p = String(s).split('.');
  if (p.length !== 4) return null;
  let v = 0;
  for (const o of p) {
    if (!/^\d{1,3}$/.test(o) || +o > 255) return null;
    v = (v << 8) | (+o);
  }
  return v >>> 0;
}
function fmt4(v) {
  return ((v >>> 24) & 255) + '.' + ((v >>> 16) & 255) + '.'
       + ((v >>> 8) & 255) + '.' + (v & 255);
}
function mask4(p) { return p === 0 ? 0 : ((0xFFFFFFFF << (32 - p)) >>> 0); }
const ADD_BLOCKS = [
  [int4('10.0.0.0'), 8], [int4('172.16.0.0'), 12], [int4('192.168.0.0'), 16],
  [int4('100.64.0.0'), 10], [int4('169.254.0.0'), 16], [int4('127.0.0.0'), 8]
];
const KEEP_BLOCKS = [
  [int4('0.0.0.0'), 8], [int4('224.0.0.0'), 4], [int4('240.0.0.0'), 4]
];
function classify4(a) {
  for (const [net, pfx] of KEEP_BLOCKS)
    if (((a & mask4(pfx)) >>> 0) === net) return { t: 'keep' };
  for (const [net, pfx] of ADD_BLOCKS)
    if (((a & mask4(pfx)) >>> 0) === net) return { t: 'add', net: net, pfx: pfx };
  return { t: 'pub' };
}
function parse6(s) {
  if (!s || !/^[0-9A-Fa-f:]+$/.test(s)) return null;
  const d = String(s).split('::');
  if (d.length > 2) return null;
  const hasDD = d.length === 2;
  const head = hasDD ? d[0] : s, tail = hasDD ? d[1] : null;
  const hg2 = head === '' ? [] : head.split(':');
  const tg2 = tail === null ? [] : (tail === '' ? [] : tail.split(':'));
  for (const g of hg2.concat(tg2))
    if (!/^[0-9A-Fa-f]{1,4}$/.test(g)) return null;
  if (!hasDD) {
    if (hg2.length !== 8) return null;
  } else if (hg2.length + tg2.length > 7) return null;
  let v = 0n;
  for (const g of hg2) v = (v << 16n) | BigInt(parseInt(g, 16));
  if (!hasDD) return v;
  let t = 0n;
  for (const g of tg2) t = (t << 16n) | BigInt(parseInt(g, 16));
  const pad = 8 - hg2.length - tg2.length;
  return (v << BigInt((pad + tg2.length) * 16)) | t;
}
function fmt6(v) {
  const gs = [];
  for (let k = 7; k >= 0; k--) gs.push(((v >> BigInt(k * 16)) & 0xffffn).toString(16));
  let best = 0, bestLen = 0;
  for (let a = 0; a < 8; ) {
    if (gs[a] !== '0') { a++; continue; }
    let b = a; while (b < 8 && gs[b] === '0') b++;
    if (b - a > bestLen) { bestLen = b - a; best = a; }
    a = b;
  }
  if (bestLen >= 2)
    return gs.slice(0, best).join(':') + '::' + gs.slice(best + bestLen).join(':');
  return gs.join(':');
}
const V4MAPPED_RE = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i;
const V4_RE = /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(\d{1,2}))?(?![\w.])/g;
const V6_RE = /(?<![\w:.])([0-9A-Fa-f]{0,4}(?::{1,2}[0-9A-Fa-f]{0,4}){1,8})(?:\/(\d{1,3}))?(?![\w:])/g;
const MAC_RE = /(?<![\w:.-])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![\w:.-])/g;
const STOP = new Set([' ', '\t', '\r', '\n', '"', ';', '(', ')', '[', ']', '{', '}', '#']);

// Public IPv4: each distinct source /24 gets a random DISTINCT fake /24
// (3 TEST-NET /24s + the unrouteable 198.18.0.0/15 benchmark range, 512 more),
// host bits kept. Injective mapping keeps the validator's duplicate/relation
// checks identical; no shared key exists, so the WAN cannot be recovered by
// guessing one public address.
const FAKE_BASE = int4('198.18.0.0');
function fakeNets() {
  const p = [int4('192.0.2.0'), int4('198.51.100.0'), int4('203.0.113.0')];
  for (let s = 0; s < 512; s++) p.push((FAKE_BASE + (s << 8)) >>> 0);
  for (let i = p.length - 1; i > 0; i--) {
    const j = rand32() % (i + 1);
    const t = p[i]; p[i] = p[j]; p[j] = t;
  }
  return p;
}

function menuPrefix(p) {
  for (const k in MENU_KEYS) {
    if (k === p || k.startsWith(p + '/')) return true;
  }
  return false;
}

function scrub(text, opts) {
  opts = opts || {};
  text = String(text);
  REDACTED = opts.mode === 'redacted';
  const secretsOnly = opts.profile === 'secrets';
  const exclude = (opts.exclude && opts.exclude.length) ? new Set(opts.exclude) : null;
  WG_MEMO.clear();
  const st = { secrets: 0, v4: 0, v6: 0, mac: 0 };
  const memo = { v4: new Map(), v6: new Map(), mac: new Map() };
  const kV6 = new Map();
  let macSeq = 0;
  let fakePool = null;
  function takeNet() {
    if (!fakePool || !fakePool.length) fakePool = fakeNets();
    return fakePool.pop();
  }
  const net24 = new Map();
  for (const mm of text.matchAll(V4_RE)) {
    const m = mm[0];
    const slash = m.indexOf('/');
    const a = int4(slash < 0 ? m : m.slice(0, slash));
    if (a === null) continue;
    if (classify4(a).t === 'pub' && !net24.has((a >>> 8) >>> 0))
      net24.set((a >>> 8) >>> 0, takeNet());
  }
  function macSub(m) {
    if (memo.mac.has(m)) return memo.mac.get(m);
    const q = ++macSeq;
    const s = '02:00:00:'
      + ((q >> 16) & 255).toString(16).padStart(2, '0') + ':'
      + ((q >> 8) & 255).toString(16).padStart(2, '0') + ':'
      + (q & 255).toString(16).padStart(2, '0');
    memo.mac.set(m, s); st.mac++;
    return s;
  }
  function v4Sub(m) {
    if (memo.v4.has(m)) return memo.v4.get(m);
    const slash = m.indexOf('/');
    const aStr = slash < 0 ? m : m.slice(0, slash);
    const maskStr = slash < 0 ? null : m.slice(slash + 1);
    const a = int4(aStr);
    if (a === null) return m;
    let mask = null;
    if (maskStr !== null) {
      mask = parseInt(maskStr, 10);
      if (!(mask >= 0 && mask <= 32)) return m;
    }
    const c = classify4(a);
    if (c.t === 'keep') return m;
    let val;
    if (c.t === 'pub') {
      const g = (a >>> 8) >>> 0;
      if (!net24.has(g)) net24.set(g, takeNet());
      val = (net24.get(g) | (a & 255)) >>> 0;
    } else {
      if (mask !== null && mask === c.pfx) return m;
      const K = kAdd.get(c.net);
      val = (K.mode === 'add' ? (a + K.k) : (a ^ K.k)) >>> 0;
    }
    const res = fmt4(val) + (slash < 0 ? '' : '/' + maskStr);
    memo.v4.set(m, res); st.v4++;
    return res;
  }
  function v6Sub(m, raw) {
    if (memo.v6.has(m)) return memo.v6.get(m);
    const vm = V4MAPPED_RE.exec(raw);
    if (vm) {
      const sub = v4Sub(vm[1]);
      const res = '::ffff:' + sub;
      memo.v6.set(m, res); st.v6++;
      return res;
    }
    const v = parse6(raw);
    if (v === null) return m;
    if (v === 0n || v === 1n) return m;
    if ((v >> 120n) === 0xffn) return m;
    if ((v >> 96n) === 0x20010db8n) return m;
    let res;
    if ((v >> 121n) === 126n) {
      if (!kV6.has('ula')) kV6.set('ula', randBits(121));
      res = (v & ~((1n << 121n) - 1n)) | ((v ^ kV6.get('ula')) & ((1n << 121n) - 1n));
    } else if ((v >> 118n) === 1018n) {
      if (!kV6.has('ll')) kV6.set('ll', randBits(112));
      res = (v & ~((1n << 112n) - 1n)) | ((v ^ kV6.get('ll')) & ((1n << 112n) - 1n));
    } else {
      if (!kV6.has('doc')) kV6.set('doc', randBits(96));
      res = (0x20010db8n << 96n) | ((v ^ kV6.get('doc')) & ((1n << 96n) - 1n));
    }
    const slash = m.indexOf('/');
    const out = fmt6(res) + (slash < 0 ? '' : m.slice(slash));
    memo.v6.set(m, out); st.v6++;
    return out;
  }
  function scrubIps(s) {
    if (secretsOnly) return s;
    s = s.replace(V6_RE, v6Sub);
    s = s.replace(V4_RE, v4Sub);
    s = s.replace(MAC_RE, macSub);
    return s;
  }

  // Aligned shift of private blocks (kept from v1): the pre-scan measures the
  // used range and the smallest subnet, then picks a shift that is a multiple
  // of that subnet size, so whole subnets travel together.
  const info = new Map();
  const seen4 = new Set();
  for (const mm of text.matchAll(V4_RE)) {
    const m = mm[0];
    if (seen4.has(m)) continue;
    seen4.add(m);
    const slash = m.indexOf('/');
    const a = int4(slash < 0 ? m : m.slice(0, slash));
    if (a === null) continue;
    const maskStr = slash < 0 ? null : m.slice(slash + 1);
    const c = classify4(a);
    if (c.t === 'keep' || c.t === 'pub') continue;
    let e = info.get(c.net);
    if (!e) { e = { pfx: c.pfx, minMask: 32, maxOff: 0 }; info.set(c.net, e); }
    const off = a - c.net;
    if (off > e.maxOff) e.maxOff = off;
    if (maskStr !== null) {
      const mask = parseInt(maskStr, 10);
      if (mask !== c.pfx && mask >= 0 && mask <= 32 && mask < e.minMask) e.minMask = mask;
    }
  }
  const kAdd = new Map();
  for (const [net, e] of info) {
    const size = Math.pow(2, 32 - e.minMask);
    const room = Math.pow(2, 32 - e.pfx) - 1 - e.maxOff;
    if (size >= 1 && room >= size)
      kAdd.set(net, { mode: 'add', k: size * (1 + Math.floor(Math.random() * Math.floor(room / size))) });
    else
      kAdd.set(net, { mode: 'xor', k: (Math.random() * Math.pow(2, 32 - e.pfx)) | 0 });
  }

  // Credentials inside URL values: userinfo, Telegram bot tokens, Bearer
  // headers, DDNS hostname params.
  function scrubUrl(s) {
    s = s.replace(/(\/\/)([^\/\s:@]+):([^\/\s:@]+)@/g,
      (m, a, u, p) => a + junkOf('text', TEXT_LEN) + ':' + junkOf('text', TEXT_LEN) + '@');
    s = s.replace(/(\/\/)([^\/\s:@/]+)@/g,
      (m, a, u) => a + junkOf('text', TEXT_LEN) + '@');
    s = s.replace(/bot(\d+):([A-Za-z0-9_-]{8,})/g,
      (m, d, t) => 'bot' + junkOf('digits', d.length) + ':' + junkVal(t));
    s = s.replace(/(Bearer\s+)([A-Za-z0-9._-]{20,})/gi,
      (m, p, t) => p + junkVal(t));
    s = s.replace(/([?&]hostname=)([^&\s"]+)/g,
      (m, p, v) => p + junkVal(v));
    return s;
  }
  // Script variables: values of :local/:global whose name smells like a
  // credential. Handles raw escaped quotes (\") inside export strings.
  function scrubLocals(s) {
    const re = /(:\s*(?:local|global)\s+)([\w.$-]+)(\s*)/g;
    let m, out = '', last = 0, touched = false;
    while ((m = re.exec(s)) !== null) {
      if (!VAR_NAME_RE.test(m[2])) continue;
      let j = m.index + m[0].length;
      let open = '';
      if (s[j] === '"' ) open = '"';
      else if (s[j] === '\\' && s[j + 1] === '"') open = '\\"';
      if (open) {
        let k = j + open.length;
        const start = k;
        while (k < s.length) {
          if (s[k] === '\\' && s[k + 1] === '"') break;
          k++;
        }
        const close = (s[k] === '\\' && s[k + 1] === '"') ? '\\"'
                    : (s[k] === '"' ? '"' : '');
        const inner = s.slice(start, k);
        out += s.slice(last, j + open.length) + junkVal(inner) + close;
        last = k + close.length;
        touched = true;
        re.lastIndex = k + close.length;
      } else {
        let k = j;
        const eq = s[k] === '=';
        if (eq) k++;
        while (k < s.length && !/[\s;]/.test(s[k])) k++;
        if (k === j) { re.lastIndex = j; continue; }
        out += s.slice(last, j + (eq ? 1 : 0)) + junkVal(s.slice(j + (eq ? 1 : 0), k));
        last = k;
        touched = true;
        re.lastIndex = k;
      }
    }
    return touched ? out + s.slice(last) : s;
  }
  function scrubString(s) {
    s = scrubIps(s);
    s = scrubLocals(s);
    s = s.replace(/bot(\d+):([A-Za-z0-9_-]{8,})/g,
      (m, d, t) => 'bot' + junkOf('digits', d.length) + ':' + junkVal(t));
    s = s.replace(/(Bearer\s+)([A-Za-z0-9._-]{8,})/gi, (m, p, t) => p + junkVal(t));
    if (curKey === URL_KEY) s = scrubUrl(s);
    return s;
  }

  const ruleCache = new Map();
  function menuRule(menu) {
    if (MENU_KEYS[menu]) return MENU_KEYS[menu];
    let best = null, bestLen = 0;
    for (const p of Object.keys(MENU_KEYS)) {
      if (menu === p || menu.startsWith(p + '/')) {
        if (p.length > bestLen) { bestLen = p.length; best = p; }
      }
    }
    return best ? MENU_KEYS[best] : null;
  }
  function keysFor(menu) {
    const ck = menu || '';
    if (ruleCache.has(ck)) return ruleCache.get(ck);
    let add = menu ? (menuRule(menu) || []) : [];
    if (secretsOnly) add = add.filter(k => !PERSONAL_KEYS.has(k));
    const alt = BASE_KEYS.concat(add).sort((a, b) => b.length - a.length)
      .map(k => k.replace(/[^\w]/g, '\\$&')).join('|');
    const cAlt = CMT_KEYS.map(k => k.replace(/[^\w]/g, '\\$&')).join('|');
    const r = {
      tail: new RegExp('(?:^|[\\s(\\[{;,])(' + alt + ')\\s*=?\\s*$'),
      urlTail: new RegExp('(?:^|[\\s(\\[{;,])(' + URL_KEY + ')\\s*=?\\s*$'),
      cmt: new RegExp('([\\s(\\[{;,]|^)(' + alt + '|' + cAlt + ')(\\s*=\\s*)('
        + '"(?:[^"\\\\\\n]|\\\\.)*"'
        + '|[^\\s"\\x27;,{}()\\[\\]]*)', 'g')
    };
    ruleCache.set(ck, r);
    return r;
  }
  function scrubCmt(chunk) {
    const s = chunk.replace(keysFor(curMenu).cmt, function (m, pfx, key, eq, val) {
      if (val === undefined || val === '') return m;
      const kw = KEYWORDS[key] || [];
      const inner = val.length >= 2 && val[0] === '"' && val[val.length - 1] === '"'
        ? val.slice(1, -1) : val;
      if (kw.indexOf(inner) >= 0) return m;
      st.secrets++;
      if (val[0] === '"')
        return pfx + key + eq + '"' + junkVal(inner) + '"';
      return pfx + key + eq + junkVal(val);
    });
    return scrubIps(s);
  }

  const out = [];
  let buf = '';
  let inStr = false, secretStr = false, strRaw = '';
  let expectVal = false, curKey = null;
  let pendingKey = null;
  let curMenu = null, lineStart = true;
  let i = 0;
  const n = text.length;
  const flush = () => { if (buf) { out.push(scrubIps(buf)); buf = ''; } };
  while (i < n) {
    const ch = text[i];
    if (inStr) {
      if (ch === '\\') {
        if (i + 1 < n) { strRaw += ch + text[i + 1]; i += 2; continue; }
      }
      if (ch === '"') {
        inStr = false;
        if (secretStr) {
          if (curKey && (KEYWORDS[curKey] || []).indexOf(strRaw) >= 0) {
            out.push(strRaw + '"');
          } else {
            out.push(junkVal(strRaw) + '"'); st.secrets++;
          }
        } else {
          out.push(scrubString(strRaw) + '"');
        }
        secretStr = false; strRaw = ''; curKey = null; i++; continue;
      }
      if (ch === '\n') {
        inStr = false;
        if (secretStr) { out.push(junkVal(strRaw)); st.secrets++; }
        else out.push(scrubString(strRaw));
        secretStr = false; strRaw = ''; curKey = null;
        out.push('\n'); lineStart = true; i++; continue;
      }
      strRaw += ch; i++; continue;
    }
    if (expectVal) {
      if (ch === ' ' || ch === '\t' || ch === '\r') { out.push(ch); i++; continue; }
      if (ch === '\\' && text[i + 1] === '\n') { out.push('\\'); out.push('\n'); i += 2; continue; }
      if (ch === '\n') {
        if (curKey) pendingKey = curKey;
        expectVal = false; curKey = null; out.push('\n'); lineStart = true; i++; continue;
      }
      if (ch === '"') {
        expectVal = false; inStr = true; secretStr = (curKey !== URL_KEY);
        out.push('"'); i++; continue;
      }
      if (ch === '#') {
        expectVal = false; curKey = null;
        const j = text.indexOf('\n', i);
        out.push(scrubCmt(j < 0 ? text.slice(i) : text.slice(i, j)));
        i = j < 0 ? n : j; continue;
      }
      if (ch === '$' || ch === '[') {
        expectVal = false; curKey = null;
        if (ch === '$') {
          while (i < n && !STOP.has(text[i])) { out.push(text[i]); i++; }
        } else {
          let depth = 0;
          while (i < n) {
            const c = text[i];
            if (c === '[' || c === '(' || c === '{') depth++;
            else if (c === ']' || c === ')' || c === '}') depth--;
            out.push(c); i++;
            if (depth === 0) break;
          }
        }
        continue;
      }
      let val = '';
      while (i < n && !STOP.has(text[i])) { val += text[i]; i++; }
      if (curKey && (KEYWORDS[curKey] || []).indexOf(val) >= 0) {
        out.push(val);
      } else if (curKey === URL_KEY) {
        out.push(scrubUrl(val)); st.secrets++;
      } else {
        out.push(junkVal(val)); st.secrets++;
      }
      expectVal = false; curKey = null;
      continue;
    }
    if (lineStart) {
      if (ch === ' ' || ch === '\t' || ch === '\r') { buf += ch; i++; continue; }
      if (pendingKey) {
        if (ch === '"') {
          const pk = pendingKey; pendingKey = null;
          out.push(scrubIps(buf)); buf = '';
          inStr = true; secretStr = (pk !== URL_KEY); curKey = pk;
          out.push('"'); i++; lineStart = false; continue;
        }
        if (ch === ':' || ch === '/' || ch === '#' || ch === '$' || ch === '[' || ch === '(' ||
            ch === ';' || ch === ')' || ch === '{' || ch === '}') {
          pendingKey = null;
        } else {
          out.push(scrubIps(buf)); buf = '';
          let val = '';
          while (i < n && !/\s/.test(text[i]) && !STOP.has(text[i])) val += text[i++];
          if (val) {
            if ((KEYWORDS[pendingKey] || []).indexOf(val) >= 0) out.push(val);
            else { out.push(junkVal(val)); st.secrets++; }
          }
          pendingKey = null;
          lineStart = false;
          continue;
        }
      }
      if (ch === '/') {
        const pStart = i;
        i++;
        let path = '';
        while (i < n) {
          let w = '';
          while (i < n && /[\w.-]/.test(text[i])) { w += text[i]; i++; }
          if (!w) break;
          const nextPath = path + '/' + w;
          if (VERBS.has(w) && !menuPrefix(nextPath)) break;
          path = nextPath;
          let j = i;
          while (j < n && (text[j] === ' ' || text[j] === '\t')) j++;
          if (j < n && /[\w.-]/.test(text[j])) { i = j; continue; }
          break;
        }
        if (path) curMenu = path;
        buf += text.slice(pStart, i);
        lineStart = false;
        continue;
      }
      lineStart = false;
    }
    if (ch === '"') {
      const kr = keysFor(curMenu);
      const tail = buf.length > 80 ? buf.slice(-80) : buf;
      const hit = kr.tail.test(tail);
      const uhit = !hit && kr.urlTail.test(tail);
      flush();
      inStr = true; secretStr = hit;
      curKey = hit ? kr.tail.exec(tail)[1] : (uhit ? URL_KEY : null);
      out.push('"'); i++; continue;
    }
    if (ch === '#') {
      flush();
      const j = text.indexOf('\n', i);
      out.push(scrubCmt(j < 0 ? text.slice(i) : text.slice(i, j)));
      i = j < 0 ? n : j; continue;
    }
    if (ch === '=' ) {
      const kr = keysFor(curMenu);
      const tail = buf.length > 80 ? buf.slice(-80) : buf;
      const hit = kr.tail.test(tail);
      const uhit = !hit && kr.urlTail.test(tail);
      buf += ch;
      if (hit || uhit) {
        flush();
        expectVal = true;
        curKey = hit ? kr.tail.exec(tail)[1] : URL_KEY;
      }
      i++; continue;
    }
    if (ch === '\n') { flush(); out.push('\n'); lineStart = true; i++; continue; }
    buf += ch; i++;
  }
  if (inStr) {
    if (secretStr) { out.push(junkVal(strRaw)); st.secrets++; }
    else out.push(scrubString(strRaw));
  }
  flush();
  let resText = out.join('');
  if (exclude && exclude.size) {
    const srcLines = text.split('\n');
    const resLines = resText.split('\n');
    for (const ln of exclude) {
      const k = ln - 1;
      if (k >= 0 && k < resLines.length && k < srcLines.length) resLines[k] = srcLines[k];
    }
    resText = resLines.join('\n');
  }
  return { text: resText, stats: st,
           map: { v4: [...memo.v4], v6: [...memo.v6], mac: [...memo.mac] } };
}
const RscSanitizer = {
  VERSION: 'v0.1.3-hotfix',
  scrub: scrub,
  SENSITIVE_KEYS: BASE_KEYS.slice(),
  MENU_KEYS: JSON.parse(JSON.stringify(MENU_KEYS)),
  KEYWORDS: KEYWORDS,
  _internals: { classify4: classify4, int4: int4, fmt4: fmt4, mask4: mask4,
                 parse6: parse6, fmt6: fmt6, junkVal: junkVal, valKind: valKind }
};
global.RscSanitizer = RscSanitizer;
if (typeof module !== 'undefined' && module.exports) module.exports = RscSanitizer;
})(typeof window !== 'undefined' ? window : globalThis);
