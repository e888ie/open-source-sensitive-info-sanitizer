# rsc-sanitize

Client-side sanitizer for MikroTik RouterOS configs. Feed it a `.rsc` export,
it returns a sanitized copy: passwords, keys and personal data become junk,
IP addresses and MACs become consistent placeholders. Everything runs in the
browser, nothing is uploaded.

- Version: v0.1.4 (2026-12-04)
- One file, about 23 KB, zero dependencies
- License: MIT
- Live demo: https://e888ie.github.io/open-source-sensitive-info-sanitizer/

## Why

RouterOS exports leak. A `.rsc` file contains PSKs, passwords, WireGuard
private keys, SNMP communities, usernames, SSIDs, your public WAN address and
the MACs of your devices. Before such a file goes to a forum, a colleague or
a bug report, it should be cleaned.

This tool does it locally in one pass. It makes no network requests at all:
no `fetch`, no `XMLHttpRequest`, no CDN, no fonts, no analytics.

## Usage

As a script tag:

```html
<script src="sanitize.js"></script>
<script>
  const res = RscSanitizer.scrub(configText);

  res.text;   // sanitized copy, same line count as the input
  res.stats;  // { secrets: n, v4: n, v6: n, mac: n }
  res.map;    // { v4: [[orig, sub], ...], v6: [...], mac: [...] }

  RscSanitizer.VERSION;  // v0.1.4

  const res2 = RscSanitizer.scrub(configText, {
    mode: 'redacted',    // secrets become [Redacted] instead of junk
    profile: 'secrets',  // wipe credentials only: users, SSIDs, IPs stay
    exclude: [3, 7]      // 1-based lines to keep exactly as-is
  });
</script>
```

Or from Node (CommonJS):

```js
const RscSanitizer = require('./sanitize.js');
const res = RscSanitizer.scrub(configText);
```

`scrub()` is a pure function. The same input always produces the same
structure; junk values and address mappings are random and change between
runs.

## What gets replaced

| Category | Examples | Result |
|---|---|---|
| Passwords, passphrases | `password=`, `*-password=`, `passphrase=` | junk |
| Keys and PSKs | `pre-shared-key=`, `wpa2-pre-shared-key=`, `tcp-md5-key=`, `gre-key=`, `enc-key=`, `ipsec-secret=`, `otp-secret=`, `hkdf-secret=`, `shared-secret=`, `cak=` | junk |
| WireGuard keys | `private-key=`, `public-key=` | valid random base64-44 |
| Per menu secrets | zerotier `identity=`, container `envs value=`, user manager `shared-secret=`, LTE and SMS `pin=`, SNMP community `name=`, certificate `pin=` | junk |
| Personal data | PPPoE, PPP and LTE `user=`, wireless SSIDs, `/system identity name=`, `/snmp` `contact=` and `location=`, `/ip dns static name=` | junk |
| URL contents | `user:pass@host`, Telegram `bot<id>:<token>`, `Authorization: Bearer` headers | credentials junked, host and path stay |
| Script variables | `:local` or `:global` values whose name contains pass, token, key, secret or pwd | value junked |
| Export header | `# serial number = ...`, `# software id = ...` | junk |
| Addresses | IPv4, IPv6, MAC | consistent placeholders, see below |

The registry holds 73 base argument names plus 23 per menu rules. It is a
union of three sources: the MikroTik documentation page "List of menus with
sensitive parameters", RouterOS changelogs 7.16 to 7.24, and real console
dumps with 115,644 nodes. It scrubs more than any single RouterOS release
hides on export, because the sanitizer cannot know which release produced
the file.

Keyword literals such as `auth-key=none`, `private-key=auto`,
`radius-password=empty` or `trap-community=public` are preserved. Those are
keywords, not secrets.

Factory defaults are preserved too, because a factory value carries no
information: `ssid=Mikrotik` on wireless interfaces, the factory
`/system identity name=MikroTik`, and the default SNMP community name
`public`. Everything else on those keys is still scrubbed.

### Modes and options

`scrub(text, opts)` accepts an optional second argument:

- `mode: 'redacted'`: secrets become the fixed marker `[Redacted]` instead
  of random junk, so a reader never mistakes a replacement for a real value.
  Digits, hex and WireGuard keys lose their type shape in this mode: the
  output is for humans, not for import. Addresses are still substituted.
- `profile: 'secrets'`: wipe credentials only. Usernames, SSIDs, hostnames
  and addresses stay readable, so the config keeps its meaning. Passwords,
  keys, tokens, PINs and URL credentials are still scrubbed.
- `exclude`: an array of 1-based line numbers to keep exactly as-is. The
  line count stays the same, the rest of the file is scrubbed normally.

A value split across lines still gets caught: `name=` at the end of a line
with the value on the next line is scrubbed, including quoted values,
backslash continuations and values with stray characters around them.

## Junk policy

Junk keeps the type of the original value:

- text values become fixed length junk of 12 characters, so the original
  length is not revealed
- digit only and hex values keep their length, PINs and OTP codes stay
  type valid
- WireGuard keys stay valid base64-44, and the same key always maps to the
  same junk within one run

## Address handling

### IPv4

Private and CGNAT ranges (10/8, 172.16/12, 192.168/16, 100.64/10,
169.254/16, 127/8) are shifted as whole subnets. One shift per source block,
aligned to the smallest mask seen in the file, so subnets travel together
and stay private.

Public addresses: each source /24 gets its own random fake /24 taken from
the RFC 5737 TEST-NET ranges and the RFC 2544 benchmark range 198.18.0.0/15.
Host bits are kept. There is no shared key, so guessing one public address
reveals nothing about any other address.

Special values such as `0.0.0.0/0`, multicast and loopback head addresses
are left untouched.

### IPv6

Global addresses go to `2001:db8::/32` (RFC 3849) under a full width random
mask generated with `crypto.getRandomValues`. ULA (`fc00::/7`) and link
local (`fe80::/10`) addresses are scrambled inside their own blocks, the
block head is preserved. `::`, `::1` and multicast are untouched.

### MAC

MACs become `02:00:00:xx:xx:xx`, locally administered, consistent per
original address.

## What is not replaced (by design)

- Free text in comments that has no `key=` pattern
- Values of `:local` / `:global` variables whose name does not look like a
  credential
- Factory defaults: `ssid=Mikrotik`, identity `name=MikroTik`, SNMP
  community `name=public`
- Object names such as `name=`, `list=`, `bridge=` in menus where they are
  internal references (the exceptions are listed in the table above)

## Properties

- Zero network calls. The publish script asserts that `fetch` and
  `XMLHttpRequest` never appear in the code.
- Zero dependencies. One file, works as a `<script>` and as CommonJS.
- The line count of the output always matches the input, so validator
  reports and diffs stay line accurate.
- Secrets never enter the substitution map, so junk cannot be unfolded back.
  The map carries address substitutions only.
- Consistency within one call: the same address or the same WireGuard key
  always maps to the same replacement. Keys are regenerated on every call,
  two runs of the same config produce unrelated outputs.

## Tests

- Parity: a RouterOS validator produces identical error and warning counters
  on the scrubbed copy and on the original across real configs.
- Hostile synthetic configs with secrets on every line: zero leaks, zero
  line count changes, zero crashes.
- Recovery attacks: guessing one public address or surviving IPv6 prefix
  bits recovers nothing.
- Mutation fuzzing of a validator that consumes the scrubbed output: zero
  crashes over tens of thousands of mutants.
- v0.1.2: nine new cases cover factory defaults, values split across lines
  (the `key=` then next line leak), the redacted mode, the secrets-only
  profile and line exclusions.

## Changelog

### v0.1.4 (2026-12-04)

Demo page:

- side by side layout: a new toggle in the options row stands the two panes
  next to each other, original on the left, sanitized copy on the right,
  same line numbers facing each other; off keeps the stacked layout. The
  switch animates: the divider grip turns 90 degrees, a light sweep crosses
  the panes, the toggle gets a gradient border. The choice is remembered,
  narrow screens fall back to stacked
- the toggle's `?` badge opens an explainer card in the same style as the
  others: an 8.4s loop where two mini panes start stacked on top of each
  other, then step apart into columns and back
- live editing in the before pane: a pencil button (`redact`) turns the
  pane into an editable surface and every edit re-runs the sanitizer in
  real time — the after pane, the counters and the erased list update as
  you type. The top textarea and file loading stay in sync both ways,
  `Esc` exits editing

### v0.1.3-hotfix (2026-12-03)

Demo page:

- copy button (icon + label) next to download: the sanitized copy goes to
  the clipboard, with a fallback for `file://` contexts
- keep-as-is checkboxes fixed: the tick used to vanish right after being
  set (a kept line stops being "changed", so it could never be unticked),
  and stored line numbers were off by one, so the tick held the wrong line
- before/after panes no longer hand scrolling over to the page when you
  reach their edge; linked scrolling is proportional now, so both panes
  stay in step at any split ratio
- mode switch animation: the active card gets a slowly flowing gradient
  border and a light sweep on every switch
- `[Redacted]` style: erasures render as compact censor chips and the
  after pane tints purple while the mode is on
- `?` badges open an explainer card on click, with a slow looping
  replace-to-`[Redacted]` animation; hover popups are gone

sanitizer core:

- Factory defaults are preserved: `ssid=Mikrotik`, `/system identity
  name=MikroTik`, `snmp community name=public`; everything else on those
  keys is still scrubbed
- Values split across lines are now scrubbed: `key=` at the end of a line
  with the value on the next line, including quoted values and backslash
  continuations
- New scrub options: mode 'redacted' (secrets become a `[Redacted]` marker
  instead of junk), profile 'secrets' (credentials only: usernames, SSIDs
  and addresses stay readable), exclude (1-based line numbers kept exactly
  as-is)

## Repository layout

- `sanitize.js`: the sanitizer, the only runtime file
- `index.html`: offline demo page, works without a server. Pick a mode
  (Full sanitize or Secrets only), switch junk to `[Redacted]` style, put
  the two panes side by side or keep them stacked, edit the original right
  in the before pane with the redact pencil, load a `.rsc` file, resize
  the two panes with the split slider, link their scrolling, copy or
  download the sanitized copy, tick a checkbox on any touched line to keep
  it exactly as-is, and click any `?` badge for an animated how-it-works
  card.
- `publish.sh`: dev helper that syncs `sanitize.js` from the main project

## Deploy on GitHub Pages

The repository is fully static. In GitHub settings point Pages at the branch
root (Deploy from a branch). `index.html` becomes the demo page, it loads
`sanitize.js` from the same directory. There is no build step.

## Credits

- @jaclaz — the v0.1.3 review (factory defaults, the `[Redacted]` marker,
  the demo fixes) and the feedback behind v0.1.4 (side by side layout,
  live editing)
- @Amm0 — the v0.1.1 code review and the repro scripts (`probe.js`,
  `xor.js`)
- amm0/tikoci — the dictionary sources build on their console dumps work

## License

MIT. Use it, embed it, change it. Attribution is not required.

## Contacts

Telegram: https://t.me/tonaents
Email: tonaents@gmail.com
