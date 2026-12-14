# Keeping Plus in step with IRNetFree

Plus v3 is a tool app (Scan, Server, Configs, Settings, Log), not a fork of the client. It **shares** IRNetFree's
protocol code — the link parser, the config builder, the core runner, the core downloader and version picker, the
stylesheets — **verbatim**, and owns everything else. There is no `git merge upstream/main` any more: a sync is one
command and cannot conflict.

## The rule

A file listed in [`upstream-sync.json`](../upstream-sync.json) is upstream's. Plus never edits it — not one line. When
Plus needs something different, it wraps the file instead (as `src/renderer/plus/i18n.js` wraps `i18n.js`) or builds on
its exported functions (as the Server tab builds its exits through `buildMultiTestConfig`).
`tests/plusShell.test.js` fails when a synced file's content no longer matches its recorded hash.

## Syncing

```bash
npm run sync-upstream              # the newest upstream tag
npm run sync-upstream -- v1.26.0   # a tag, a branch (upstream/main, upstream/release/v1.48.1) or a commit
npm test && npm run validate && npm run probe:reverse && node scripts/probe-scan.js
```

The script adds the `upstream` remote when it is missing, fetches, checks the listed files out of the ref, records the
new hashes, the ref and its commit, and then checks every relative `require()` under `src/`. When upstream's code now
needs a file that is not on the list, it prints the file and the code that needs it and exits 1: add that path to
`files` in `upstream-sync.json` (any hash; the next sync writes the real one) and run it again.

A clone that still holds upstream's `v*` tags from before upstream's history was rewritten (2026-11-08) gets
"would clobber existing tag" from `git fetch --tags`; the script then fetches without `--tags` and says so. Branches
and new tags still arrive; the old local tags stay (KI-27). [V: `scripts/sync-upstream.js` `sync`]

Then read what changed (`git diff --stat`), run the gates above, and commit the sync on its own:
`Sync upstream vX.Y.Z — <what moved>`.

## What is synced (v1.48.1)

Synced on 2026-12-14 from the tag `v1.48.1` (`5143405d`), first from the branch `upstream/release/v1.48.1` before the tag
was out (`b2bffd49`, then `30f60632` with the review's `coreCompat.js` fixes). [V: `upstream-sync.json` `ref`, `commit`] The
clone's old `v*` tags still make `git fetch --tags upstream` fail; the tag was fetched alone
(`git fetch upstream refs/tags/v1.48.1:refs/tags/v1.48.1`).

| Area | Files |
|---|---|
| Protocols and configs | `src/main/parser.js`, `jsonImport.js`, `configBuilder.js`, `dnsBuilder.js`, `routingProfiles.js`, `mux.js`, `certPin.js`, `coreCompat.js`, `engineChoice.js`, `engines.js`, `src/renderer/serverFields.js` |
| What `configBuilder.js`, `engineChoice.js`, `downloader.js`, `tunAppTargets.js` and `lanUsers/xray.js` need since v1.42–v1.48 (ports outside the VPN, sniffing rules, the ClientHello cut, SNI spoof, a PowerShell quoting helper, rule values; Plus calls none of it directly) | `src/main/directPorts.js`, `sniffRules.js`, `helloCut.js`, `sniSpoof.js`, `tunPlatform.js`, `src/renderer/ruleValues.js` |
| What `configBuilder.js` needs since v1.27–v1.38 (groups, per-target outbounds, multi-internet, per-app configs; Plus calls none of it directly) | `src/main/groups.js`, `addressSwap.js`, `targetOutbounds.js`, `tunAppTargets.js`, `tunApps.js`, `multiWan.js`, `capPeriods.js`, `jalali.js`, `src/modules/lanUsers/model.js`, `src/modules/lanUsers/xray.js`, `src/renderer/modules.js` |
| Cores | `src/main/xrayManager.js`, `downloader.js`, `coreVersions.js`, `assets.js`, `assetUpdater.js`, `netutils.js`, `store.js` |
| Page | `src/renderer/i18n.js`, `corePicker.js`, `theme-boot.js`, `styles.css`, `skins.css`, `settings.css`, `lists.css`, `home.css`, `vendor/qrcode.js` |
| Headless | `src/server/guard.js` |
| Scripts | `scripts/download-xray.js`, `scripts/gen-icons.js` |

The second and third rows are upstream's dependency tree, not Plus's API. The six files added with v1.48.1 (the second row) are plain
Node (`net`, `tls`, `url`, `child_process`, `os`, `dns`) and run nothing when loaded; `tunPlatform.js` is there
only for `psQuote`, which `downloader.js` uses to unpack an archive on Windows. None needed a wrapper or a stub.
[V: their `require()` lines] About the third row: `configBuilder.js` requires it (groups expand inside
`buildTestConfig` / `buildMultiTestConfig`, the users module hooks into `buildConfig`), so the sync's require check
asks for it. All of it is plain Node (`net`, `crypto`, `url`), nothing Electron- or router-only; `src/renderer/modules.js`
is a dual module (browser global + `module.exports`) and is only required, never loaded by the page.

`npm run validate` runs Xray-PattN's own scan shapes (`scan-pattn-*`: the merge mask, PattNG's ClientHello splits) only
when the core is the fork — `IRNF_XRAY_FORK=pattn`, or a core file named `xray-pattn` — and at least
`PATTN_OOB_SINCE` (26.10.27); the CI's cores job sets it on the PattN step. A `sockopt.dialMode` server runs on every
core (the official core ignores the key, as upstream's validate proves too).

### The core's own form (v1.48.1)

Xray-PattN 26.11.30+ and the official core after 26.11.9 refuse the nested outbound (`settings.vnext` /
`settings.servers`) and ignore an outbound-level `mux`. `coreCompat.adaptForCore(config, version)` writes the form of
the core's version (flat from 25.10.15, `settings.multiplex` from 26.11.24) at the last step. How each config Plus
runs gets there:

| What runs | Path | Status |
|---|---|---|
| A scan core, the scan's error check | `scan/scanner.js` → synced `xrayManager.startTest` / `validate` (`forCoreNow` / `forCore`) | V |
| The Server tab's core | `xserver/core.js` `_start`: `xray.validate(config, engine)`, then `xray.forCore(config, id)` is what goes into `xserver/config.json` | V: `tests/xserver.core.test.js` |
| The Server tab's preview | `xserver/index.js` `xserver:preview` → `xray.forCore` | V |
| `npm run validate`, the probes | `adaptForCore` with the core's version; `xrayManager.startTest` | V |

Records stay nested, as upstream's do: `jsonImport` nests a flat JSON config on import, `plus/configs.js` reads every
stored record through `parser.migrateStoredServer`, and `scan/substitute.js` still reads and writes the flat form of
a record that reaches it another way. Update (`assets:download` in `plus/service.js`) asks
`coreVersions.keepsNewerCore` first, as upstream's `main.js` and `service.js` do. Decision: D-027.

## What is Plus's own

| Path | Role |
|---|---|
| `src/main/main.js` | the Electron shell: window, tray, IPC to the service |
| `src/main/plus/` | `service.js` (one service for the window and the headless server), `configs.js`, `apiMap.js` (the page's `window.api`), `elevate.js` (the one admin command) |
| `src/main/scan/`, `src/main/xserver/` | the two tools |
| `src/preload/preload.js`, `src/server/server.js`, `src/server/web-api.js` | the two bridges |
| `src/renderer/index.html`, `app.js`, `plus/` | the pages |
| `scripts/validate-configs.js`, `probe-reverse.js`, `probe-scan.js`, `sync-upstream.js` | the gates |
| `tests/` | Plus's suite |

### What the scanner reads from the synced files

The scan's parameter matrix (`src/main/scan/variants.js`) copies nothing it can read: its finalMask, cipherSuites and
dialMode presets and its fingerprint list are `serverFields.FINALMASK_PRESETS` / `CIPHER_PRESETS` /
`DIAL_MODE_PRESETS` / `FINGERPRINTS` (named by the label's first word: `tlshello-0-len`, `semi-python`), a dialMode is
read by `serverFields.readDialMode`, and what needs Xray-PattN is `xrayManager.pattnOobNeeds` / `PATTN_OOB_SINCE`. The
service's gate (`src/main/scan/index.js`) uses `pattnOobNeeds`, `pattnOobWhat`, `usesEchOutbound`, `usesMasque*`,
`usesEch` and `engineChoice.isSingboxOnly`; `usesFinalmask` is not exported upstream, so the service keeps its own
copy of that one rule. A sync that renames any of them fails `tests/scanVariants.test.js` or
`tests/scan.service.test.js` — read the new names there.

## History

Until v2.2 Plus was a full fork of the client with two extra tabs, kept mergeable by marking every Plus line in
upstream files (`docs/FORK.md` in v2.x). Each sync was a merge with about eleven conflicts plus identity fixes in
upstream's tests, and Plus built Android and router packages it never needed. On 2026-10-15 the owner chose to drop the
client (*"فقط ابزار، بدون کلاینت"*); v1.25.0 was the last full merge (`e4d71b1`), and v3.0.0 is the tool app.
