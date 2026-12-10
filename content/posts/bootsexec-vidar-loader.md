---
title: "PWS:Win32/Vidar!exe"
description: Go 1.21.9 PE32+ GUI executable of 34,188,656 bytes (25,165,824 bytes of overlay), x64, header timestamp 1970-01-01 (zeroed, can be altered), delivered in a nested zip under a name with Cyrillic homoglyphs and also as bootsexec_64.exe; embeds a second PE of 314,966 bytes with a 2026-12-03 header timestamp.
authors: [Y2GX64]
category: Malware Analysis
date: 2026-12-07
---

*Analysis of 2026-12-07. Static analysis of the loader and stage 2, and four traced runs in the lab VM (run 1, job `20261207-153652-01`, no server reply; runs 2 to 4, jobs `20261207-074540-01`, `20261207-075112-01` and `20261207-080504-01`, with a lab-built simulated server) with passive lab packet captures; no sandbox report was used.*

## Summary

The sample is a Go loader that decodes a blob in its `.rdata` section into a native x64 stealer (stage 2) and maps it in its own process. Stage 2 contains code to read browser, Roblox, Steam and clipboard data and to build a host report; in the run it only attempted HTTPS connections to servers decoded from its own code.

**Stage 2 takes its base C2 URLs from an encrypted table (`https://deep77.tattoo`, `https://s0ap.wiki`, `https://comment9.onl`), then queries an `eth_call` dead drop on `https://rpc.mevblocker.io`; `https://buggergame.onl` is the telemetry host in the code.** The run observed the three base URLs and the dead drop being contacted, five attempts each for the table entries; no real server answered. In run 2 a lab-built responder answered with the reply frame decoded from the code (`key(32) + nonce(8) + ChaCha20(JSON)`); stage 2 accepted it, uploaded three blobs, and in run 3 sent a sixth, binary poll request whose reply needs a `ping` number that the lab reply lacked (crash); task types 0 to 4 and the load task were not exercised (a lab artifact, not an indicator).

| | |
|---|---|
| Sample | `bootsexec_64.exe` (zip entry with a homoglyph name, password `exec`), 34,188,656 bytes |
| SHA-256 | `42fa8ef305477e1832098db362059218db552a1e11755e2f59c39f427a36bb69` |
| Detection-style name | `PWS:Win32/Vidar!exe`, converted from the case label `PWSWin32Vidar!exe_RblxBootsexec`; not checked against a Microsoft detection |
| Header timestamp | loader 1970-01-01T00:00:00Z (0x0); stage 2 2026-12-03T17:24:23Z (0x6b11a5c7); both can be altered |
| Environment | static analysis, and four lab VM runs (win10, snapshot `pinrun`, isolated network): run 1 without a server reply, runs 2 to 4 with a lab-built simulated server |
| Evidence | binaries, static results, runs `20261207-153652-01` (559,988 events), `20261207-074540-01` (10,886 events) and `20261207-075112-01` (10,945 events) and `20261207-080504-01` (9,852 events), lab pcaps `dynamic_analysis/logs/loader-run1.pcap` to `loader-run4.pcap` (mode: both) |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **Reflective loading.** The loader maps a PE from memory itself (allocation, imports, relocations, unwind table) without writing it to disk.
- **Export-hash API resolution.** Stage 2 finds Windows functions by a CRC-style hash of export names instead of by imports.
- **Control-flow flattening.** Code is split into blocks selected through jump tables, which stops Ghidra from decompiling it.
- **Dead drop.** A public service (here an Ethereum JSON-RPC endpoint) is queried for data that tells the sample where to connect.
- **ChaCha20.** A stream cipher; stage 2 uses the original layout with a 64-bit counter and an 8-byte nonce.

## High-level overview

<figure class="art-fig"><div class="fig-head"><strong>Execution overview</strong><span>All stages dashed: read from the code, nothing was run</span></div><div class="fig-draw">
<svg viewBox="0 0 760 250" width="100%" role="img" aria-label="Loader decodes a blob, maps stage 2, which picks a base URL and then collects data and runs tasks"><rect x="10" y="20" width="130" height="60" rx="6" fill="none" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="75" y="45" text-anchor="middle" font-size="12">Go loader</text><text fill="currentColor" x="75" y="62" text-anchor="middle" font-size="11">blob decode</text><line x1="140" y1="50" x2="180" y2="50" stroke="#555" stroke-dasharray="6 4"/><rect x="180" y="20" width="130" height="60" rx="6" fill="none" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="245" y="45" text-anchor="middle" font-size="12">Reflective load</text><text fill="currentColor" x="245" y="62" text-anchor="middle" font-size="11">SyscallN entry</text><line x1="310" y1="50" x2="350" y2="50" stroke="#555" stroke-dasharray="6 4"/><rect x="350" y="20" width="130" height="60" rx="6" fill="none" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="415" y="45" text-anchor="middle" font-size="12">Stage 2 start</text><text fill="currentColor" x="415" y="62" text-anchor="middle" font-size="11">Info.yml</text><line x1="480" y1="50" x2="520" y2="50" stroke="#555" stroke-dasharray="6 4"/><rect x="520" y="20" width="230" height="60" rx="6" fill="none" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="635" y="45" text-anchor="middle" font-size="12">Base URL: ChaCha20 table entry 0</text><text fill="currentColor" x="635" y="62" text-anchor="middle" font-size="11">or eth_call dead drop override</text><line x1="635" y1="80" x2="635" y2="120" stroke="#555" stroke-dasharray="6 4"/><rect x="520" y="120" width="230" height="50" rx="6" fill="none" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="635" y="150" text-anchor="middle" font-size="12">Send loop (status 403/405: atok retry)</text><line x1="635" y1="170" x2="635" y2="200" stroke="#555" stroke-dasharray="6 4"/><line x1="635" y1="200" x2="280" y2="200" stroke="#555" stroke-dasharray="6 4"/><rect x="150" y="185" width="260" height="50" rx="6" fill="none" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="280" y="207" text-anchor="middle" font-size="12">Reply: ping / load task</text><text fill="currentColor" x="280" y="224" text-anchor="middle" font-size="11">collect, upload, launch</text></svg>
<figcaption>Dashed outlines: stage not observed at runtime; the load, start, table and dead-drop connect stages were observed in run 1 (solid in the web flow). Branch values inside the reply switch were not resolved.</figcaption></div></figure>

## Indicators of compromise

### Files

| Path | Status | Hash | Role |
|---|---|---|---|
| `bootsexec_64.exe` (zip entry `Bооtsехеc-64.exe`) | Pre-existing | `42fa8ef305477e1832098db362059218db552a1e11755e2f59c39f427a36bb69` | the sample as delivered; not run |
| `static_analysis/stages/stage2.exe` | Pre-existing | `df479dc7967bae25dbfe5f06c7aba6bfd0470505c32cbca47b0c929a0e4d8374` | stage 2, produced offline by `decode_blob.py`; the sample holds it only in memory |
| `%LocalAppData%\Roblox\LocalStorage\RobloxCookies.dat` | Pre-existing | n/a | read by stage 2 (path as written in the code) |
| `%LocalAppData%\Steam\local.vdf` | Pre-existing | n/a | read by stage 2 |

Run 1 was not examined for files created by stage 2 beyond the API list (no `CreateFileW` of a target path by stage 2 appears; the `Network` watch string matched two `NtQueryValueKey` registry reads of the OS).

### Registry

| Key | Value | Purpose |
|---|---|---|
| `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` | `InstallLocation` | read to find installed browsers and applications |
| `\REGISTRY\MACHINE\SOFTWARE\Valve\Steam` | n/a | read to find Steam |

No autostart key was found in the code read.

### Mutexes

None recorded. Stage 2 creates an object under `\BaseNamedObjects\`; its name was not recovered (built in flattened code).

### Command lines

```text
powershell -exec bypass -f "<file>"
msiexec.exe /i "<file>"
<file>   (environment __COMPAT_LAYER=RunAsInvoker)
```

Templates from the stage 2 launcher (`0x14001a1d0`); not observed.

### Network

| Indicator | Role |
|---|---|
| `https://deep77.tattoo` | base C2 URL, table entry 0 (`0x140034520`) converted to UTF-16 into global `0x14003d0a0`; code path mapped and the run connected to it (`WinHttpConnect` seq 555755 to 557429, caller stage 2 `0x1400053c4`); no reply, so a live server is not established |
| `https://s0ap.wiki` | base C2 URL, table entry 1; run: `WinHttpConnect` seq 557621 to 558391, five attempts; no reply |
| `https://comment9.onl` | base C2 URL, table entry 2; run: `WinHttpConnect` seq 558583 to 559383, five attempts; no reply |
| `https://buggergame.onl` | telemetry host: wide string at `0x140007ce4`, sent by `0x140007990` with the token gate; code only, not contacted in the run |
| `https://rpc.mevblocker.io` | dead drop: `eth_call` POST at `0x140006d90` (run: `WinHttpConnect` seq 559589, `WinHttpSendRequest` seq 559605 with the JSON body, after the three base URLs failed); the hex reply is written into the base URL global (code only, no reply received) |
| `0x999941b74F6bbc921D5174A5b29911562cd2D7CF`, data `0xc2fb26a6` | contract and selector in the `eth_call` body; seen in the run's request body |
| `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36` | User-Agent (`0x1400052c4`) |
| cookie `__cf_mw_byp`, form field `atok` | challenge token handling |

### Uploaded files

Runs 2 and 3. Sizes are the multipart bodies. Stage 2 opened no file for these (no `CreateFileW` or `NtCreateFile` of a target path by stage 2 appears in the events); the contents were assembled in memory. Bodies are kept unopened in the case (`c2/session-run2-SENSITIVE/uploads/`).

| Upload | Size | Source file | Run | Basis |
|---|---|---|---|---|
| responder request 2, form field `file` part `data`, `type`=0 (`WinHttpSendRequest` seq 9653) | 1,667 bytes | none read; built after `GetComputerNameA` (seq 4469) and the WMI `CoCreateInstance` calls (seq 2742, 4519) | 2 | order of events; the name `Info.yml` is the code's claim (builder `0x1400215e0`), not confirmed |
| request 4 (seq 10220) | 960 bytes | none read; source not established | 2 | order only |
| request 5 (seq 10452) | 366 bytes | none read; `OpenClipboard` seq 10420 and `GetClipboardData` seq 10422 directly before | 2 | order; `Clipboard.txt` is the code's name (`0x14002a900`) |
| request 2 of run 3, form field `file` part `data`, `type`=0 (`WinHttpSendRequest` seq 9544) | 1,685 bytes | none read; built after `GetComputerNameA` (seq 4283) and the WMI `CoCreateInstance` calls (seq 2556, 4333) | 3 | order of events; the name `Info.yml` is the code's claim, not confirmed |
| request 4 of run 3 (seq 10044) | 988 bytes | none read; source not established | 3 | order only |
| request 5 of run 3 (seq 10274) | 378 bytes | none read; `OpenClipboard` seq 10242 and `GetClipboardData` seq 10244 directly before | 3 | order; `Clipboard.txt` is the code's name |

The upload content is not reproduced. Whether the upload body is encrypted was not established.

### Packet correlation

Run 4 capture `loader-run4.pcap` (SHA-256 `edb01ed3005f19117005f2fe5d713f196fa48392c9ae5cd6829d0d3223980064`, 386 packets): three TCP connections to the lab responder (lab address left out), TLS server name `deep77.tattoo`; connections 1 to 3 match the responder log's requests 1 to 3 by order and time: check-in, upload, step request. Decrypted with the responder's key log for the packet export (`loader-run4.packets.json`).

Run 3 capture `loader-run3.pcap` (SHA-256 `200ff4a6775da7cc131b23e1933a2b86618136471e60e5de6f041e10ed925b1c`, 140 packets): six TCP connections to the lab responder (lab address left out), TLS server name `deep77.tattoo`; connections 1 to 6 match the responder log's requests 1 to 6 by order and time: check-in, upload, step request, upload, upload, binary poll. Decrypted with the responder's key log for the packet export (`loader-run3.packets.json`).

Run 2 capture `loader-run2.pcap` (SHA-256 `7d1b67568513045c37ab572474460d450ca1b55d30cacdc32b7330ec173fb581`, 125 packets): five TCP connections from the guest to the lab responder (lab address and port left out; the guest redirected the names there; lab address, not an indicator), all with TLS server name `deep77.tattoo`. Connections 1 to 5 match the responder log's requests 1 to 5 by order and time: check-in, upload, step request, upload, upload. The TLS was decrypted with the responder's key log for the packet export (`loader-run2.packets.json`).

| Frames | Endpoint | Bytes | Step |
|---|---|---|---|
| lab capture `dynamic_analysis/logs/loader-run1.pcap` (82 packets, SHA-256 `8cbd9dfc9f7f58869eb5e76aa9d94746e38c14a280987206a34c165bf0fc20da`) | DNS queries only: `deep77.tattoo` 5, `s0ap.wiki` 5, `comment9.onl` 5, `rpc.mevblocker.io` 1 | no TCP connection attempt, no TLS, no HTTP | 6 and 7 (queries match the `WinHttpConnect` calls by name and count) |

The `discord.com` (20) and `gateway.discord.gg` (5) queries come from a Discord client installed on the guest and are not the sample. The analyst copy `loader-run1.analyst.pcap` (SHA-256 recorded in the dynamic report) omits them. The capture holds no packet from a server, so the TLS contents are not available.

### Cross-run consistency

| Item | Run 1 (`20261207-153652-01`, no reply) | Run 2 (`20261207-074540-01`, simulated server) |
|---|---|---|
| Stage 2 mapped at `0x140000000` | yes | yes (same dump SHA-256 `14dc7133...83fb`) |
| Base URL contacted | `deep77.tattoo`, `s0ap.wiki`, `comment9.onl` five times each, then `rpc.mevblocker.io` | `deep77.tattoo` only (it was answered) |
| Collection | none (`crypt32`, `ncrypt` not loaded) | host report, clipboard and one more blob uploaded; `crypt32` not loaded |
| End | exit after the attempts (60.7 s) | access violation `0xc0000005` at `0x140008150` after the step reply (30.1 s) |

Run 3 (`20261207-075112-01`, simulated server, step reply `data` as an array): same first five requests as run 2 (1,685, 988 and 378 bytes), then a sixth request (18-byte binary `POST`, `application/octet-stream`) and an access violation at `0x14000aa10` (seq 10818) after its reply; 26.9 s. The stage 2 dump hash equals run 2's. Run 4 (`20261207-080504-01`, simulated server with the browser task in the step 1 reply): three requests (89, 1,699 and 32 bytes), then an access violation at `0x14002ea3d` (seq 9835) after the type 3 reply, before any target file was opened; the process then hung and the job timed out at 300 s. The stage 2 dump hash equals run 2's. Determinism beyond these four runs is not verified.

### Other indicators

Report file names built by stage 2 (location not established): `Info.yml`, `Software.txt`, `Processes.txt`, `Clipboard.txt`. Strings read but with no consumer found: `CANCEL THE RUN TO PREVENT MALWARE FROM EXECUTING`, `WARNING` (`0x14002c420`), `honey@pot.com.pst` (`0x14002f440`).

## Execution flow

### 1. Delivery

A zip nested in a zip (both password `exec`) holds `Bооtsехеc-64.exe` (Cyrillic homoglyphs in the name) and `bootsexec_64.exe`, identical by SHA-256. Read from the archive listing; no network activity is established.

### 2. Loader: decoy and real flow (`0x617c20`)

`main.main` is padded with filler and a decoy program. The real calls are L2 to L6. Read from the code (go-callmap, go-realflow); network not established.

### 3. Blob decode (`0x7e18a0`)

Reads `0x99ca` qwords at VA `0xb2c522`, prepends `81e86e07e7e3` and applies six passes (rol4; reverse; `b+i*0x1d+0x0a`; swap halves at `0x2672b`; `b-i*0x11-0x2b`; rol4). `decode_blob.py` reproduces an MZ image with SHA-256 `df479dc7967bae25dbfe5f06c7aba6bfd0470505c32cbca47b0c929a0e4d8374`. Reproduced offline from the code.

### 4. Reflective load (`0x64bae0`, `0x6b2ee0`, `0x771a40`)

`VirtualAlloc`, imports, relocations, `RtlAddFunctionTable`, activation context, then `SyscallN` at `0x61a9c1` to base + RVA `0x2180`. The `SyscallN` arguments were not read. From the code.

### 5. Stage 2 start (`0x140008380`)

Creates a `\BaseNamedObjects\` object, builds the request fields `tag=`, `&hwid=`, `&exp=`, builds `Info.yml` and starts a thread. Values of the fields are built in flattened code and not recovered. From the code.

### 6. Base URL selection (`0x140006d90`)

**Observed** (run 1) and from the code. Table entry `0x140034520 + 0x40*idx` is decrypted with ChaCha20 (key at `0x1400344f0`, nonce at `0x140034510`, counter = entry index, state constants built by opaque loops and checked to be the standard ones) and XORed with the 4-byte key `0x47ab50ef`, giving the URL of entry idx. Entry k uses ChaCha counter k, which `decrypt_stage2_chacha_table.py` shows for k = 0, 1, 2: `https://deep77.tattoo`, `https://s0ap.wiki`, `https://comment9.onl` (entry 3 does not decode). The run connected to these three in order, five times each, then continued to the dead drop. A second path posts the `eth_call` body to `https://rpc.mevblocker.io` and hex-decodes the reply into the same global. The run settles the order: the three table entries first, the `eth_call` dead drop after all three failed (`WinHttpConnect` seq 555755 to 559589). Network activity: observed, DNS queries and connect attempts only, no reply.

### 7. Send loop (`0x140006700`, `0x140005170`)

Up to five attempts per request over WinHTTP; statuses 200/299 accepted, 403/405 lead to the `atok` extraction (`0x140007d20`) and a retry with `Cookie: __cf_mw_byp=`. Error tags `N-OPEN`, `N-REQ`, `N-RECV`, `N-QUERY`, `N-CONN`, `-CHUNK`. Observed in run 1: each attempt is `WinHttpConnect`, `WinHttpOpenRequest` (POST) and `WinHttpSendRequest` with `Content-Type: application/x-www-form-urlencoded` and the body `tag=<32 hex>&exp=<unix time>&hwid=<32 hex>` (the same body in all 15 requests; `exp` 1796272526 is 2026-12-03 04:35:26 UTC; `hwid` is a lab-host value), caller stage 2 (`0x1400053c4`, `0x140005472`, `0x1400059a6`, unbacked). No status was received, so the status branches below were not exercised.

### 8. Reply handling

| Value in reply | Check | Effect | Basis |
|---|---|---|---|
| HTTP 200, 299 | `0x140006700` (constants resolved by `stage2_opaque_consts.py`) | accepted | static |
| HTTP 403, 405 | same | challenge: parse `name="atok" value="`, retry with cookie | static |
| HTTP 500, 501 | same | error branch, retry | static |
| reply frame `key(32) + nonce(8) + ChaCha20(JSON)` | `0x140008807` to `0x140008824`, `0x140009a76` to `0x140009a98` | a shorter reply underflows the copy length and faults at `0x140001cc9` (what an earlier `ok` reply did) | static; valid frame accepted in run 2 |
| check-in JSON `access_token` | `0x140009626` | string copied to `0x14003cf70`, sent back in every later request | static; run 2 |
| check-in JSON `vm` | `0x1400088df` | boolean; when true `0x14002cf20` is called | static only (run 2 sent false) |
| step JSON `type` 5 and `data` | `0x14000a170` | ends the step loop, collection and uploads run, then `data` is parsed as the load task (`0x14000ccc0`); empty `data` crashed the sample at `0x140008150` | static; run 2 |
| step JSON `type` 0 to 4 | jump table `0x140034b68` | `name` task, skip, `path`/`value` task, two browser data tasks | static only |
| main poll reply `ping` (number, required) and `load` (array) | `0x14000a1f0`, `0x14000a46e`, `0x14000a4eb` | `ping` read without a null check (a reply without it crashed run 3 at `0x14000aa10`); `load` goes to `0x140009b20` and `0x14000ccc0` | static; the missing-`ping` crash in run 3, a reply with `ping` untested |
| JSON word `ping` | `0x14000a46e` | keep-alive (effect not traced) | static, word only |
| JSON word `load` | `0x14000a4eb`, parser `0x14000ccc0` | task with fields `type` (`exe`, `lib`, ...), `mode`, `path`, `cmd`, `fn`, `arg`, `url` | static, fields only |
| task fields `id`, `name`, `path`, `indb`, `app`, `reg`, `exe`, `lib`, `history`, `credentials`, `cookies`, `ldb`, `extensions` | `0x14000b830`, `0x14000c660` | selects data to collect | static, fields only |
| hex reply of `eth_call` | `0x14000710c` | overwrites the base URL | static |

No compare against a word that ends the sample was found in `0x140006700` or `0x140005170`; the flattened code was read only in part.

### 9. Collection and launch

Chrome `Local State` keys (`encrypted_key`, `app_bound_encrypted_key`), `v20`/`a10` blobs, `Login Data`, `Network\Cookies`, LevelDB extension data, `key4.db`, Roblox cookies, Steam `config.vdf`/`local.vdf`, clipboard, `Info.yml`, `Software.txt`, `Processes.txt`, multipart upload (`access_token`, `data`, `file`). The launcher builds `powershell -exec bypass -f`, `msiexec.exe /i` or a direct start. From the code only. In run 1 neither `crypt32.dll` nor `ncrypt.dll` was loaded and no clipboard, target-file or `CreateProcessW` call was made by stage 2, so the collection and launcher code was not reached without a server reply.

### C2 communication

<figure class="art-fig"><div class="fig-head"><strong>C2 sequence</strong><span>Read from the code, none observed</span></div><div class="fig-draw">
<svg viewBox="0 0 760 260" width="100%" role="img" aria-label="Sequence between host, rpc.mevblocker.io, deep77.tattoo and buggergame.onl"><text fill="currentColor" x="60" y="20" font-size="12" text-anchor="middle">Host</text><text fill="currentColor" x="250" y="20" font-size="12" text-anchor="middle">rpc.mevblocker.io</text><text fill="currentColor" x="450" y="20" font-size="12" text-anchor="middle">deep77.tattoo</text><text fill="currentColor" x="660" y="20" font-size="12" text-anchor="middle">buggergame.onl</text><line x1="60" y1="28" x2="60" y2="250" stroke="#999"/><line x1="250" y1="28" x2="250" y2="250" stroke="#999"/><line x1="450" y1="28" x2="450" y2="250" stroke="#999"/><line x1="660" y1="28" x2="660" y2="250" stroke="#999"/>
<line x1="60" y1="60" x2="250" y2="60" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="155" y="54" font-size="11" text-anchor="middle">eth_call</text>
<line x1="250" y1="90" x2="60" y2="90" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="155" y="84" font-size="11" text-anchor="middle">hex reply</text>
<line x1="60" y1="130" x2="450" y2="130" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="255" y="124" font-size="11" text-anchor="middle">form request (tag, hwid, exp, access_token)</text>
<line x1="450" y1="160" x2="60" y2="160" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="255" y="154" font-size="11" text-anchor="middle">403/405 atok page or JSON ping/load</text>
<line x1="60" y1="210" x2="660" y2="210" stroke="#555" stroke-dasharray="6 4"/><text fill="currentColor" x="360" y="204" font-size="11" text-anchor="middle">telemetry POST (after token)</text></svg>
<figcaption>All arrows dashed: not observed. Switch words: <code>ping</code>, <code>load</code>; status 403/405 start the challenge path.</figcaption></div></figure>

### Sandbox tags and heuristics reviewed

No sandbox report was used. The run's `cpuid` and `rdtsc` records belong to the Go runtime and the loader and no branch on them was identified. capa labels were assessed against the code: `RC4 PRGA` and `speck` are unconfirmed leads; `anti-VM string Qemu` is not confirmed (the VM strings in the code are `virtualbox guest` and `spice guest`); `check for software breakpoints` and `execute syscall` match the Go runtime and the `SyscallN` call; `resolve function by parsing PE exports` agrees with the hash resolver; `Mersenne Twister` agrees with `0x140002380`. The strings `CANCEL THE RUN TO PREVENT MALWARE FROM EXECUTING` and `honey@pot.com.pst` have no consumer found.

## Reverse engineering notes

### Analysis files

| File (relative to the case folder) | SHA-256 | Role |
|---|---|---|
| `sample/bootsexec_64.exe` | `42fa8ef305477e1832098db362059218db552a1e11755e2f59c39f427a36bb69` | the loader |
| `static_analysis/stages/bootsexec_trimmed.bin` | `7ed045e249494bf980727872238f2d09c2e25a391abb904f0ba5c3319d0aac8e` | loader without its overlay (copy analysed by capa and Ghidra) |
| `static_analysis/stages/stage2.exe` | `df479dc7967bae25dbfe5f06c7aba6bfd0470505c32cbca47b0c929a0e4d8374` | stage 2 |
| `static_analysis/logs/stage2_strings_raw.txt` | n/a | decoded stage 2 strings |
| `dynamic_analysis/dynamic/loader/events-1396.jsonl` | n/a | run 1 events (559,988) |
| `dynamic_analysis/dynamic/loader/dumps/dump-1396-3-inj-1396-140000000.bin` | `14dc7133ace60db19d7be814f77462c3f3dcd757952acae72accc051b83383fb` | run 1 memory dump of stage 2 (first 64 KiB) |
| `dynamic_analysis/logs/loader-run4.pcap` | `edb01ed3005f19117005f2fe5d713f196fa48392c9ae5cd6829d0d3223980064` | lab capture, run 4 |
| `dynamic_analysis/dynamic/loader-run4/events-5468.jsonl` | n/a | run 4 events (9,852) |
| `dynamic_analysis/logs/loader-run3.pcap` | `200ff4a6775da7cc131b23e1933a2b86618136471e60e5de6f041e10ed925b1c` | lab capture, run 3 |
| `dynamic_analysis/dynamic/loader-run3/events-1476.jsonl` | n/a | run 3 events (10,945) |
| `dynamic_analysis/logs/loader-run2.pcap` | `7d1b67568513045c37ab572474460d450ca1b55d30cacdc32b7330ec173fb581` | lab capture, run 2 |
| `dynamic_analysis/dynamic/loader-run2/events-5524.jsonl` | n/a | run 2 events (10,886) |
| `c2/codec.py`, `c2/profile.json` | n/a | lab responder files for run 2 (lab artifact) |
| `dynamic_analysis/logs/loader-run1.pcap` | `8cbd9dfc9f7f58869eb5e76aa9d94746e38c14a280987206a34c165bf0fc20da` | lab capture, run 1 |
| `dynamic_analysis/dynamic_analysis_case_B_ots_ec-64_20261207_142742.md` | n/a | dynamic report |
| `static_analysis/scripts/decode_blob.py` | n/a | stage 1 decoder |
| `static_analysis/scripts/decrypt_stage2_chacha_table.py` | n/a | ChaCha20 table decoder |
| `static_analysis/scripts/decode_stage2_stackstrings.py` | n/a | stack and getter string decoder |
| `bootsexec_64.exe - RE analysis.md`, `stage2.exe - RE analysis.md` | n/a | function records |

### Loader (`bootsexec_64.exe`, Go 1.21.9, image base `0x400000`)


Image base: loader `0x400000` (Go symbols from GoReSym `-t -d`, VA = RVA + base); stage 2 `0x140000000` (`stage2_funcmap.py`, Ghidra summary and disassembly). Addresses were re-checked against the binaries.


| ID | VA | RVA | Size | Name | Capability | Key APIs / strings | Called by | Gate | Confidence |
|---|---|---|---|---|---|---|---|---|---|
| L1 | 0x617c20 | 0x217c20 | n/a | `main.main` | junk-padded entry, real flow | calls L2-L6 | runtime | none | High |
| L2 | 0x7e18a0 | 0x3e18a0 | n/a | `main.gJaA5t5HB` | blob read and decode driver | rdata VA 0xb2c522, 0x99ca qwords | L1 | none | High |
| L3 | 0x64bae0 | 0x24bae0 | n/a | `main.mcpLcdF` | RWX allocation | `VirtualAlloc` | L1 | none | High |
| L4 | 0x6b2ee0 | 0x2b2ee0 | n/a | `main.oZ8ctTVR` | exception table registration | `RtlAddFunctionTable` | L1 | none | High |
| L5 | 0x771a40 | 0x371a40 | n/a | `main.cBRuR` | activation context | `CreateActCtxW`, `ActivateActCtx` | L1 | none | Medium |
| L6 | 0x66b320 | 0x26b320 | n/a | `main.qFZGR7nUuOGDJI` | thread query | `GetCurrentThread`, `NtQueryInformationThread` | L1 | none | Medium |

**L1 `main.main` (0x617c20).** Entry of the Go program; the body is mostly filler and a decoy punch-card routine. The real calls (go-realflow) are L2, L3, L6, L4, L5 and finally `SyscallN` at `0x61a9c1` with the stage 2 entry (base + RVA `0x2180`). Exact SyscallN arguments were not read (open item).

**L2 `gJaA5t5HB`.** Reads `0x99ca` qwords at VA `0xb2c522`, prepends `81e86e07e7e3` and applies six passes: P1 rol4, P2 reverse, P3 `b+i*0x1d+0x0a`, P4 swap halves at `0x2672b`, P5 `b-i*0x11-0x2b`, P6 rol4. `scripts/decode_blob.py` reproduces the result (MZ, SHA-256 `df479dc7...8374`).

**L3 `mcpLcdF`.** `VirtualAlloc` of the image (RWX); L4 registers the unwind table; L5 creates and activates an activation context; L6 queries the thread (`NtQueryInformationThread`, lead for an anti-debug check, not confirmed).

Not analysed: junk-padded filler functions and the Go runtime (58 user functions and 1,719 standard-library functions in GoReSym; only L1-L6 read). Reason: filler, no capability.


### Stage 2 (`stage2.exe`, image base `0x140000000`)


| ID | VA | RVA | Size | Name | Capability | Key APIs / strings | Called by | Gate | Confidence |
|---|---|---|---|---|---|---|---|---|---|
| S1 | 0x140008380 | 0x8380 | 0x1620 | stage 2 main | startup, `\BaseNamedObjects\` object, `hwid`/`exp`/`tag` request, thread creation | `CreateThread`; `&hwid=`, `&exp=`, `tag=` | entry 0x140002180 | none | High |
| S2 | 0x140005170 | 0x5170 | 0x1520 | WinHTTP request | all HTTP traffic | `WinHttpOpen/Connect/OpenRequest/SendRequest/ReceiveResponse/ReadData`, UA `Chrome/117` | S3, S5, S8 | none | High |
| S3 | 0x140006700 | 0x6700 | 0x690 | send with retries | up to 5 attempts, status handling (200, 299, 405, 403, 501, 500) | calls S2, S4, S5, S6 | S1 | reply checks | High |
| S4 | 0x140006d90 | 0x6d90 | 0xc00 | base URL setup | ChaCha20 table decrypt, `eth_call` dead drop, hex reply to UTF-16 | `rpc.mevblocker.io`, `deep77.tattoo` | S3 | `0x140037010` flag byte | Medium |
| S5 | 0x140007990 | 0x7990 | 0x390 | telemetry sender | POST `application/octet-stream` | `buggergame.onl` | S3 | needs token `0x14003cf70` | High |
| S6 | 0x140007d20 | 0x7d20 | 0x310 | `atok` extractor | parses `name="atok" value="` from a challenge page, sets cookie `__cf_mw_byp` (global `0x14003cfa0`) | | S3 | | High |
| S7 | 0x140002d30 | 0x2d30 | 0x1b50 | multipart builder | `access_token`, `data`, `file` parts, calls ChaCha20 `0x140004a40` | | S1, S8 | | Medium |
| S8 | 0x140009b20 | 0x9b20 | 0xdd0 | reply / task switch | `&step=`, `access_token=`, words `ping`, `load`, `name`, `extensions` | calls S3 | S1 | token | Medium |
| S9 | 0x14000b830 | 0xb830 | 0xe10 | grab-task parser | `id`, `indb`, `path`, `name`, `app`, `reg`, `exe`, `lib`, `history`, `credentials`, `cookies`, `ldb`, `extensions` | | S8 | | Medium |
| S10 | 0x14000ccc0 | 0xccc0 | 0x780 | load-task parser | `type`, `mode`, `path`, `cmd`, `fn`, `arg`, `url` | `GET`, `data` | S8 | | Medium |
| S11 | 0x14000e840 | 0xe840 | 0x1830 | Chrome `Local State` key | `encrypted_key`, `app_bound_encrypted_key` | `CryptUnprotectData`, `LoadLibraryW` | | | Medium |
| S12 | 0x140012c20 | 0x12c20 | 0x10c0 | NCrypt key | `Microsoft Software Key Storage Provider`, `Google Chromekey1` | `NCryptOpenKey`, `NCryptDecrypt` | | | Medium |
| S13 | 0x140013ce0 | 0x13ce0 | 0x18d0 | `v20` blob decrypt | `v20`, `a10` prefixes, `A-ITER` | `GetProcAddress` | | | Medium |
| S14 | 0x14001a1d0 | 0x1a1d0 | 0x39c0 | task launcher | `powershell -exec bypass`, `msiexec.exe /i`, `__COMPAT_LAYER=RunAsInvoker` | `CreateProcessW` | S10 | | Medium |
| S15 | 0x14001efd0 | 0x1efd0 | 0x5c0 | Roblox cookies | `RobloxCookies.dat`, `CookiesData`, `Applications/Roblox/Cookies.txt` | `CryptUnprotectData` | | | Medium |
| S16 | 0x14001f590 | 0x1f590 | 0x1ca0 | Steam tokens | `config.vdf`, `local.vdf`, `ConnectCache`, `Applications/Steam/Tokens.txt` | `CryptUnprotectData` | | | Medium |
| S17 | 0x14002a900 | 0x2a900 | 0x190 | clipboard | `Clipboard.txt` | `OpenClipboard`, `GetClipboardData` | | | High |
| S18 | 0x1400215e0 | 0x215e0 | 0x43e0 | `Info.yml` builder | YAML host report (tag, ip, country, os, cpu, ram, gpu, anti-virus, hardware) | `GetUserDefaultLocaleName`; WMI `Win32_OperatingSystem`, `Win32_VideoController`, `AntiVirusProduct` | S1 | | Medium |
| S19 | 0x14001dc20 | 0x1dc20 | 0xde0 | software list and VM check | registry `Uninstall`, `virtualbox guest`, `spice guest`, `Software.txt` | | | | Medium |
| S20 | 0x140031360 | 0x31360 | n/a | hashed-API resolver | CRC-style export hash (init `0x78529cd7`, poly `0xedb88320`, final NOT) | | all | | High |
| S21 | 0x140002380 | 0x2380 | 0x330 | MT19937 | message keys | | S7 | | Medium |
| S22 | 0x14000e6c0 / 0x1400188a0 | | | RC4-like / "speck" | capa leads, **unverified** | | | | Low |

**S1 stage 2 main.** Creates a named object under `\BaseNamedObjects\` (name not recovered), builds the form body `tag=...&hwid=...&exp=...`, calls S3, builds `Info.yml` (S18) and starts a thread. Flattened with jump tables: Ghidra cannot decompile it.

**S2 WinHTTP request.** Resolves WinHTTP by hash, cracks the URL (`WinHttpCrackUrl`), sets timeouts, adds headers (`Cookie: __cf_mw_byp=` when `atok` is set, `Transfer-Encoding: chunked` for uploads), reads the body in chunks; error tags `N-OPEN`, `N-REQ`, `N-RECV`, `N-QUERY`, `N-CONN`, `-CHUNK` are the decoded failure labels.

**S3 send with retries.** Up to five tries; checks the reply status (200/299 ok; 403/405/500/501 handled) and calls S6 to read an `atok` challenge token, then repeats with the cookie. It reaches S4 to pick the base URL and S5 for telemetry.

**S4 base URL setup.** Reads flag bytes `0x140037010/0x140037011` (state), decrypts table entry `0x140034520 + 0x40*idx` with ChaCha20 (init `0x140004880`: constants "expand 32-byte k" built by opaque loops, key at `0x1400344f0`, 8-byte nonce at `0x140034510`, 64-bit counter 0) then XORs with a 4-byte key (`0x02f34dac ^ 0x45581d43 = 0x47ab50ef`), converts UTF-8 to UTF-16 with `0x1400081e0` into `0x14003d0a0`. Entry 0 gives `https://deep77.tattoo`. A second path posts the JSON `{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x999941b74F6bbc921D5174A5b29911562cd2D7CF","data":"0xc2fb26a6"},"latest"]}` to `https://rpc.mevblocker.io` (`Content-Type: application/json`) and hex-decodes the reply into the same global (loop at `0x14000710c`).

**S5 telemetry.** Posts to `https://buggergame.onl` with `Content-Type: application/octet-stream`; skipped until the token at `0x14003cf70` is set.

**S6 `atok` extractor.** Scans the reply for `name="atok" value="` up to `">` and stores the value in `0x14003cfa0` (0xc0 bytes), used as the `__cf_mw_byp` cookie.

**S7 multipart builder.** Builds `multipart/form-data` with `access_token`, `data` and `file` parts (`Content-Disposition: form-data; name="file"; filename="`), encrypting with the ChaCha20 routine `0x140004a40`. The key source for upload bodies was not traced.

**S8-S10 reply and task parsing.** `0x140009b20` builds `access_token=...&step=...` requests (`application/x-www-form-urlencoded`) and walks the JSON reply by key words; S9 and S10 read the per-task fields. Only the key words are decoded (generic-loop pass of `decode_stage2_stackstrings.py`); branch values inside jump tables are not.

**S11-S13 browser keys.** Read `Local State` (`encrypted_key`, `app_bound_encrypted_key`, `info_cache`, `Default`), unprotect with `CryptUnprotectData` via `LoadLibraryW("crypt32.dll")`, open the Microsoft Software Key Storage Provider key `Google Chromekey1` with NCrypt, and decrypt `v20`/`a10` blobs (error tags `A-NO-PID`, `A-FAIL-OPEN`, `A-NO-PATH`, `A-FAIL-ROOT`, `A-SWITCH-ROOT`, `A-ITER`, `A-FAIL-OTHER`, `A-WRITE`, `A-NO-ARCH`; paths `/AsterKey`, `/AppKey`). Target files: `Login Data`, `Login Data For Account`, `Web Data`, `History`, `Network\Cookies`, LevelDB (`Local Extension Settings`, `Sync Extension Settings`, `IndexedDB\chrome-extension_`), `key4.db`.

**S14 launcher.** Builds command lines `powershell -exec bypass -f "<file>"`, `msiexec.exe /i "<file>"` or a direct exe with `__COMPAT_LAYER=RunAsInvoker`, selected by extension (`.exe`, `.ps1`, `.dll`), through `CreateProcessW`. Reached from the `load` task (S10).

**S15-S17.** Roblox cookie file decrypt, Steam `config.vdf`/`local.vdf` token search, clipboard text.

**S18 `Info.yml`.** Template with `build:`, `tag`, `path`, `elevated`, `ip-address`, `country`, `time`, `os`, `cpu` (core/thread counts), `ram`, `gpu`, `display`, `anti-virus`, `hardware`, `time-zone`, `local-date`, `install-date`, `language`, `computer-name`, `user-name`, `netbios`, `domain`, processes in `Processes.txt`, software in `Software.txt`.

**S19-S22.** VM hint through installed-software names; hash resolver; MT19937 (`0x140002380`); RC4-like and Speck routines flagged by capa but not confirmed at their call sites.

Other strings seen but not tied to a consumer: `CANCEL THE RUN TO PREVENT MALWARE FROM EXECUTING`, `WARNING` (`0x14002c420`), `honey@pot.com.pst` (`0x14002f440`), `%UserProfile%\Documents\Outlook Files` with `*.pst` (`0x14002d220`), `SeImpersonatePrivilege` (`0x14002dab0`), `\??\` paths, and imports for a hidden desktop and screenshots (`CreateDesktopW`, `BitBlt`, `GetDIBits`).

Not analysed: about 280 of the 310 function entries (small getters, wrappers, flattened helpers) were not read individually; the RC4-like routine `0x14000e6c0` and the `speck` routine `0x1400188a0` are capa leads, unconfirmed. Ghidra cannot decompile the flattened functions, so they were read in disassembly.


### Decoders and cryptography

- Stage 1: six byte passes (see step 3), `decode_blob.py`.
- Stage 2 strings: in-place decode loops (XOR with a counter-derived byte, multiplicative forms); 226 loops decoded, 4 partial lines and 3 stale-stack lines flagged in `stage2_strings_raw.txt`.
- API hash: init `0x78529cd7`, polynomial `0xedb88320`, final NOT (`0x140031360`).
- ChaCha20 table (counter = entry index; entries 0 to 2 decode, entry 3 does not): key `26fb145a853d6f58be614da1d3ed23766bc185ce791933253bb6fddd26c6ebe4`, nonce `4df5326ef3e7b798`, XOR key `0x47ab50ef`.
- Upload encryption and message keys: ChaCha20 routine `0x140004a40` and MT19937 `0x140002380` are called from the multipart builder; key sources were not traced.

## Detection

- **File:** YARA below on the stage 2 image (matches the ChaCha20 key and nonce and the hash seed); verified with `yara -s` against `stage2.exe`. The loader has no plain strings of the stage.
- **Registry:** none established.
- **Process:** `powershell -exec bypass -f` and `msiexec.exe /i` from an unsigned parent, if a load task runs.
- **Network:** DNS and TLS to `deep77.tattoo`, `s0ap.wiki`, `comment9.onl`, `buggergame.onl`, and JSON-RPC `eth_call` to `rpc.mevblocker.io` with the selector `0xc2fb26a6`.

```text
rule Bootsexec_Stage2_Stealer
{
  meta:
    sha256 = "df479dc7967bae25dbfe5f06c7aba6bfd0470505c32cbca47b0c929a0e4d8374"
  strings:
    $crc_init = { D7 9C 52 78 }
    $chacha_key = { 26 FB 14 5A 85 3D 6F 58 BE 61 4D A1 D3 ED 23 76 }
    $chacha_nonce = { 4D F5 32 6E F3 E7 B7 98 }
  condition:
    uint16(0) == 0x5a4d and $chacha_key and $chacha_nonce and #crc_init > 3
}
```

## MITRE ATT&CK

| Tactic | Technique | Evidence |
|---|---|---|
| Defense Evasion | T1027 Obfuscated Files or Information | six-pass blob, flattened code, stack strings (own mapping, also in capa) |
| Defense Evasion | T1620 Reflective Code Loading | L3 to L5 (own mapping) |
| Defense Evasion | T1106 Native API / API hashing | hash resolver `0x140031360` (own mapping) |
| Credential Access | T1555.003 Credentials from Web Browsers | S11 to S13 |
| Collection | T1115 Clipboard Data | S17 |
| Discovery | T1082 System Information Discovery | S18 |
| Command and Control | T1071.001 Web Protocols | S2, S3 |
| Command and Control | T1102 Web Service (dead drop) | S4, `eth_call` (own mapping) |
| Execution | T1059.001 PowerShell | S14 launcher template |
| Exfiltration | T1041 Exfiltration Over C2 Channel | S7 multipart upload |

Not tagged: persistence (no autostart code found in the part read), process injection (the stage is mapped into the loader's own process), screen capture and hidden desktop (imports `BitBlt`, `CreateDesktopW` present, no consumer read).

## Confidence and limits

**Observed.** Run 1 (`20261207-153652-01`): the loader mapped stage 2 at `0x140000000` (the first 61,440 bytes of `.text` in the memory dump equal the statically decoded `stage2.exe`); stage 2 called `WinHttpConnect` for `deep77.tattoo`, `s0ap.wiki` and `comment9.onl` (five times each) and `rpc.mevblocker.io`, sent the `eth_call` body, and sent the form body `tag`/`exp`/`hwid`; no TCP connection, no reply; `crypt32.dll` and `ncrypt.dll` were not loaded.

**Observed (run 2, `20261207-074540-01`, lab-built server).** The reply frame decoded from the code was accepted; the token came back in later requests; three multipart uploads (1,667, 960 and 366 bytes) followed, the last directly after `OpenClipboard` and `GetClipboardData`; a step reply of `type` 5 with empty `data` ended in an access violation at `0x140008150` (exit code 2). **Observed (run 3, `20261207-075112-01`).** With `data` as an empty array the same five requests were followed by a sixth, binary poll request; the sample crashed at `0x14000aa10` reading a missing number key of the reply (`ping`, from the code). These behaviours were caused by lab-built replies.

**Observed (run 4, `20261207-080504-01`, lab-built server).** The sample made three requests, received the browser-data task (type 3) in the step 1 reply and crashed at `0x14002ea3d` (the XOR pass after base64 decoding in `0x14002e910`) before opening any Chrome, Edge or other target file or loading `crypt32.dll`. The likely cause is the lab reply (plain strings in fields that the routine decodes). So no run of this sample, with or without a server, has shown interaction with Chrome keys.

**From the code only.** Blob decode (reproduced offline to the stage 2 hash), the loader flow, the three server values and their roles, the ChaCha20 table entry 0, the status and word handling, the collection targets and launcher templates.

**Inferred.** The family name `Vidar` comes from the case label and the stealer behaviour set, not from a string in the code. The `ping` and `load` words are read as task commands from the key words around them.

**Not established.** Run budget: run 4 was a fourth run, made on the user's instruction ("do run 4"); run 1 was made over the lab limit of three runs per executable, because earlier runs of the same file (made in a case that was later removed) were not counted when it was approved; no further run is made. Whether any real server answers and what it returns (run 1's names received no answer; run 2's replies were lab-built); values of `hwid`, `exp`, `tag` and `access_token` and where `access_token` is set; the behaviour of task types 0 to 4 and of a valid load-task JSON (the schema keys come from parser strings only); the reply `{"ping":N,"load":[...]}` of the main poll (sent in the codec, never reached: run 4 crashed earlier); Chrome and Edge key access and extension collection (the reply decoder crashed in run 4); the dead-drop reply layout; the order of the two base URL paths; table entry 3; `Processes.txt`, Roblox and Steam collection (`crypt32.dll` not loaded in either run); the upload cipher key; the RC4-like routine `0x14000e6c0` and the `speck` routine `0x1400188a0`; the 66,646-byte overlay of stage 2 and the 25,165,824-byte overlay of the loader; the object name under `\BaseNamedObjects\`; the `SyscallN` arguments. These need a run or a reply sample; the flattened code could not be decompiled (tool limit).

## Glossary

| Term | Meaning |
|---|---|
| API | A function that Windows or a library offers to programs. |
| API hashing | Locating functions by a numeric hash of their name, so the names are not in the file. |
| Base64 | A way of writing binary data with printable characters. It is not encryption. |
| C2 | Command and control: a server that receives data from malware or tells it what to do. |
| ChaCha | A stream cipher built from repeated add, rotate and XOR steps called quarter rounds. |
| Dead drop | A public page that holds a server address, so the address can be changed without changing the program. |
| DLL | A Windows library of code that programs load. |
| DPAPI | Data Protection API: Windows encryption tied to a user or machine account. |
| GoReSym | A tool that recovers function names from Go programs. |
| Homoglyph | A character from another alphabet that looks like a Latin letter. |
| HWID | An identifier built from properties of a machine, used to tell hosts apart. |
| IOC | Indicator of compromise: a file, name or address that shows the activity on a system. |
| Mutex | A named lock. Malware often creates one so that only one copy runs. |
| Overlay | Data appended to a program file after the parts Windows loads. |
| PE | Portable Executable: the Windows format for programs and libraries. |
| Reflective loading | Loading a program from memory without the Windows loader or a file on disk. |
| RVA | Relative virtual address: an address counted from the start of the loaded program. |
| SHA-256 | A hash that identifies a file by its contents. |
| Stage | One program in a chain where each unpacks, downloads or starts the next. |
| TLS | Thread-local storage: per-thread data. Its callbacks run before a program's entry point. Not the network protocol here. |
| User-Agent | The text a web client sends to say what it is. A program can set any value. |
| VA | Virtual address: an address in a process's memory. |
| YARA | A rule language for finding files or memory that contain given bytes or text. |

## References

- MITRE ATT&CK: https://attack.mitre.org/
