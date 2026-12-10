---
title: "PWS:Win32/UnknownFamily!exe_night-sterling(Night-Sterling.exe)"
description: "`Night-Sterling.exe` is a 29,409,892-byte (28.0 MB) PE32 (i386) Inno Setup 7.0.0.3 installer stub with a Delphi linker stamp of 2.25 and a header timestamp of 2026-08-10 09:40:38 UTC. It installs a 728,625-byte PE32+ (x86-64) PyInstaller bootstrap for CPython 3.14 into `Night Sterling`, the name the package uses for itself. No earlier build of the same name was available for comparison."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-10-23
---

*Analysis date: 17 October 2026. The evidence used is one triage report covering two sandbox runs (Windows 10 and Windows 11), the two packet captures from those runs, the dropped files recovered from the report, and a static unpacking of the installer and the installed package. Nothing in the case was executed.*

## Summary

The submitted file is an installer. It relaunches itself from a temporary directory with an `/SL5=` argument, writes the application into `%LOCALAPPDATA%\Programs\Night Sterling`, and starts the installed executable. That executable is a PyInstaller onedir bootstrap for CPython 3.14 whose entry script is obfuscated, whose module bodies are inside a PyArmor trial container, and whose data files are thirteen base64 record stores with the extension `.gui`.

During both runs the installed process read the host name and domain from the registry, wrote a host profile, force-closed Chrome, launched Chrome with `--headless`, recorded that a Chrome V20 key was received, probed two Firefox profiles, and opened four TLS sessions to `lightwain.com` after a lookup of `ifconfig.co`.

**The credential collection and the upload channel are visible in the run; the code that performs them is not readable, because the modules are encrypted by PyArmor and the `.gui` stores were not decrypted.**

| | |
|---|---|
| Sample | `Night-Sterling.exe`, 29,409,892 B, PE32 i386, Inno Setup 7.0.0.3 stub |
| SHA-256 | `f7fb94faa3fd5765388db0e9e9389408eb0ec2a62a8f537c30508fbb5460b69b` |
| Installed bootstrap | `Night Sterling\Night-Sterling.exe`, 728,625 B, PE32+ x86-64, SHA-256 `43aa142b43f47b1dc50a186dab53e4381aa2f92ae79d914343711caeff0b45c8` |
| Detection-style name | `PWS:Win32/UnknownFamily!exe` is the case label recorded in the analysis folder, converted to the Microsoft `Type:Platform/Family.Variant!suffix` form for this title. It was not checked against a vendor detection. The `Win32` token matches the installer stub (i386) but not the bundled payload, which is x86-64. |
| Header timestamp | 2026-08-10 09:40:38 UTC (installer), 2026-08-10 09:40:41 UTC (`unins000.exe`), 2026-10-15 18:21:21 UTC (installed bootstrap). Timestamps are set by the build machine and can be changed; they are not treated as build dates here. |
| Environment | Triage sample `261017-fla9lshx3q`, two behavioural runs: Windows 10 (`win10v2004-20260911-en`) and Windows 11 (`win11-20260911-en`), user `Admin` |
| Evidence | `triage.pdf` (44 pages), `triage_win10.pcapng` (1,538 frames), `triage_win11.pcapng` (726 frames), all under `PWSWin32UnknowmFamily!exe_night_sterling_output/`; nine recovered drop files under `PWSWin32UnknownFamily!exe_night-sterling/`; one analyst flow chart under `PWSWin32UnknownFamily!exe_night-sterling_deliverables/` |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **Inno Setup `/SL5` relaunch.** An Inno stub copies itself into a `is-<random>.tmp` directory and restarts that copy with `/SL5="<offset>,<size>,<size2>,<original path>"`, which points the second instance at the embedded setup stream. The pair appears in process telemetry as a `WriteProcessMemory` edge, and both command lines are visible in the report.
- **PyInstaller onedir.** The application is a small native bootstrap plus a `_internal` directory holding the interpreter and the modules. The bootstrap carries the CArchive: a `MEI\x014\x013\x012\x013\x016` cookie, a table of contents, and the compressed payload.
- **Inno uninstall log.** `unins000.dat` is a CRC-checked block container holding one record per path the installer wrote. Parsing it lists the 2,157 files and 198 directories of the bundle, including the randomly named ones, without opening any encrypted store. It records names only: no size, hash or timestamp.
- **DPAPI through an extension module.** The bootstrap imports no `CRYPT32`, so the protect/unprotect entry points are not visible in its import table. The path runs through the packaged `win32\win32crypt.pyd`, which carries its own import of `crypt32.dll`; a module inventory is the only static way to see that capability.
- **PyArmor 8+ trial container.** A `PY000000` blob passed to `__pyarmor__` from `pyarmor_runtime_000000`. Licence id `000000` and the string `i.non-profits` mark the free class. The body is decrypted inside the compiled runtime module, not by Python code.
- **Layered base64 with dead arithmetic.** The entry script is a set of nested `exec` calls over base64 text. Between them sit functions that only combine numeric literals with `+`, `-`, `*`, `%` and comparisons, using `random.randint`, so their results are not deterministic.
- **`cryptography`-style decryptor calls.** Two functions in the entry script build a cipher with an explicit `backend` keyword, call `decryptor()`, `update()`, `finalize()`, then a PKCS7 unpadder constructed with 128. The API shape belongs to the `cryptography` package, which matches the `pyi_rth_cryptography_openssl` runtime hook in the archive.
- **JA3.** A hash of the TLS client-hello parameters. All four sessions to the C2 host carry JA3 `7291ea5e449f2c7b17582541703e549d` with no GREASE values, which is the shape of a Python TLS stack rather than Chrome's.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">Execution chain</div><div class="fig-sub">Seven stages from installer to upload; dashed boxes were not observed at runtime</div></div><div class="fig-draw"><svg viewBox="0 0 760 340" role="img" aria-label="Chain: Night-Sterling.exe Inno Setup stub relaunches itself from a temporary directory with an SL5 argument; the relauncher writes Night Sterling and starts the installed bootstrap; the bootstrap unpacks a CArchive holding a CPython 3.14 entry script; the entry script peels base64 layers, reaches a PyArmor container and an AES decryptor, and reads thirteen .gui stores; the installed process writes a host profile and browser logs; four TLS sessions go to lightwain.com after an ifconfig.co lookup" xmlns="http://www.w3.org/2000/svg" font-family="inherit" font-size="12">
<defs><marker id="nsa" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="var(--ink-3)"/></marker></defs>
<g fill="var(--bg)" stroke="var(--ink-3)" stroke-width="1.2">
<rect x="10" y="20" width="170" height="66" rx="3"/>
<rect x="210" y="20" width="170" height="66" rx="3"/>
<rect x="410" y="20" width="170" height="66" rx="3"/>
<rect x="410" y="136" width="170" height="66" rx="3" stroke-dasharray="3 2"/>
<rect x="210" y="136" width="170" height="66" rx="3" stroke-dasharray="3 2"/>
<rect x="10" y="136" width="170" height="66" rx="3"/>
<rect x="10" y="252" width="570" height="60" rx="3"/>
</g>
<g fill="var(--ink)">
<text x="20" y="42" font-weight="600">1. Installer stub</text><text x="20" y="60">Inno Setup 7.0.0.3, i386</text><text x="20" y="76">29,409,892 B</text>
<text x="220" y="42" font-weight="600">2. Self-relaunch</text><text x="220" y="60">is-3LI0R55ZS4.tmp\</text><text x="220" y="76">Night-Sterling.tmp /SL5=…</text>
<text x="420" y="42" font-weight="600">3. Install + start</text><text x="420" y="60">Programs\Night Sterling\</text><text x="420" y="76">unins000.exe, _internal</text>
<text x="420" y="158" font-weight="600">4. Entry script</text><text x="420" y="176">base64 layers → exec</text><text x="420" y="192">PyArmor body: not read</text>
<text x="220" y="158" font-weight="600">5. .gui stores</text><text x="220" y="176">13 base64 record files</text><text x="220" y="192">AES + PKCS7 calls in code</text>
<text x="20" y="158" font-weight="600">6. Collection</text><text x="20" y="176">UserInformation.txt, Logs*</text><text x="20" y="192">headless Chrome, V20 key</text>
<text x="20" y="274" font-weight="600">7. Network</text><text x="20" y="292">ifconfig.co lookup, then four TLS sessions to lightwain.com (JA3 7291ea5e…); guest sent 3,426 / 3,456 / 5,815 / 2,112 B</text>
</g>
<g stroke="var(--ink-3)" stroke-width="1.2" fill="none" marker-end="url(#nsa)">
<path d="M180,53 L210,53"/>
<path d="M380,53 L410,53"/>
<path d="M495,86 L495,136"/>
<path d="M410,169 L380,169"/>
<path d="M210,169 L180,169"/>
<path d="M95,202 L95,252"/>
</g>
<g fill="var(--ink-3)" font-size="11">
<text x="596" y="266">dashed = read from</text>
<text x="596" y="280">code, not at runtime</text>
</g>
</svg></div><figcaption>Stages 1, 2, 3, 6 and 7 are supported by process, file and packet records from the two runs. Stages 4 and 5 are established from the archive contents and the bytecode of the entry script; the code that runs after the PyArmor boundary was not read, and no read of a `.gui` file appears in the file events.</figcaption></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Analyst flow chart</div><div class="fig-sub">Prepared during the original triage of this case</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_night-sterling/analyst-flow-chart.png" alt="Vertical flow chart of the Night Sterling analysis, from installer through the installed directory to the collected output tree" width="642" height="1442" loading="lazy" /></div><figcaption>The flow chart drawn for the case. The steps it shows were re-checked against the binaries and the run evidence; branches that could not be supported are not carried into this post.</figcaption></figure>

## Indicators of compromise

### Files

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\Users\Admin\AppData\Local\Programs\Night Sterling\Night-Sterling.exe` | Dropped | SHA-256 `43aa142b43f47b1dc50a186dab53e4381aa2f92ae79d914343711caeff0b45c8` | PyInstaller bootstrap, 728,625 B; the installed application entry point |
| `C:\Users\Admin\AppData\Local\Programs\Night Sterling\_internal\` | Dropped | — | 2,152 files: CPython 3.14 DLL, extension modules, `pyarmor_runtime_000000`, the `.gui` stores |
| `C:\Users\Admin\AppData\Local\Programs\Night Sterling\unins000.dat` | Dropped | SHA-256 `8e0cfbb485d3a7e5b204183e65328b10e2b1284bd841254ed212491c70da64d5` | Inno uninstall log, 554,263 B; enumerates the packaged file set and records the build host |
| `C:\Users\Admin\AppData\Local\Programs\Night Sterling\unins000.exe` | Dropped | SHA-256 `4e8b13e13feda6dba44863c438ffb08f6bb86a9e4b1b1fe5c0144a22d920d306` | Inno uninstaller written by the installer, 4,766,450 B |
| `C:\Users\Admin\AppData\Local\Temp\is-3LI0R55ZS4.tmp\Night-Sterling.tmp` (win11) / `…\is-0A9VFYL7UT.tmp\Night-Sterling.tmp` (win10) | Dropped | SHA-256 `3d3ddd62a6de05caf1f72c1726bab555b949eb83c7ce507c1c346c528068914a`, MD5 `c3e3b0c0f246f0f735fb4d5c33fb19fc` | Self-copy made for the `/SL5=` relaunch; identical hash in both runs while the directory name differs |
| `C:\Users\Admin\AppData\Local\Temp\Night-Sterling.exe` | Dropped | not recorded | Path the report lists for the executed installer copy; the write of that file is not attributed in the file list |
| `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\shgksjjr` (win11) / `…\shgrdbz` (win10) | Dropped | MD5 `628ea3e0e108cd5bd4d22edc46753be9` (win11), SHA-256 `ff1d1e2d25e89c6d…` | base64 of a 13-line host profile: `HWID:`, `IP:`, `Country:`, `Cores:`, `GPU:`, `Time:` |
| `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\sxhwsurt` (win11) / `…\sxagaingrt` (win10) | Dropped | MD5 `c0dcb7c08fa0c29767d711507916b05a`, SHA-256 `3bfaf9e1f4580a63b8a1e357f7b2e078a1eb5acff37fc0139263db341ef36a63` | 1,316 B, 7.44 bits/byte, no ZIP header; contents not resolved |
| `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\fgzydmp` (win11) / `…\fgzmusxzs` (win10) | Dropped | MD5 `ff31531214b9f3757fa5cc853b77221c` | base64 `MzEzMDU2NDY=` decoding to `31305646` |
| `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\Luggage Folder basketballs\bes50nOIMUd` (win11) / `…\Harbor Sunset basketballs\bes50nOIMUd` (win10) | Dropped | SHA-256 `042f8486105d884596e5f0e6690c1d5a6eebd67500025a828aff7a723eff087f` | JSON of nine base64 keys to 48-byte values; byte-identical to `_internal\whVXSWVwGP\bes50nOIMUd`, so the file was copied rather than produced |
| `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\Quantum Gravity Absolute\UserInformation.txt` (win11) / `…\Umpire Lantern Absolute\UserInformation.txt` (win10) | Dropped | MD5 `504435c6fcd80beda742bdba552f07c3` (win11) | 491 B host profile: timezone, `Time: Sat Oct 17 06:01:58 2026`, `PC Name: UNSUOWXK`, `OS: Microsoft Windows 11 Pro`, `HWID: 11111111-1111-1111-1111-111111111111`, IP/country/city, CPU/RAM/GPU/screen |
| `…\Quantum Gravity Absolute\Debugging\Logs.txt`, `Logs_F.txt`, `Logs_Firefox.txt`, `Logs_Header.txt` (win11); the same four names under `…\Umpire Lantern Absolute\Debugging\` (win10) | Dropped | MD5 `4b857eaccd6061981d9183cd6912b1ea` (`Logs.txt`), `a446cc19d21cbcbec4bddd96fa53ccaa` (`Logs_F.txt`), `408ae473df9231494a072a83d2efa1b4` (`Logs_Firefox.txt`) | Application progress log, including `[Chrome] - Force closing browser before extraction` and `[Chrome] - Successfully received V20 key` |
| `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\Umpire Lantern Absolute\Cookies\Cookies_Chrome_Default.txt` | Dropped | MD5 `a09fc5d8ffd93ce8c2eb2c81962a17da` | Listed in the win10 file entries only; the file was not recovered, so its content is not described |
| `C:\Users\Admin\AppData\Local\Temp\HeadlessChrome1704240815296\` (win11) / `…\HeadlessChrome3740240819828\` (win10) | Dropped | — | Chrome profile directory created by the `--headless` launch; the numeric part differs per run |
| `C:\Users\Admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Night Sterling.lnk` | Dropped | MD5 `33e0a214678c2f7d3af4455a1eaf1ec1` | Application shortcut; embedded target `C:\Users\w10analysis\AppData\Local\Programs\Night Sterling\Night-Sterling.exe`, a build-machine user name |
| `C:\Program Files\Google\Chrome\Application\chrome.exe` | Pre-existing | — | Legitimate browser started by the payload with `--headless`; ships with Chrome |
| `C:\Program Files\Google\Chrome\Application\140.0.7339.81\elevation_service.exe` | Pre-existing | — | Chrome's own elevation service, present in the win11 process list during the extraction window; the report does not state which process started it |

Nothing was downloaded to disk and written during either run: no second-stage binary, archive or script appears in the file lists. No exfiltration bundle (a single archive of the collected data) was observed.

### Registry

The report records registry access only as `Key opened` and `Key value queried`. It contains no `Key value set` event, so no registry persistence was observed.

| Key | Value | Purpose |
|---|---|---|
| `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Hostname` | not recorded | Queried by `Night Sterling\Night-Sterling.exe`; consistent with the `PC Name: UNSUOWXK` field in the written profile |
| `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Domain` | not recorded | Queried by the same process; domain-membership check |
| `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\NLS\Language` | not recorded | Opened by `Night-Sterling.exe` and by `is-*.tmp\Night-Sterling.tmp`; CPython reads locale data at start-up |
| `\REGISTRY\MACHINE\HARDWARE\DESCRIPTION\System\BIOS`, `…\SystemProductName`, `…\SystemManufacturer` | not recorded | Attributed by the report to `chrome.exe`, not to the sample |
| `\REGISTRY\MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0`, `…\VendorIdentifier` | not recorded | Attributed to `chrome.exe` (win10 run only) |

No Run or RunOnce value, no service key, and no scheduled-task key appears in the report. One key is named by the package itself rather than by a runtime event: the uninstall log in the supplied tree records `Software\Microsoft\Windows\CurrentVersion\Uninstall\{F77A5A14-6205-4059-9DF8-6BA5110A9380}_is1`, which is the entry Inno writes when `CreateUninstallRegKey` is enabled. The application identifier in that key name matches the `{F77A5A14-6205-4059-9DF8-6BA5110A9380}` value recorded for the installed package. The write of that key is not among the report's registry events, so it is listed as a package-recorded key path and not as an observed write.

### Mutexes

None observed. The strings `mutex`, `named object`, `named pipe`, `Session\`, `Global\` and `\BaseNamedObjects` do not occur anywhere in the 44-page report, and the report exposes no kernel-object events. A single-instance mutex can therefore be neither confirmed nor denied from this evidence.

### Command lines

Verbatim from the report's process tables; win11 entries first, then the win10 entries that differ.

```text
"C:\Users\Admin\AppData\Local\Temp\Night-Sterling.exe"
"C:\Users\Admin\AppData\Local\Temp\is-3LI0R55ZS4.tmp\Night-Sterling.tmp" /SL5="$600E4,28030703,1207808,C:\Users\Admin\AppData\Local\Temp\Night-Sterling.exe"
"C:\Users\Admin\AppData\Local\Programs\Night Sterling\Night-Sterling.exe"
"C:\Program Files\Google\Chrome\Application\chrome.exe" --headless --no-first-run --no-default-browser-check --disable-extensions --disable-popup-blocking --mute-audio
"C:\Program Files\Google\Chrome\Application\140.0.7339.81\elevation_service.exe"
"C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s NgcSvc"

"C:\Users\Admin\AppData\Local\Temp\is-0A9VFYL7UT.tmp\Night-Sterling.tmp" /SL5="$E020E,28030703,1207808,C:\Users\Admin\AppData\Local\Temp\Night-Sterling.exe"
C:\Windows\system32\cmd.exe /c "ver"
```

The `--headless` line is the only child process started with arguments that are not Chrome's own internal flags. `cmd.exe /c "ver"` appears in the win10 process list only. The remaining Chrome command lines in the report (`--type=renderer`, `--type=gpu-process`, `--type=utility`, crashpad handler) are Chrome's own children of that launch and are not attributed to the sample.

### Network

| Indicator | Role |
|---|---|
| `lightwain.com` | Host contacted by the installed process after the browser-extraction log entries; four TLS sessions in each run |
| `188.114.96.1:443` | Destination for all four win11 sessions (Cloudflare-assigned address) |
| `104.21.93.180:443` | Destination for all four win10 sessions |
| `188.114.97.1`, `172.67.213.178` | Second A record returned for `lightwain.com` in the respective run; never dialled |
| `ifconfig.co` (172.67.168.106:443, 104.21.54.91) | Public-address echo service queried once per run before the C2 sessions |
| JA3 `7291ea5e449f2c7b17582541703e549d` | Identical on all four sessions in both runs, with no GREASE values |
| `8.8.8.8:53`, `224.0.0.251:5353` | Lab infrastructure (resolver, mDNS) — not an indicator |
| `www.google.com`, `clientservices.googleapis.com`, `android.clients.google.com`, `mtalk.google.com`, `c.pki.goog`, `self.events.data.microsoft.com`, `ctldl.windowsupdate.com`, `ocsp.digicert.com`, `oneocsp.microsoft.com`, `dns.msftncsi.com` | Browser and operating-system traffic from the sandbox image — not indicators |

No URL path, user agent or HTTP request is recorded anywhere in the report, and no plaintext request exists in the captures: every session to the C2 host is TLS.

### Packet correlation

| Frames | Endpoint | Bytes | Step |
|---|---|---|---|
| win11 6, 7 | `8.8.8.8:53` | query/response, answers `172.67.168.106, 104.21.54.91` | `ifconfig.co` lookup |
| win11 13 | `172.67.168.106:443` | client hello, SNI `ifconfig.co` | address-echo session |
| win11 35, 36 | `8.8.8.8:53` | query/response, answers `188.114.96.1, 188.114.97.1` | `lightwain.com` lookup |
| win11 47, 48 | `188.114.96.1:443` | streams 1 and 2; 3,426 B and 3,456 B sent, 5,129 B and 4,984 B received | first C2 pair at 125.36 s |
| win11 438, 463 | `188.114.96.1:443` | streams 8 and 9; 5,815 B and 2,112 B sent, 5,011 B and 4,979 B received | second C2 pair at 163.79 s and 164.33 s |
| win10 985, 986 | `8.8.8.8:53` | `ifconfig.co` answers `172.67.168.106, 104.21.54.91` | same lookup, win10 |
| win10 1013, 1014 | `8.8.8.8:53` | `lightwain.com` answers `104.21.93.180, 172.67.213.178` | same C2 lookup, win10 |
| win10 1023, 1026, 1413, 1438 | `104.21.93.180:443` | streams 18, 19, 25, 26; 3,531 / 1,891 / 6,261 / 2,112 B sent, ≈4,990 B received each | C2 sessions, pairs at 114.9 s and 150.7–151.2 s |

<figure class="art-fig"><div class="fig-head"><div class="fig-title">DNS for the address-echo query</div><div class="fig-sub">win10 capture, frames 979-994</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_night-sterling/dns-ifconfig-frames-979-994.png" alt="Wireshark packet list highlighting frames 985 and 986, a DNS query for ifconfig.co and its response carrying two A records" width="1503" height="466" loading="lazy" /></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">TLS sessions to the C2 host</div><div class="fig-sub">win10 capture, frames 1018-1033</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_night-sterling/tls-lightwain-frames-1018-1033.png" alt="Wireshark packet list showing frames 1023 and 1026 as TLSv1 Client Hello packets to 104.21.93.180 with server name lightwain.com" width="1469" height="347" loading="lazy" /></div></figure>

Both captures carry an embedded key-log block: five TLS 1.3 secret lines in the win11 file and twelve `CLIENT_RANDOM` lines in the win10 file. None of those client randoms matches the client random of the `lightwain.com` sessions or of the `ifconfig.co` session, which were read from the client hellos. The sample's own sessions are therefore not decryptable from the material supplied with the captures; the readable traffic belongs to Chrome and to Google and Microsoft services.

### Cross-run consistency

Identical across both runs: the SHA-256 of the installed bootstrap, of the Inno temp copy (`3d3ddd62…`) and of `bes50nOIMUd`; the root folder name `Banana Birthday Basketball`; the file name `bes50nOIMUd`; the log sentences; the C2 host, port and JA3; the pattern of four sessions in two pairs roughly 36 s apart.

Different between runs: the `is-*.tmp` directory names, the generated file names (`shgksjjr`/`sxhwsurt`/`fgzydmp` versus `shgrdbz`/`sxagaingrt`/`fgzmusxzs`), the two-word subfolder names (`Luggage Folder basketballs`/`Quantum Gravity Absolute` versus `Harbor Sunset basketballs`/`Umpire Lantern Absolute`), the resolved A record for `lightwain.com`, the `HeadlessChrome<number>` profile directory, and one extra collected file in the win10 run (`Cookies_Chrome_Default.txt`). The first `/SL5=` field differs (`$600E4` win11, `$E020E` win10) because it encodes the offset of the embedded stream in the copy that was run.

### Other indicators

- Application identifier `{F77A5A14-6205-4059-9DF8-6BA5110A9380}` recorded for the installed package.
- Archive marker `MEI\x014\x013\x012\x013\x016` and the entry name `dxpjYdgRVu` inside the bootstrap.
- Container marker `PY000000` and the module name `pyarmor_runtime_000000`.
- File extension `.gui` used for the thirteen record stores under `_internal`.
- Folder-name pattern `Banana Birthday Basketball` with two-word subfolders.
- Uninstall registry key `Software\Microsoft\Windows\CurrentVersion\Uninstall\{F77A5A14-6205-4059-9DF8-6BA5110A9380}_is1`, present as the single type-134 record in `unins000.dat`; no registry event for this key appears in either run.
- `_internal` subdirectories with random names, all recorded by the uninstall log: `kxGsflfjHTY`, `ZjfdHROKpms`, `lYYIjaDAdAX`, `NeSwfjQy`, `whVXSWVwGP`. The thirteen `.gui` stores sit inside them, nested as `kxGsflfjHTY\yCmsQCDy\{DyLvTNzdRUgw|havURFHHYVc|uTxNnNpZvPO|XzdkESBNLEKR|zhaedlvOQA}\<name>.gui`, with `sjemory.gui` in the `uTxNnNpZvPO` group.
- Packaging-environment strings in the same file: machine `DESKTOP-EMBRA04`, user `w10analysis`. Both runs installed under `C:\Users\Admin`, so these describe the host the supplied tree was installed on, not the sandbox and not attacker infrastructure.

## Execution flow

### 1. Delivery

Observed (report process tables, both runs). The file that was executed is `C:\Users\Admin\AppData\Local\Temp\Night-Sterling.exe`, run with no arguments. It is an Inno Setup 7.0.0.3 stub; the string `Inno Setup Setup Data (7.0.0.3)` is present in the file. Network activity: not established for this step; the report attributes no traffic to this process.

### 2. Self-relaunch with the setup-stream argument

Observed (report process tables). The stub creates `C:\Users\Admin\AppData\Local\Temp\is-3LI0R55ZS4.tmp\Night-Sterling.tmp` (win11) or `…\is-0A9VFYL7UT.tmp\Night-Sterling.tmp` (win10), SHA-256 `3d3ddd62a6de05caf1f72c1726bab555b949eb83c7ce507c1c346c528068914a`, and starts it with `/SL5="$600E4,28030703,1207808,C:\Users\Admin\AppData\Local\Temp\Night-Sterling.exe"`. The report presents the parent→child relation as `WriteProcessMemory`. Network activity: none attributed.

### 3. Install and start of the application

Observed (file events, process tables). The relauncher writes `C:\Users\Admin\AppData\Local\Programs\Night Sterling\`, containing the 728,625-byte `Night-Sterling.exe`, `unins000.exe`, `unins000.dat`, and `_internal` with 2,152 files, plus the Start Menu shortcut `Night Sterling.lnk`. It then starts `"C:\Users\Admin\AppData\Local\Programs\Night Sterling\Night-Sterling.exe"` with no arguments. Network activity: none attributed to the installer.

### 4. Bootstrap archive layout

Read from the code (`Night Sterling\Night-Sterling.exe`). The bootstrap is a PE32+ PyInstaller loader. The archive cookie sits at file offset 728,537; `pkgLength` is 236,081, the table of contents starts at offset 235,209 and is 784 bytes long, the version field is 314, and the recorded Python library name is `python314.dll`. The archive holds 17 entries: 5 `m`, 10 `s`, 1 `o`, 1 `z`. The application script entry is `dxpjYdgRVu`, stored compressed at absolute offset `0x0007F0A2`, 207,377 bytes compressed and 429,124 bytes uncompressed. Runtime hooks present: `pyi_rth_cryptography_openssl`, `pyi_rth_pywintypes`, `pyi_rth_pythoncom`, `pyi_rth__tkinter`, `pyi_rth_multiprocessing`, `pyi_rth_pkgutil`, `pyi_rth_inspect`, `pyi_rth_setuptools`. The archive declares `pyi-contents-directory _internal`, so this is an onedir bundle: the extension modules and DLLs are already on disk in `_internal` and the script records are read from the appended archive in memory, which is why no `_MEI` temporary directory appears anywhere in the captured file and process events (the string `_MEI` occurs zero times in the extracted event tables of the report). The bootloader does contain the `_MEI%08x` temp-directory code at VA `0x14000a4f0`, reached only in the onefile branch. At runtime this step is visible only as the process and the `_internal` tree; the individual archive reads were not traced. Network activity: none attributed.

### 5. Entry script initialisation

Read from the code (`dxpjYdgRVu`, disassembled statically). The module imports `builtins` as `QmzqexxUlY` at source line 278, then obtains `builtins.chr` into `GR022r1KDYbq` at line 348 and `builtins.exec` into `dumxupjvH` at line 410. Both names are produced by stripping letters out of a random-looking seed (`'cslhlijkrta'` with seven single-character `replace` calls leaves `chr`; `'evodaxnezc'` leaves `exec`). Of the 93 code objects in the module, 89 contain only numeric literals, arithmetic and comparisons, and calls to `random.randint`. The four with observable effects are the module body, `CG24eBTshDqX` (line 1019, PKCS7 unpad), `RFZgLD` (line 1191, cipher construction with a `backend` keyword, `decryptor()`, `update()`, `finalize()`, then the unpad) and `HQbCzqwhzPVS` (line 806, nested decoded layers). The terminal layer, reached by peeling one base64 hop and XORing with `0xBD`, is a `__pyarmor__` call whose argument begins `PY000000` and carries a 29,822-byte encrypted body. Network activity: not established — no process-level network attribution exists for the first seconds of the installed process.

### 6. Host profiling

Observed (dropped files, registry events, capture). `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\Quantum Gravity Absolute\UserInformation.txt` is written with `Timezone: (UTC+00:00) Dublin, Edinburgh, Lisbon, London`, `Time: Sat Oct 17 06:01:58 2026`, `Language OS: en-US`, `Username: Admin`, `PC Name: UNSUOWXK`, `OS: Microsoft Windows 11 Pro`, `HWID: 11111111-1111-1111-1111-111111111111`, `IP: 85.203.46.110`, `Country: United Kingdom (GB)`, `Region: England`, `City: London`, then CPU, core count, RAM, GPU and screen lines. A second, base64-wrapped variant (`shgksjjr`, 249 bytes of decoded text) holds 13 fields. The two registry queries the report attributes to this process are `…\Tcpip\Parameters\Hostname` and `…\Tcpip\Parameters\Domain`. Network activity: yes — the `ifconfig.co` lookup and session fall in this window (win11 frames 6, 7, 13).

### 7. Browser extraction

Observed (process table, dropped logs). The payload starts `"C:\Program Files\Google\Chrome\Application\chrome.exe" --headless --no-first-run --no-default-browser-check --disable-extensions --disable-popup-blocking --mute-audio`, which creates `C:\Users\Admin\AppData\Local\Temp\HeadlessChrome1704240815296`. `Logs.txt` records, in order: `[Chrome] - Force closing browser before extraction`, `Browser: chrome | WM Close`, `[Chrome | Default] No Google account found - skipping full purge`, `Start: chrome`, `[Chrome] - Successfully received V20 key`, `[Edge] - Skipped (too few cookies)`, `Browser: Firefox | Profiles: Default, Profile 1`. `Logs_Firefox.txt` records `No logins.json or key4.db | Firefox - Default` and `The cookie does not exist | Firefox - Profile 1`. Chrome's `elevation_service.exe` appears in the win11 process list during this window; the report does not state which process started it. A `Token: SeDebugPrivilege` entry is recorded for the run. The functions that perform this step are inside the PyArmor container and were not read. Network activity: none attributed to the sample in this window; the C2 sessions follow it.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Application window: update prompt</div><div class="fig-sub">Interface shown by the installed application during the run</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_night-sterling/app-window-update-prompt.png" alt="Small application window with an update message and a button" width="431" height="312" loading="lazy" /></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Application window: error message</div><div class="fig-sub">Second window state recorded in the same run</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_night-sterling/app-window-error.png" alt="Small application window showing an error message" width="390" height="222" loading="lazy" /></div></figure>

### 8. Upload sessions

Observed (both captures). After the extraction log entries, the guest opens four TLS sessions to the resolved `lightwain.com` address: two at 125.36 s (win11 frames 47, 48) and two at 163.79 s and 164.33 s (frames 438, 463). Bytes sent by the guest: 3,426, 3,456, 5,815 and 2,112. Bytes received: 5,129, 4,984, 5,011 and 4,979. All four carry JA3 `7291ea5e449f2c7b17582541703e549d`. The second A record returned by DNS was not dialled in either run. No further traffic to this host occurs before the capture ends (428 s win10, 445 s win11). Network activity: this step is the network activity. The request and response contents were not obtained; see *Packet correlation* for why.

### 9. Teardown

Observed (file lists, registry list). No registry write, no scheduled task, no service, and no self-copy outside the install tree is recorded. The uninstaller `unins000.exe` is present from the install step, and no execution of it is recorded. Whether the process exited on its own or was stopped by the analysis timeout is not stated in the report. Network activity: none after the four sessions.

### Sandbox tags and heuristics reviewed

The report's Malicious Activity Summary contains 22 items. Each is listed below with the process the report names for it, or with the note that it names none. `Suspicious use of WriteProcessMemory` is broken out because most of its rows are Chrome-to-Chrome.

| Signature, as worded in the report | Process named | Assessment |
|---|---|---|
| `Reads user/profile data of web browsers` | none; the row carries only the tags `spyware`, `stealer` | Kept on the strength of the dropped `Logs.txt` and `Logs_Firefox.txt` sentences, which name Chrome, Edge and Firefox profiles. The signature row itself has no path. |
| `Unsecured Credentials: Credentials In Files` | none; tags `credential_access`, `stealer` | Same basis: the written profile and log files are the evidence, not the row. |
| `Accesses cryptocurrency files/wallets, possible credential harvesting` | none | No wallet file, wallet directory or browser-extension path appears in the file events, and no readable code names one. Recorded as an unattributed heuristic and not carried into the indicators. |
| `Loads dropped DLL` | installed `Night-Sterling.exe` (56 rows), `chrome.exe` (1 row) | Consistent with a PyInstaller onedir package importing its own extension modules from `_internal`. The loaded modules are the interpreter's, not an injected library. |
| `Executes dropped EXE` | `is-3LI0R55ZS4.tmp\Night-Sterling.tmp`, installed `Night-Sterling.exe` | Accurate: the Inno self-copy and the installed bootstrap. |
| `Checks installed software on the system` | none | The registry section lists no uninstall or product key. Not established. |
| `Enumerates physical storage devices` | none | The signature appears with its tag line and no rows. Not established. |
| `Looks up external IP address via web service` | none; indicator cell `ifconfig.co` | Supported by the DNS exchanges and the TLS session to `172.67.168.106`, independent of the row. |
| `System Time Discovery` | `chrome.exe` | Browser side effect. The sample's own time reading is evidenced by the `Time:` line in `UserInformation.txt`. |
| `System Location Discovery: System Language Discovery` | installed process and installer processes | `Control\NLS\Language` is read during CPython start-up; treated as a runtime effect. |
| `Reads the TCP/IP host and domain name from the registry` | installed `Night-Sterling.exe` | Kept as sample behaviour. |
| `Checks processor information in registry` | `chrome.exe`, win10 run only | Browser side effect; the signature is absent from the win11 section entirely. |
| `Enumerates system info in registry` | `chrome.exe` | Browser side effect (`System\BIOS`, `SystemProductName`, `SystemManufacturer`). |
| `Executes a command shell one-liner` | `C:\Windows\system32\cmd.exe`, win10 only | The row names the process but not the parent, and `cmd.exe /c "ver"` is absent from the win11 process table. Not treated as payload behaviour. |
| `Suspicious use of WriteProcessMemory` | PIDs 4960→4260→2156→1704, then the remaining rows are `chrome.exe`→`chrome.exe` | The non-Chrome edges are the Inno self-relaunch and the installer starting the installed executable. No write into an unrelated third-party process appears. |
| `Suspicious behavior: EnumeratesProcesses` | `Night-Sterling.tmp` (2 rows), installed `Night-Sterling.exe` (16 rows), `chrome.exe` (2 rows) | Kept: 16 rows against the installed process, matching the browser-close entries in `Logs.txt`. |
| `Suspicious behavior: NtCreateUserProcessBlockNonMicrosoftBinary` | `chrome.exe` only | Sandbox image policy; not sample behaviour. |
| `Suspicious use of AdjustPrivilegeToken` | `Token: SeDebugPrivilege` for the installed process (1 row); `SeShutdownPrivilege` and `SeCreatePagefilePrivilege` for `chrome.exe` (32 rows) | Only the `SeDebugPrivilege` row is attributed to the sample; it is consistent with the force-close log line. |
| `Suspicious use of FindShellTrayWindow` | `is-3LI0R55ZS4.tmp\Night-Sterling.tmp`, `chrome.exe` | Typical of an installer window and of Chrome's own tray access; no injection is implied. |
| `Detects Pyinstaller` | none; tag `pyinstaller` | Packaging descriptor, confirmed by the archive layout. |
| `Inno Setup is an open-source installation builder for Windows applications.` | none; tag `installer` | Packaging descriptor, confirmed by the stub. |
| `Unsigned PE` | static section only, absent from both behavioural sections | The certificate table of all three binaries is empty, so the statement is correct; it is a static observation from the report's `static1` part. |

Two further artifacts of the report itself: the footer of every page carries the run label `behavioral1`, including the Windows 11 pages whose section is titled `Analysis: behavioral2`, and one Chrome command line contains the analyst-defanged string `hxxps://clients2[.]google[.]com/cr/report`, which belongs to Chrome's crash-reporter arguments. The report's network tables list only dialled destinations; the CRL, OCSP, telemetry and update traffic present in the captures is image noise and is excluded from the indicators.

The sandbox MITRE matrix (V16) maps 12 techniques across four tactics: Execution, Credential Access, Discovery and Collection. It maps no Command-and-Control and no Exfiltration technique, although both captures contain four sessions to `lightwain.com`, and it maps no T1055 although the `WriteProcessMemory` rows are present. Persistence and Privilege Escalation are empty, which agrees with the absence of any registry write in the report. The mappings added in the MITRE section below are marked as the analyst's own.

## Reverse engineering notes

All analysis below was performed on files on disk. Nothing was executed. The method for each item is stated where it is not the default of static inspection: PE parsing, CArchive extraction, `marshal` loading plus `dis` disassembly of the entry script, and text inspection of the `.gui` stores.

The three binaries and the log are the analyst-side copies under
`/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/`:

| File | Absolute path |
|---|---|
| Submitted installer | `/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling_programs/Night-Sterling.exe` |
| Installed bootstrap | `/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling/Night Sterling/Night-Sterling.exe` |
| Uninstaller | `/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling/Night Sterling/unins000.exe` |
| Uninstall log | `/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling/Night Sterling/unins000.dat` |
| Payload tree | `/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling/Night Sterling/_internal/` |
| Behavioural evidence | `/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknowmFamily!exe_night_sterling_output/` — `triage.pdf`, `triage_win10.pcapng`, `triage_win11.pcapng` |
| Dropped artefacts (recovered copies) | `/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling/` — `UserInformation.txt`, `Logs.txt`, `Logs_F.txt`, `Logs_Firefox.txt`, `bes50nOIMUd`, `shgksjjr`, `fgzydmp`, `sxhwsurt.zip`, `Night Sterling.lnk` |

### Night-Sterling.exe (installer, f7fb94fa…)

#### Scope and method

Static analysis only. The file was never executed, and nothing extracted from it was executed. Methods used: manual PE/COFF header, section, data-directory, import, export, resource and version-resource parsing from the file bytes; entropy computation per 4 MiB window; `strings`-equivalent byte scans over the mapped image; Ghidra 12.1.2 headless (`analyzeHeadless /tmp/nswork/gh/proj_inst inst -process Night-Sterling.exe -noanalysis -postScript DumpAll.java`) producing a full function inventory (2,581 functions, 2,428 with recoverable bodies) with per-function disassembly, caller and callee lists, and the referenced strings. No emulator run, no dynamic tracing, no upload to any external service.

#### Stub facts (computed from the file)

| Field | Value |
|---|---|
| Size | 29,409,892 bytes |
| Machine | `IMAGE_FILE_MACHINE_I386` (PE32), 11 sections |
| Entry point | RVA `0xb1e7c` → VA `0x4b1e7c`, inside `.itext` (`0x4b1000`–`0x4b29ff`) |
| Linker | 2.25; Ghidra language `x86:LE:32:default`, `compiler=borland:pascal` |
| Header timestamp | `0x6a799c96` = 2026-08-10 09:40:38 UTC (link time, not necessarily build time of the package) |
| Characteristics | `0x0102` = `EXECUTABLE_IMAGE` + `NET_RUN_FROM_SWAP` |
| DllCharacteristics | `0x8140` = `DYNAMIC_BASE` + `NX_COMPAT` + `FORCE_INTEGRITY` + `NO_ISOLATION` + `TERMINAL_SERVER_AWARE` |
| Subsystem | 2 (`IMAGE_SUBSYSTEM_WINDOWS_GUI`); `SizeOfStackReserve` 0x100000 |
| Image base | `0x400000`; size of image 1,208,320; headers 1,024 bytes; file alignment 0x200, section alignment 0x1000 |
| Checksum | stored `0x00000000` (computed `0x01c18009`) |
| Certificate table | empty → no Authenticode signature |
| Debug / Load Config | absent |
| Sections | `.text` 717,548 B vsize (entropy 6.39), `.itext` 6,352, `.data` 16,192, `.bss` 29,716 (raw 0), `.idata` 4,200, `.didata` 420, `.edata` 113, `.tls` 24 (raw 0), `.rdata` 93, `.reloc` 72,028, `.rsrc` 387,128 |
| TLS directory | RVA `0xc4000`, size 0x18: `StartAddressOfRawData` 0x4c3000, `EndAddressOfRawData` 0x4c3018, `AddressOfIndex` 0x4b3c14, `AddressOfCallBacks` 0x4c4010. The array at `0x4c4010` begins with a null pointer, so the image registers no TLS callbacks. |
| Overlay | sections end at file offset `0x126e00` (1,207,808); the remaining 28,202,084 bytes are appended data with entropy 7.99–8.00 bits/byte in every 4 MiB window |
| Exports | directory name `SetupLdr.e32`, 2 entries: `dbkFCallWrapperAddr` (ordinal 1, RVA `0xc4648`), `__dbk_fcall_wrapper` (ordinal 2, RVA `0x12a6c`) — Delphi debug-hook thunks, no functional export |
| Imports | 5 DLLs: `kernel32` (105 functions), `user32` (16), `oleaut32` (15), `advapi32` (13), `comctl32` (1: `InitCommonControls`). Delay: `kernel32!GetLogicalProcessorInformation`, `kernel32!GetNativeSystemInfo`, `user32!MessageBoxA` |
| Registry imports | `RegOpenKeyExW`, `RegQueryValueExW`, `RegCloseKey` only — no value-setting or key-creating import exists in the image |
| Network imports | none. No `winhttp`, `wininet`, `ws2_32`, `wsock32`, `crypt32` in the import or delay-import tables |
| Token/privilege imports | `OpenProcessToken`, `OpenThreadToken`, `GetTokenInformation`, `AdjustTokenPrivileges`, `LookupPrivilegeValueW`, `AllocateAndInitializeSid`, `EqualSid`, `FreeSid`, `ConvertSidToStringSidW`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `InitializeSecurityDescriptor`, `SetSecurityDescriptorDacl` |
| Resources | 25 entries: `RT_GROUP_CURSOR` MAINICON, 7 `RT_ICON` (largest 270,376 B), `RT_MANIFEST` 1,960 B, `RT_RCDATA` `DVCLAL` (16 B), `PACKAGEINFO` (960 B), id `11111` (64 B), 12 `RT_STRING` blocks, `RT_VERSION` 1,412 B |
| Manifest | `assemblyIdentity name="JR.Inno.Setup" processorArchitecture="x86"`, `requestedExecutionLevel level="asInvoker"`, `dpiAware true`, seven `knownDLL` redirects (`comctl32`, `mpr`, `netapi32`, `netutils`, `textshaping`, `version`, `winhttp`) |
| Version resource | `Comments` = "This installation was built with Inno Setup."; `CompanyName` = "A-SOFTWARE Sp. z o.o."; `FileDescription` = "Night Sterling"; `ProductName` = "Night Sterling"; `FileVersion` 1.2.3.1; `ProductVersion` 1.2.3; `LegalCopyright` = "2026 A-SOFTWARE Sp. z o.o.. All rights reserved."; `OriginalFileName` empty |
| Inno markers | `Inno Setup Setup Data (7.0.0.3)` at file offsets `0xb4d10` (in `.data`) and `0x1abb6ef` (in the overlay); `Inno Setup Messages (6.5.0) (u)` at `0xb4d50`; the literal `SetupLdr` at 8 offsets |
| `PACKAGEINFO` units | `SetupLdr`, `Winapi.CommCtrl`, `System.Types`, `SysInit`, `Winapi.ActiveX`, `Winapi.Windows`, `Winapi.PsAPI`, `Winapi.SHFolder`, `Winapi.ImageHlp`, `System.RTLConsts`, `System.Hash`, `PBKDF2`, `ChaCha20`, `ISHA256`, `Shared.EncryptionFunc`, `Shared.Struct`, `Shared.Ver…` |

`PACKAGEINFO` unit names such as `PBKDF2`, `ChaCha20`, `ISHA256` and `Shared.EncryptionFunc` are the names of Inno's own compiled units, and the RTTI strings `TSetupHeader`, `AppMutex`, `SetupMutex`, `TSetupEncryptionKey`, `TSetupEncryptionNonce` are field names of Inno's script data structures. They are recorded here because they read like indicators and are not: none of them corresponds to a created mutex, a registry value, or an encryption operation performed by this stub.

The version resource number (1.2.3.1) and the setup-data marker (7.0.0.3) are different values and both are kept as recorded; no reference copy of Inno Setup 7.0.0.3 was compared byte for byte, so no claim of "unmodified upstream stub" is made.

`PACKAGEINFO` unit names such as `PBKDF2`, `ChaCha20`, `ISHA256` and `Shared.EncryptionFunc` are the names of Inno's own compiled units, and the RTTI strings `TSetupHeader`, `AppMutex`, `SetupMutex`, `TSetupEncryptionKey`, `TSetupEncryptionNonce` are field names of Inno's script data structures. They are recorded here because they read like indicators and are not: none of them corresponds to a created mutex, a registry value, or an encryption operation performed by this stub.

The version resource number (1.2.3.1) and the setup-data marker (7.0.0.3) are different values and both are kept as recorded; no reference copy of Inno Setup 7.0.0.3 was compared byte for byte, so no claim of "unmodified upstream stub" is made.

#### Entry points examined

| Kind | Result |
|---|---|
| AddressOfEntryPoint | RVA `0xb1e7c` = VA `0x4b1e7c`, Ghidra symbol `entry`, 12 callees, in `.itext` (Delphi initialized-code segment). Documented below. |
| TLS callbacks | Directory present at RVA `0xc4000`, size 0x18: `StartAddressOfRawData` 0x4c3000, `EndAddressOfRawData` 0x4c3018, `AddressOfIndex` 0x4b3c14, `AddressOfCallBacks` 0x4c4010. The pointer array at `0x4c4010` begins with a null entry, so the image registers **no TLS callbacks**. The directory only carries the `.tls` data-block and index fields. |
| Exports | `dbkFCallWrapperAddr` and `__dbk_fcall_wrapper` — Delphi debugger call-wrapper thunks emitted by the compiler for every Debug-unit image. `__dbk_fcall_wrapper` at RVA `0x12a6c` was read: it validates `dbkFCallWrapperAddr` and dispatches through it; it is reachable only when a debugger has written that global. Not part of the install path. |
| Static constructors / import initialisation | Delphi puts unit initialisation in `.itext`, reached from `entry` through `SysInit` and the `Initialization` table walk; no separate CRT `.initterm` style table exists in this image. The unit-init functions themselves were not individually transcribed (see Not analysed). |
| `WinMain` / GUI entry | Not present as a named symbol; `entry` calls the `SetupLdr` main body directly and never calls `RegisterClass`/`CreateWindow` from the reachable chain except through the loaded setup engine. |

#### Loader chain, per function

Ghidra 12.1.2 headless produced 2,581 functions, 2,428 with recoverable bodies; 195 are reachable from `entry` within eight hops. Addresses are virtual addresses in the image; Ghidra assigned no meaningful names beyond `entry`, so the assigned column states the role given in this analysis and chronological actions are listed in disassembly order within each body.

Addresses are virtual addresses in the image. Ghidra assigned no meaningful names beyond `entry`; the "assigned" column is the role given in this analysis. Chronological actions are in disassembly order within each body.

| Address | Ghidra name | Assigned name | Callers / callees | Chronological actions (APIs, arguments, constants, strings, conditions) |
|---|---|---|---|---|
| `0x4b1e7c` | `entry` | `SetupLdr_main` | 0 / 12 | 1. `0x40e6a4` environment probe. 2. `0x4aaa74` make `.text` writable. 3. `0x4a3998` path+command line. 4. `0x4aa428` validate the `/SL5=` argument. 5. `0x4a3998` again for the module path. 6. `0x4a5240`, `0x4a3560` setup state. 7. `LoadLibraryExW` on the extracted engine path; on failure the branch reaches the message `LoadLibraryEx failed`. 8. `0x422520`, `0x407570` object release helpers. 9. `0x4aab48` resource reader. 10. `FreeLibrary`. Condition: the whole body is guarded by the RTL exception frame installed at entry. |
| `0x40e6a4` | `FUN_0040e6a4` | `rtl_environment_probe` | 1 / 4 | `GetModuleHandleW` for the image, then `0x40e0f4`, `0x40e178`, `0x4078d8`. Return value is used only as a boolean by `entry`. |
| `0x40e0f4` | `FUN_0040e0f4` | `wine_presence_check` | 1 / 2 | 1. `GetModuleHandleW("ntdll.dll")`. 2. `GetProcAddress(handle, "wine_get_version")`. 3. Result tested; non-null means the image is running on a compatibility layer. This is the only environment-identity check in the reachable chain that is not a version query. Whether the code is upstream Delphi RTL or was added by the packer's author is not established from the file alone. |
| `0x40e178` | `FUN_0040e178` | `rtl_probe_helper` | 1 / 1 | Single call into `0x4078d8`; no API of its own. |
| `0x4aaa74` | `FUN_004aaa74` | `make_text_writable` | 1 / 4 | 1. `GetSystemInfo` for allocation granularity. 2. `VirtualQuery` over the code range. 3. `VirtualProtect` to `PAGE_EXECUTE_READWRITE`, then `0x4aaa5c` wrapper, then a second `VirtualProtect` restoring the original. Purpose: the RTL patching `.text` for relocation and method patching. |
| `0x4a3998` | `FUN_004a3998` | `module_path_and_commandline` | 2 / 6 | 1. `GetModuleFileNameW` into a 0x104-byte wide buffer. 2. `GetCommandLineW`. 3. `0x4a3850` string conversion. 4. `0x407ec4`, `0x4082b4` reference-count handling. Provides both the executable path and the raw `/SL5="$600E4,28030703,1207808,…"` style argument to the rest of the stub. |
| `0x4a3934` | `FUN_004a3934` | `commandline_accessor` | 1 / 3 | `GetCommandLineW` then `0x4a3850`, `0x4082b4`. Thin wrapper. |
| `0x4aa428` | `FUN_004aa428` | `sl5_argument_validation` | 1 / 5 | 1. `0x4a3934` to fetch the command line. 2. `0x4a9f14` to split parameters. 3. Repeated `0x41b884` / `0x4082b4` string comparison passes over the `/SL5=` fields (offset, two sizes, path). The branch taken when a field does not match was not resolved. |
| `0x4aab48` | `FUN_004aab48` | `resource_reader` | 1 / 5 | `FindResourceW` → `SizeofResource` → `LoadResource` → `LockResource`, each wrapped by `0x4aa97c` error handling; failure of any step returns nil to `entry`. Supplies the embedded data block from `.rsrc`. |
| `0x4a7fb0` | `FUN_004a7fb0` | `lzma_decode` | 1 / 2 | Body carries the messages `lzma1smalldecompressor: %s` and `lzma1smalldecompressor: Compressed data is corrupted (%d)`, matching the `Compression.LZMA1SmallDecompressor` unit named in `PACKAGEINFO`. Condition: a corrupt block raises rather than returning a short read. Used to inflate the overlay blocks that make up the file list and program payload. |
| `0x4b1228` | `FUN_004b1228` | `os_version_determination` | 0 / 18 | 255 lines. 1. `GetVersionExW`. 2. `GetNativeSystemInfo`. 3. `RegOpenKeyExW` on `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`. 4. Repeated `RegQueryValueExW` for `CurrentVersion`, `CurrentMajorVersionNumber`, `CurrentMinorVersionNumber`, `CurrentBuild`, `CurrentBuildNumber`. 5. `RegCloseKey`. 6. `GetSystemMetrics`. 7. `VerSetConditionMask` + `VerifyVersionInfoW` through `0x42608c` and `0x405684`. Registry use is read-only. |
| `0x405684`, `0x42608c` | `FUN_00405684`, `FUN_0042608c` | `version_compare_pair` | 1 / 3 each | `VerSetConditionMask` then `VerifyVersionInfoW`; the mask operand is built from the comparison type constant. |
| `0x4a952c` | `FUN_004a952c` | `private_temp_dir_create` | 1 / 23 | 192 lines. 1. Build a path under `%TEMP%\` — the names observed in the two runs were `is-3LI0R55ZS4.tmp` (win11) and `is-0A9VFYL7UT.tmp` (win10). 2. `GetDriveTypeW`. 3. `CreateDirectoryW` (unsecured). 4. `0x4a3f5c` to get the token SID text. 5. Compose an SDDL string that includes the ACE `(A;OICI;FA;;;SY)` and the user SID. 6. `ConvertStringSecurityDescriptorToSecurityDescriptorW`. 7. Second `CreateDirectoryW` with that security descriptor. 8. `LocalFree`. |
| `0x4a3f5c` | `FUN_004a3f5c` | `token_sid_text` | 1 / 12 | `GetCurrentProcess` → `OpenProcessToken` → `GetTokenInformation` twice (token user, then length probe) → `ConvertSidToStringSidW` → `LocalFree` → `CloseHandle`. |
| `0x4a3d0c` | `FUN_004a3d0c` | `reg_value_reader` | 1 / 8 | `RegQueryValueExW` twice, with `0x408ae8` converting the returned type and `0x422514` releasing the buffer. Carries no key name of its own; the key comes from the caller. |
| `0x4a52e8`, `0x4a53ec`, `0x4a5404` | `FUN_004a52e8` etc. | `file_write_primitives` | 0 / 2, 0 / 2, 0 / 3 | `CreateFileW`; `SetEndOfFile`; `WriteFile` followed by `0x4a520c` (`GetLastError`) and `0x4a5150`, which formats `File I/O error %d`. |
| `0x4a3aa0` | `FUN_004a3aa0` | `dir_create` | 1 / 5 | `CreateDirectoryW` behind the path splitters `0x4a3720` and `0x4a346c`. |
| `0x4a9d84` | `FUN_004a9d84` | `delete_with_retry` | 0 / 4 | Loop of `DeleteFileW`, `GetLastError`, `Sleep`. Observed effect in the runs is removal of the stub's own temporary copy. |
| `0x4aa830` | `FUN_004aa830` | `launch_child_and_wait` | 0 / 11 | 1. `0x408c4c` and `0x4aa18c` to build the command line. 2. `CreateProcessW`. 3. `0x4aa25c` handle check. 4. `MsgWaitForMultipleObjects` so the wizard stays responsive. 5. `GetExitCodeProcess`. 6. `CloseHandle`. This is the routine that started `"C:\Users\Admin\AppData\Local\Programs\Night Sterling\Night-Sterling.exe"`. |
| `0x4a9ce8` | `FUN_004a9ce8` | `shutdown_request` | 0 / 6 | `OpenProcessToken` → `LookupPrivilegeValueW(NULL, "SeShutdownPrivilege")` → `AdjustTokenPrivileges` → `ExitWindowsEx`. Not exercised in either run; part of Inno's restart-needed handling. |
| `0x407d84` | `FUN_00407d84` | `worker_thread_start` | 1 / 3 | `CreateThread` between `0x4053b8` and `0x4053d4`, the critical-section enter/leave pair. |
| `0x40c800` | `FUN_0040c800` | `delayload_helper` | 1 / 8 | `GetModuleFileNameW`, `LoadLibraryExW`, `GetProcAddress` path used by the delay-import helpers. |
| `0x40c0d4`, `0x4a3f24` | `FUN_0040c0d4`, `FUN_004a3f24` | `reg_open_read_pair` | 1 / 12, 1 / 2 | The only other functions reaching `RegOpenKeyExW` / `RegQueryValueExW` besides `0x4b1228`. |
| `0x422520`, `0x407570` | `FUN_00422520`, `FUN_00407570` | `rtl_release_helpers` | 21 / 3, 87 / 2 | Generic interface/finalization helpers used throughout the RTL; included because `entry` calls them, not because they are sample logic. |

#### What the stub does and does not do

1. The stub is the Inno Setup loader (`SetupLdr`), not the setup engine. It locates the appended data, validates the `/SL5=` relay argument, creates a private `is-*.tmp` directory with an explicit SACL/DACL, copies the engine out, loads it with `LoadLibraryExW`, and waits for it. The file-copy, registry-write and shortcut-creation logic is in the engine and its data, both inside the overlay.
2. The stub cannot write the registry or open a socket: the import table contains no `RegSetValueExW`, `RegCreateKeyExW`, `RegDeleteKey*` and no networking DLL. The registry observations recorded for the installer processes in the report (`CurrentVersion` values, `Control\NLS\Language`) are consistent with `0x4b1228` and with CPython start-up respectively.
3. The `SeShutdownPrivilege`/`ExitWindowsEx` pair at `0x4a9ce8` and the `CreateThread` at `0x407d84` are stock Inno capabilities. Neither was exercised in either run, so neither is reported as behaviour.
4. The Wine check at `0x40e0f4` is the only environment-identity test found in the reachable chain. It is present in Delphi RTL builds of other installers too; no sandbox-evasion response (sleep, exit, decoy) was observed following it, so it is recorded as a probe without an established consequence.
5. The name `Night Sterling`, the publisher string `A-SOFTWARE Sp. z o.o.` and the version 1.2.3.1 exist only in the version resource and the file description; the install directory name and the shortcut name seen at runtime come from the overlay's `[Setup]`/`[Dirs]` data, which was not decompressed.

#### Strings absent from the mapped image

Scanned over the first 1,207,808 bytes (the mapped image), in ASCII and UTF-16: `CreateMutex`, `OpenMutex`, `RegSetValueEx`, `RegCreateKeyEx`, `Software\Microsoft\Windows\CurrentVersion\Run`, `Setup.e32`, `lightwain`, `Banana`, `_MEI` do not occur. The only UTF-16 occurrences of `Night` and `Sterling` are the version-resource fields above. Absence here says nothing about the overlay, which is compressed.

#### Not analysed, with reasons

| Item | Reason |
|---|---|
| The 28,202,084-byte overlay | The LZMA block boundaries were located (`Inno Setup Setup Data (7.0.0.3)` marker at `0x1abb6ef`) but the setup data was not decompressed, so the `[Setup]`, `[Files]`, `[Run]`, `[Dirs]`, `[Tasks]` and `[Code]` sections of the script are unavailable. Decompression would also have been the only static route to the embedded `Setup.e32` binary. |
| ~2,380 remaining functions | The Delphi RTL/VCL units named in `PACKAGEINFO` and the Inno wizard/message code, unreachable from `entry` in the dump's call graph. The chain above already accounts for every file, process, privilege and read-only registry API imported by the stub, so those units were not transcribed individually. |
| `__dbk_fcall_wrapper` (RVA `0x12a6c`) | Read only to confirm it is the Delphi debug thunk; it depends on a global written by an attached debugger, which is outside the analysed scenario. |
| `.rsrc` icon and string blobs | Not decoded; no functional content identified beyond the resource directory listing above. |
| Runtime confirmation | Nothing in this file was observed executing. The correspondence to the runs rests on the process and file events in the report (paths, command lines, parent/child edges), not on tracing inside the binary. |

### unins000.exe (uninstaller, 4e8b13e1…)

The uninstaller was parsed for PE facts and left unexecuted; neither run started it. It is the second Inno binary in the tree and it is not the same unit set as the loader stub: `Night-Sterling.exe` exports `SetupLdr.e32` while `unins000.exe` exports `Setup.e32`, the full setup binary that Inno copies next to the application.

| Fact | `unins000.exe` | Comparison with the loader stub |
|---|---|---|
| Size | 4,766,450 bytes | stub 29,409,892 bytes |
| SHA-256 | `4e8b13e13feda6dba44863c438ffb08f6bb86a9e4b1b1fe5c0144a22d920d306` | different file, `f7fb94fa…` |
| MD5 | `eb911dd470985b31347f6ad1ade4501f` | — |
| Machine / format | IMAGE_FILE_MACHINE_I386, PE32 | same |
| Entry point | RVA `0x3b4910` | stub `0xb1e7c` |
| Linker / timestamp | 2.25 / `0x6a799c99` (2026-08-10 09:40:41 UTC) | stub `0x6a799c96`, three seconds earlier |
| Characteristics | `0x0102`, `DllCharacteristics 0x8140` | identical flags |
| Sections | 11 (`.text` `.itext` `.data` `.bss` `.idata` `.didata` `.edata` `.tls` `.rdata` `.reloc` `.rsrc`) | same Delphi layout |
| Imports | 17 DLLs: `kernel32` 167, `user32` 202, `gdi32` 103, `comctl32` 37, `advapi32` 31, `oleaut32` 20, `winhttp` 19, `ole32` 16, `shell32` 7, `mpr` 5, `winspool.drv` 5, `comdlg32` 2, `version` 3, `msvcrt` 2, `ntdll` 2, `shlwapi` 1 | stub imports 5 DLLs only |
| Exported name | `Setup.e32`, ordinals `dbkFCallWrapperAddr`, `__dbk_fcall_wrapper` | stub `SetupLdr.e32` |
| TLS directory | present, `dir_rva 0x3d5000`, size 24, callback array at RVA `0x3d5010`, **0 callbacks** | stub likewise has a null-first array |
| Overlay | 25,330 trailing bytes after `0x485800` | stub carries a 28,202,084-byte overlay |
| Certificate table | empty | stub likewise empty |

The two capability differences matter for detection. `advapi32` in the uninstaller includes `RegSetValueExW`, `RegCreateKeyExW`, `RegDeleteKeyW`, `RegDeleteKeyExW`, `RegDeleteValueW`, `RegSaveKeyW`, `RegRestoreKeyW`, `RegLoadKeyW`, `RegUnLoadKeyW` and `RegReplaceKeyW`, whereas the loader stub imports only `RegOpenKeyExW`, `RegQueryValueExW` and `RegCloseKey` — read-only. And the uninstaller imports the complete WinHTTP request path: `WinHttpOpen`, `WinHttpConnect`, `WinHttpOpenRequest`, `WinHttpAddRequestHeaders`, `WinHttpSendRequest`, `WinHttpReceiveResponse`, `WinHttpReadData`, `WinHttpWriteData`, plus `WinHttpGetIEProxyConfigForCurrentUser`, `WinHttpGetProxyForUrl`, `WinHttpSetCredentials` and `WinHttpQueryAuthSchemes`. The loader stub imports no networking DLL at all.

No runtime event in either capture shows `unins000.exe` starting, and no registry write or WinHTTP call by any process is recorded. So the imports describe what that binary is able to do, not what it did: uninstall-time registry removal is the expected use of those entry points in an Inno product, and the WinHTTP imports belong to Inno's download-and-run and proxy support units. Both are listed here because a hunt that finds `unins000.exe` with `Setup.e32` exported alongside a `Night Sterling` folder is finding this package, and because a rule keyed on the stub's read-only registry imports would not match the uninstaller.


#### Scope and method

Static analysis only; the uninstaller was never executed and neither run in the behavioural report started it. Methods: manual PE parsing, `strings`-equivalent scans, Ghidra 12.1.2 headless (`analyzeHeadless /tmp/nswork/gh/proj_unin unin1 -process unins000.exe -noanalysis -postScript DumpAll.java`, 11,276 functions reported, 10,589 with recoverable bodies, ~11.9 MB of disassembly), and a format-level parse of `unins000.dat` performed in Python with CRC validation of every block.

This binary is the most capable of the three and the least observed: it is the full Inno setup binary (export name `Setup.e32`) rather than the loader stub, and it carries the registry-write and HTTP client code that the delivered stub does not import.

Section contents, as computed: `.text` 3,835,876 B (entropy 6.46), `.itext` 43,308 — the entry point sits at VA `0x7b4910` inside the `.itext` range `0x7aa000`–`0x7b20ff` — `.data` 47,072, `.bss` 45,932 (raw 0), `.idata` 17,028, `.didata` 3,892, `.edata` 110, `.tls` 92 (raw 0), `.rdata` 93, `.reloc` 313,580, `.rsrc` 477,100. The resource directory holds 70 entries, including seven `RT_ICON` images whose largest is 270,376 B and version blocks at `6/4066`–`6/4084`. Stored checksum 0x00000000; no debug directory, no load-config, no Rich header. `ntdll` contributes `_allshl` and `_aullshr` only.

#### Entry points examined

| Kind | Result |
|---|---|
| `AddressOfEntryPoint` | `0x7b4910`, Ghidra symbol `entry`, 3 callees — documented below. |
| TLS callbacks | None (null-first callback array). |
| Exports | `dbkFCallWrapperAddr` and `__dbk_fcall_wrapper`: the Delphi Debug-unit thunks, present in every image built with debugging info enabled. Not part of the uninstall path. |
| Static constructors | Delphi unit initialisation is reached from `entry` through `00412b98` (RTL module-handle setup) and the initialization/finalization tables; the individual unit-init routines were not transcribed. |
| `WinMain` | Not present as a symbol; `entry` calls the application body `0079fca4` directly. |

#### Per-function record of the recovered chain

| Address | Ghidra name | Assigned name | Callers / callees | Chronological actions |
|---|---|---|---|---|
| `0x7b4910` | `entry` | `Uninstall_main_entry` | 0 / 3 | 1. `0x412b98(&DAT_0079fec8)` — RTL/module-handle setup, sets `DAT_007c463c = GetModuleHandleW(0)`. 2. `0x79fca4` — the application body. 3. `0x40a4fc` — finalisation, marked `WARNING: Subroutine does not return` (`ExitProcess`). |
| `0x412b98` | `FUN_00412b98` | `rtl_module_setup` | — / 4 | `GetModuleHandleW(NULL)`, then `0x41266c`, `0x40a21c`, `0x4125e8` — Delphi start-up, no sample logic. |
| `0x79fca4` | `FUN_0079fca4` | `uninstall_body` | 1 (`entry`) / 14 | 1. `0x792064` (which reaches `DeleteFileW`) — removes the `is-*.tmp`/relay artifacts left by the loader. 2. `0x60f4dc` — foreground-window handling (`GetForegroundWindow`, `SetForegroundWindow`, `SetWindowLongW(-0x14, …)`, `SetWindowTextW`). 3. `SetErrorMode(1)` — `SEM_FAILCRITICALERRORS`, suppressing the system error dialog. 4. `0x60d4f0`, `0x60d414` (`SendMessageW`), `0x60cf28` (`SetWindowTextW` twice, second call with a null pointer) — wizard form text. 5. `0x4cf0a4`. 6. `ShowWindow`. 7. `0x79fa58` — the step machine. 8. `0x60d668` → session/registry probe. 9. `0x78eff8` → the file and shortcut removal walk. 10. `0x791b00`. 11. `0x79f9e8` — `GetModuleHandleW("user32.dll")` then `0x4177a4`; purpose not resolved. 12. `0x40a4fc` on the exit path. |
| `0x792064` | `FUN_00792064` | `startup_selfcopy_cleanup` | — / 8 | `DeleteFileW(lpFileName)` plus `0x4ba7d4`/`0x4ba790` and `0x780eb4`; the deletion of relay artifacts before the wizard appears. |
| `0x60d668` | `FUN_0060d668` | `session_probe_caller` | — / 7 | Dispatches to `0x60e54c`, itself calling `GetCurrentProcessId`, `ProcessIdToSessionId`, `GetSystemMetrics`, `0x517494`, `0x51780c` and `0x516614`. |
| `0x516614` | `FUN_00516614` | `reg_open_key_wrapper` | (via `0x60e54c`) | `RegOpenKeyExW(hKey, lpSubKey, ulOptions, REGSAM, phkResult)` three times on separate paths, wrapped by `0x5160d0`, `0x5163d4`, `0x516348`, `0x5163b0`. The key names are supplied by callers; no literal key string is inside this function. |
| `0x79fa58` | `FUN_0079fa58` | `step_machine` | — / 13 | `0x622054`, `0x622018`, `0x623878`, `0x623814`, `0x79ec88`, `0x6a4aa8`, `0x79f458`, then `0x40a4fc`. The uninstall step sequence; the individual step handlers are data-driven from `unins000.dat`. |
| `0x79f458` | `FUN_0079f458` | `step_handler_group` | — / 14 | `CloseHandle`, `0x4175d4`, `0x6a3db0`, `0x62310c`, `0x789398`, `0x79b530`, `0x60f4dc`, `0x60d3d8` — window and handle bookkeeping around the progress form. |
| `0x78eff8` | `FUN_0078eff8` | `removal_walk` | — / 14 | `0x6a2c08`, `0x61f198`, `0x78d9f4`, `0x7942e0`, `0x61e648`, `0x61f294`, `0x61e78c`, `0x7815f0`, `0x78c9e4`, `0x623814`, `0x794540` through `0x78d868`. |
| `0x78d868` | `FUN_0078d868` | `shortcut_removal` | — / 5 | Delegates to `0x7832f8` and `0x783718`. |
| `0x7832f8` | `FUN_007832f8` | `shellexecute_and_wait` | — / 14 | `ShellExecuteExW(&local_50)` → `MsgWaitForMultipleObjects` → `GetLastError` → `CloseHandle(local_50.hProcess)`. The documented way Inno raises a UI-less elevation or opens a path; the verb and target come from the caller. |
| `0x73c680` → `0x73c340` → `0x73c198` | `FUN_0073c680` etc. | `exec_from_script` | — / 4, — / 14, — / 4 | `0x73c198` is the thin wrapper: `CreateProcessW(appName, cmdLine, …)` then `GetLastError`. `0x73c340` adds `CloseHandle` and the wait helpers; `0x73c680` supplies the parameters. This is the compiled form of the script `Exec` identifier that appears in `unins000.dat`. |
| `0x4284cc` | `FUN_004284cc` | `delete_file_or_dir` | — / 6 | `GetFileAttributesW` → `DeleteFileW` → on failure `RemoveDirectoryW`, `GetLastError`, `SetLastError`. Used by the removal walk for logged entries. |
| `0x6a487c` | `FUN_0x6a487c` | `shutdown_request` | NOT reachable by direct edges | `LookupPrivilegeValueW`, `AdjustTokenPrivileges`, `ExitWindowsEx` — identical in role to `0x4a9ce8` in the delivered stub, present but not connected to `entry` in the recovered graph. |

Reachability caveat: the graph above follows only the direct call edges Ghidra recovered without analysis. 1,507 of 10,589 dumped functions are reachable from `entry` that way. Delphi dispatches most object methods through the VMT and most script operations through the log data, so a function marked "not reachable" here is **not proven dead**; it means no direct edge exists in the recovered graph. The registry-write wrappers fall in that category.

#### Capability inventory: which imports actually have call sites

Derived from the reverse call graph over all 10,589 dumped functions, not only the reachable subset.

| Import wrapper | Direct callers | Representative callers |
|---|---|---|
| `RegSetValueExW` (`0x417564`) | 11 | `0x5176f8`, `0x73e9a4`, `0x743214`, `0x743290`, `0x745874` |
| `RegQueryValueExW` (`0x417544`) | 13 | `0x430cd4`, `0x516d9c`, `0x51776c`, `0x609fa0`, `0x624150` |
| `RegOpenKeyExW` (`0x417534`) | 6 | `0x430cd4`, `0x516614`, `0x51781c`, `0x609fa0`, `0x6243dc` |
| `RegDeleteKeyW` / `RegDeleteKeyExW` (`0x417504` / `0x4174fc`) | 1 each | both from `0x5167fc` |
| `RegDeleteValueW` (`0x41750c`) | 5 | `0x5169cc`, `0x73e9a4`, `0x74b2d8`, `0x7993cc`, `0x79a88c` |
| `RegCreateKeyExW` (`0x4174d4`) | 2 | `0x5163ec`, `0x624394` |
| `RegSaveKeyW` / `RegRestoreKeyW` / `RegLoadKeyW` / `RegUnLoadKeyW` / `RegReplaceKeyW` | 1 each | `0x517b20`, `0x5178f0`, `0x517a7c` |
| `WinHttpOpen` (`0x684b40`) | 2 | `0x687c98`, `0x68ad78` |
| `WinHttpConnect` + `WinHttpOpenRequest` | 1 | `0x689300` |
| `WinHttpSetOption` | 6 | `0x687ddc`, `0x689ccc`, `0x689f94`, `0x68a120`, `0x68a1bc` |
| `WinHttpSetCredentials` | 1 | `0x689f94` |
| `WinHttpGetIEProxyConfigForCurrentUser` | 1 | `0x68ae68` |
| `WinHttpSendRequest`, `WinHttpReceiveResponse`, `WinHttpReadData`, `WinHttpWriteData` | 0 recovered | present as import thunks only |
| `CreateProcessW` (`0x4175fc`) | 2 | `0x73c198`, `0x79c5e4` |
| `ShellExecuteW` / `ShellExecuteExW` | 1 / 2 | `0x620d38`; `0x7832f8`, `0x79a074` |
| `SHChangeNotify` | 3 | `0x73e9a4`, `0x74f9d0`, `0x79acfc` |
| `DeleteFileW` | 7 | `0x4284cc`, `0x6a4918`, `0x73dc84`, `0x746244`, `0x7898f8` |

Read together: the write-capable registry wrappers are used by a compact cluster around `0x5163xx`–`0x517bxx`, which is Inno's own registry-uninstall unit; the WinHTTP cluster around `0x684bxx`–`0x68aexx` is Inno's download/proxy support unit, and the four data-transfer entry points have no recovered call site, consistent with the unit being linked but its transfer path not entered by any statically recovered caller. No event in either run shows `unins000.exe` executing, so none of this is behaviour.

#### Not analysed, with reasons

| Item | Reason |
|---|---|
| 9,082 functions not reachable from `entry` through recovered direct edges | Delphi method dispatch through VMT entries and the log-driven step machine are not resolved by a no-analysis import; enumerating them would describe the Inno unit library rather than this package. |
| The WinHTTP unit `0x684bxx`–`0x68aexx` | Recorded only to the level of which entry points have call sites; the transfer functions have no recovered caller, and no runtime evidence exists for any of it. |
| The registry unit `0x5163xx`–`0x517bxx` | Same reason; the key names are parameters, not literals, so no key string can be attributed. |
| Record type `17` | Nine UTF-16 units that do not decode to text; no Inno log field of that shape was identified, so it is reported as opaque. |
| Sizes and timestamps of the logged files | The log stores names, not sizes or dates; the values are not recoverable from this file. |
| The 25,330-byte overlay | Not parsed; too small to hold the setup data and no marker was located in it. |

### The uninstall log `unins000.dat` and the packaged inventory

The 554,263-byte data file beside the uninstaller is Inno's uninstall log, and it parses without decryption. Its structure was recovered from the file and validated rather than assumed: a 0x1c0-byte header, then 135 blocks, each a 12-byte header `<u32 size> <i32 -(size+1)> <u32 crc32>` followed by `size` payload bytes; every block's CRC32 and negated length were validated against the payload rather than assumed; the reassembled 552,195-byte stream carries a 0xf14-byte header and 2,357 records of `<0xff> <u16 type> <u32 value> <u32 count>` followed by `0xfe`-length-prefixed strings, UTF-16 for negative lengths.

| Record type | Count | Meaning |
|---|---|---|
| `130` | 2,157 | file entry |
| `129` | 198 | directory entry |
| `134` | 1 | registry entry, value `2147483649`: `Software\Microsoft\Windows\CurrentVersion\Uninstall\{F77A5A14-6205-4059-9DF8-6BA5110A9380}_is1` — the uninstall-registration key of this package. The `{F77A5A14-…}` half matches the application identifier the behavioural report records for the installed package, so the installer does maintain a `CurrentVersion\Uninstall` entry; neither run contains a `Key value set` event for it. |
| `17` | 1 | nine undecoded UTF-16 units; reported as opaque |

**Provenance.** The header strings are `DESKTOP-EMBRA04` (offset `0x0c`), `w10analysis` (`0x2d`), `C:\Users\w10analysis\AppData\Local\Programs\Night Sterling` (`0x48`, repeated at `0x901`), the Start Menu path under the same user (`0x97a`), `Night Sterling` (`0xa31`) and `english` (`0xa52`). Both runs installed to `C:\Users\Admin\AppData\Local\Programs\Night Sterling\`. Because Inno writes this log during installation, the tree supplied with the case is the product of an install performed as `w10analysis` on a host the same file names `DESKTOP-EMBRA04`, not a copy of the sandbox install directory. The Start Menu shortcut's embedded target carries the same user name, which corroborates it. The file inventory below therefore describes the package; the machine and user names describe the packaging environment and are not attributed to the sandbox hosts.

**Header identifier table.** Offsets `0xe1`–`0xf14` hold the compiled script's name pool: `ANYMETHOD`, `BOOLEAN`, `TWIZARDFORM`, `TUNINSTALLPROGRESSFORM`, `TMSGBOXTYPE`, `TEXECWAIT`, `MAIN`, `INITIALIZESETUP`, `EXPANDCONSTANT`, `DIREXISTS`, `MSGBOX`, `FILEEXISTS`, `EXEC`, `SLEEP`, `DELTREE`, `WIZARDFORM`, `UNINSTALLPROGRESSFORM`, plus Inno's own message fragment `AdditionalIcons`, `Additional shortcuts:`, `CreateDesktopIcon`, `Create a &desktop shortcut`, `CreateQuickLaunchIcon`, `NameAndVersion`, `%1 version %2`. Two strings in the same region use the application's own name: `Night Sterling is already installed. Do you want to reinstall it? This will remove the existing installation.` and `Failed to run the uninstaller. Please remove the existing installation manually and try again.`, with `\unins000.exe` and `/SILENT /SUPPRESSMSGBOXES /NORESTART` adjacent. With `EXEC`, `SLEEP`, `MSGBOX` and `DIREXISTS` in the identifier pool, this is the script pattern that detects a previous installation, offers to remove it silently through its own uninstaller, waits, and reports failure if the removal does not complete — and it shows the script hard-codes the product name instead of using Inno's `[app]` constant.

**Extension histogram of the 2,157 file records.** `.pyc` 1,039, no extension 622, `.msg` 145, `.pyd` 124, `.enc` 82, `.tcl` 69, `.dll` 13, `.gui` 13, `.gif` 10, `.txt` 7, `.json` 6, `.png` 5, `.tm` 5, `.ttf` 2, `.ico` 2, `.eps` 2, `.lnk` 2, `.pif` 2, `.exe` 1, `.pem` 1.

**63 second-level directories under `_internal`,** which fixes the dependency set without opening a single container: `Crypto`, `Cryptodome`, `PIL`, `cryptography`, `cryptography-50.0.1.dist-info`, `customtkinter`, `darkdetect`, `requests`, `urllib3`, `idna`, `certifi`, `charset_normalizer`, `defusedxml`, `pyasn1`, `cffi`, `pycparser`, `psutil`, `pyzipper`, `sqlite3`, `win32`, `win32com`, `pywin`, `pythonwin`, `pywin32_system32`, `ordlookup`, `asyncio`, `multiprocessing`, `tkinter`, `setuptools`, `unittest`, `xml`, `xmlrpc`, `tomllib`, `logging`, `email`, `html`, `http`, `urllib`, `zipfile`, `re`, `json`, `pathlib`, `packaging`, `encodings`, `_pyrepl`, `pydoc_data`, `compression`, `_tcl_data`, `_tk_data`, `tcl8`, and the randomly named `kxGsflfjHTY`, `ZjfdHROKpms`, `lYYIjaDAdAX`, `NeSwfjQy`, `whVXSWVwGP`, `pyarmor_runtime_000000`.

All thirteen `.gui` stores are named by the log, which confirms the count found on disk and gives their layout: `mOqwXkwMkS.gui` and `ZjfdHROKpms\vXlaxxBYR.gui` at the top level, `kxGsflfjHTY\AssXZfHWkIEz.gui`, and ten nested as `kxGsflfjHTY\yCmsQCDy\{DyLvTNzdRUgw|havURFHHYVc|uTxNnNpZvPO|XzdkESBNLEKR|zhaedlvOQA}\<name>.gui`, including `sjemory.gui` in the `uTxNnNpZvPO` group. `ZjfdHROKpms\WzqAScCTyGE\` holds six `.txt` files with eight-character random names, `lYYIjaDAdAX\` holds five `.png` files and one `.ico`, `NeSwfjQy\` holds one extension-less file `bJuCdSdmy`, and `whVXSWVwGP\bes50nOIMUd` is the key store that the collected copy duplicates.

**Thirteen DLLs, matching the `.dll` count exactly:** `python314.dll`, `python3.dll`, `libcrypto-3.dll`, `libssl-3.dll`, `libffi-8.dll`, `sqlite3.dll`, `tcl86t.dll`, `tk86t.dll`, `zlib1.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`, `pywin32_system32\pythoncom314.dll`, `pywin32_system32\pywintypes314.dll`.

**Extension modules that carry weight in the analysis:** `win32\win32crypt.pyd` (pywin32's DPAPI wrapper), `win32\win32api.pyd`, `win32\win32gui.pyd`, `win32\win32event.pyd`, `win32\win32trace.pyd`, `win32\_win32sysloader.pyd`, `pythonwin\win32ui.pyd`, `_tkinter.pyd`, `_cffi_backend.cp314-win_amd64.pyd`, `psutil\_psutil_windows.pyd` (process enumeration), `_sqlite3.pyd` with `sqlite3.dll` (the engine behind Chrome's `Login Data` and `Cookies`), `_wmi.pyd`, `_ssl.pyd` with `libssl-3.dll`/`libcrypto-3.dll` (the TLS stack whose client hello produced the recorded JA3), `_socket.pyd`, `pyzipper` (AES-encrypted ZIP writer), `customtkinter` with `darkdetect`, the Tk/Tcl data trees and two `.ttf` files (the widget toolkit of the windows shown during the run), and `certifi\cacert.pem` behind `requests`/`urllib3`. A mypyc-compiled module `ada92cb5d92a588d1b93__mypyc.cp314-win_amd64.pyd` is listed; hash-prefixed names are what mypyc emits and the adjacent `charset_normalizer` directory indicates its owner.

What the log does not do: it stores names only, so no size, hash or timestamp is recoverable from it; and it lists module *paths*, not code. The application logic remains inside the PyArmor container and the `.gui` stores, both still encrypted. Two names the log records were never produced in either run — the Desktop shortcut and two `Night Sterling.pif` entries — and the reason is not established.

### Night Sterling\Night-Sterling.exe (installed bootstrap, 43aa142b…)

The analysed file is
`/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling/Night Sterling/Night-Sterling.exe`
together with the directory it loads,
`/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling/Night Sterling/_internal/`.
Two binaries in the case carry the same file name `Night-Sterling.exe`; this subsection covers the
728,625-byte installed PE32+ image, and the 29,409,892-byte installer is covered above.

#### Method for the installed binary

Nothing in this subsection was executed: no binary, script, module or extracted file was run, imported or
evaluated. Each layer was removed with file-format readers and offline arithmetic.

| Tool | Use |
|---|---|
| `pefile` (Python) | headers, sections, data directories, import tables, version info |
| Ghidra 12.1.2 headless, `x86:LE:64:default` | disassembly and decompilation of the bootstrap |
| `DumpAll.java` (Ghidra post-script) | program facts, memory blocks, imports, function index with caller/callee counts, per-function pseudocode |
| custom Python 3.14 (`/snap/gnome-core26/40/usr/bin/python3.14 -I -S`) | `marshal.loads` and `dis.dis` on CPython 3.14 code objects, PyInstaller CArchive parser, base64/XOR layer peeler |
| `zlib`, `base64`, `struct`, `hashlib` | archive decompression, record parsing, digests |
| `cryptography` (Python 3.12, analyst-side only) | AES-CBC/GCM and PBKDF2 attempts against the `.gui` stores |
| `tshark`, `capinfos` | packet evidence |
| `yara` 4.5.0 | rule testing |
| `strings`, `grep -a`, `objdump` | marker and plaintext searches |

The sample's own text was treated as data throughout. The `eval` primitive found in the entry script is
described under the payload; it was resolved by constant folding in the analyst's own code and the
sample's `eval` was never called.

#### Bootstrap PE facts (computed from the file)

| Field | Value |
|---|---|
| Size | 728,625 bytes |
| SHA-256 | `43aa142b43f47b1dc50a186dab53e4381aa2f92ae79d914343711caeff0b45c8` |
| MD5 | `d86fdbf45e38c2fdf403ce0e80a242aa` |
| SHA-1 | `e6055ce34b04c10b2a75e860319d2f8f27d86345` |
| Machine / file characteristics | `0x8664` (x86-64), PE32+; `0x22e` = `EXECUTABLE_IMAGE`, `LINE_NUMS_STRIPPED`, `LOCAL_SYMS_STRIPPED`, `LARGE_ADDRESS_AWARE`, `32BIT_MACHINE` |
| Linker | 2.46 |
| Header timestamp | `0x6ad119a1` = 2026-10-15 18:21:21 UTC; the field can be altered, so it is a link-time indicator only |
| Image base / entry point | `0x140000000`, RVA `0x1420` |
| `SizeOfImage` / headers / alignment | `0x81000` / 1,024 bytes / file 512, section 4,096 |
| Subsystem / DllCharacteristics | 2 (Windows GUI) / `0x160` = `HIGH_ENTROPY_VA` + `DYNAMIC_BASE` + `NX_COMPAT` |
| Stack / heap reserve | `0x1e8480` (2,000,000 bytes) / `0x100000` |
| CheckSum | stored `0xbd989`; recomputation with the standard algorithm over `SizeOfImage` gives `0x9454` and over the file bytes `0xd995`, so the stored value matches neither |
| Sections | `.text` 69,632, `.data` 512, `.rdata` 31,232, `.pdata` 3,072, `.xdata` 2,560, `.bss` 12,880 (raw 0), `.idata` 7,680, `.tls` 512, `.rsrc` 375,808, `.reloc` 512 |
| Import directory | RVA `0x21000`, size 7,436; IAT RVA `0x21738`, size 1,528 |
| Resource directory | RVA `0x24000`, size 375,360 |
| Exception directory | RVA `0x1b000`, size 2,592 |
| Base relocation directory | RVA `0x80000`, size 160 |
| TLS directory | RVA `0x19980`, size 40 (`0x28`) |
| Export / debug / load config / delay import / certificate | all zero — the image is unsigned and carries no debug directory |
| Debug directory alternative | the byte sequence `pdb` does not occur anywhere in the file, in either encoding, so no PDB path is recorded |
| Overlay | sections end at file offset `0x78400`; the remaining 236,081 bytes are the appended PyInstaller CArchive |

Importing DLLs (15) by entry count: `KERNEL32` 58, `USER32` 32, `api-ms-win-crt-stdio-l1-1-0` 22,
`api-ms-win-crt-runtime-l1-1-0` 19, `api-ms-win-crt-string-l1-1-0` 18, `api-ms-win-crt-heap-l1-1-0` 5,
`ADVAPI32` 4, `api-ms-win-crt-private-l1-1-0` 4, `api-ms-win-crt-convert-l1-1-0` 3, `GDI32` 3,
`api-ms-win-crt-environment-l1-1-0` 2, `api-ms-win-crt-filesystem-l1-1-0` 2,
`api-ms-win-crt-locale-l1-1-0` 2, `api-ms-win-crt-math-l1-1-0` 1, `COMCTL32` 1. There is no networking
DLL (`ws2_32`, `winhttp`, `wininet`), no cryptographic-primitives DLL (`crypt32`, `bcrypt`, `ncrypt`) and
no registry entry point of any kind: `ADVAPI32` contributes only
`OpenProcessToken`, `GetTokenInformation`, `ConvertSidToStringSidW` and
`ConvertStringSecurityDescriptorToSecurityDescriptorW`. Anything beyond that surface has to come from a
loaded module, which is how the capability table below reads.

Selected `KERNEL32` imports relevant to behaviour: `CreateProcessW`, `TerminateProcess`, `OpenProcess`,
`CreateToolhelp32Snapshot`, `Process32FirstW`/`Process32NextW`, `K32EnumProcessModules`,
`K32GetModuleFileNameExW`, `QueryFullProcessImageNameW`, `CreateSymbolicLinkW`, `SetDllDirectoryW`,
`GetFinalPathNameByHandleW`, `VirtualProtect`, `SetConsoleCtrlHandler`, `ExpandEnvironmentStringsW`,
`GetTempPathW`, `CreateDirectoryW`, `DeleteFileW`, `RemoveDirectoryW`, `FindFirstFileExW`,
`LoadLibraryExW`, `GetProcAddress`, `Sleep`. `USER32`: `RegisterClassW`, `CreateWindowExW`,
`DialogBoxIndirectParamW`, `MessageBoxW`/`MessageBoxA`, `ShutdownBlockReasonCreate`,
`MsgWaitForMultipleObjects`. GDI: `CreateFontIndirectW`, `SelectObject`, `DeleteObject`. `COMCTL32`:
`LoadIconMetric`.

#### Native bootstrap: Ghidra facts and entry points

Ghidra 12.x, x86:LE:64, `compiler=gcc:unknown`, `functionCount=456`, image base `0x140000000`,
entry point at VA `0x140001420` (RVA `0x1420`). Sections: `.text` 0x11000, `.data` 0x200, `.rdata` 0x7a00, `.pdata`
0xc00, `.xdata` 0xa00, `.bss` 0x3250, `.idata` 0x1e00, `.tls` 0x200, `.rsrc` 0x5bc00, `.reloc` 0x200.
The `.rsrc` section holds 375,808 file bytes behind a resource directory of 375,360, containing the version
info, manifest and icons. Sections end at file offset `0x78400` and the 236,081-byte CArchive occupies the
rest of the file, which is the normal PyInstaller onedir layout.

Call-graph reachability from the entry points, taken from the dump's caller/callee records:

| Address | Name in dump | Callers | Notes |
|---|---|---|---|
| `0x140001420` | `entry` | 0 | Two instructions: `call FUN_140001020` then `hlt`. Standard mingw-w64 start. |
| `0x140001440` | `FUN_140001440` | 0 | Also calls `FUN_140001020`; the alternate (SEH-less) start shim. |
| `0x1400100e0` | `tls_callback_0` | 0 (loader) | Calls `FUN_140010d50` only. |
| `0x1400100c0` | `tls_callback_1` | 0 (loader) | Calls `FUN_140010d50` only. |
| `0x140010d50` | `FUN_140010d50` | both TLS callbacks | `InitializeCriticalSection` + `DeleteCriticalSection`; the mingw TLS/dllmain lock helper. No payload logic. |
| `0x140001000` | `FUN_140001000` | 0 | Empty body (`return;`). |
| `0x140001010` | `FUN_140001010` | 0 | `fflush(stdin)`. |
| `0x140001020` | `FUN_140001020` | `entry`, `FUN_140001440`, 2 others | `__scrt_common_main_seh`: `SetUnhandledExceptionFilter`, `_set_invalid_parameter_handler`, `_configthreadlocale`, `_set_app_type`, `_initterm_e`, `_initterm`, `setvbuf`, `_crt_atexit`, then `FUN_140005150`; `_cexit` on the way out. |

223 of the 456 functions are reachable from those roots. The remainder are unreferenced mingw-w64 CRT and
zlib 1.3.2 support routines left in the image by the linker.

#### Native bootstrap: the bootloader chain, per function

Every string quoted below is present in the function body in the dump. The naming column maps each
`FUN_` address to the PyInstaller 6.x bootloader source routine whose diagnostic text it carries; that
mapping is an inference from the strings and the call shape, and is marked as such in the post.

| Address | Lines | Assigned name (stock routine) | Observed actions, in body order |
|---|---|---|---|
| `0x140005150` | 615 | `pyi_main` | `GetModuleFileNameW`; `WideCharToMultiByte`; `OpenProcessToken` + `GetTokenInformation`; option parsing over `__argv` with `strcmp`, `strncmp`, `strtol` (recognising `--onefile`, `--runtime-tmpdir`, `--debug`-style switches and `_PYI_PARENT_PROCESS_LEVEL`); `FUN_14000ad60` (SDDL); `FUN_14000a4f0` (runtime tmpdir); `_getpid`; `FUN_1400082d0` (parent validation); `SetDllDirectoryW`; `LoadLibraryExW`; `FUN_140001ec0` (Python DLL load); `FUN_140002020` (symbol binding); `FUN_140009630`; `FUN_140009130`; `FUN_1400093e0`; `FUN_140001ad0` (archive open); `FUN_140004da0` (extract entry); `FUN_1400085e0`/`FUN_1400082c0`; `PostMessageW`/`GetMessageW` (splash pump); `FUN_14000a8a0` (child spawn); `FUN_1400050c0` (cleanup). Strings include `Could not load PyInstaller's embedded PKG archive from the executable (%s)`, `Could not side-load PyInstaller's PKG archive from external file (%s)`, `Could not create temporary directory!`, `Failed to initialize security descriptor for temporary directory!`, `Failed to load Tcl/Tk shared libraries for splash screen!`, `Failed to start splash screen!`, `Failed to unpack splash screen dependencies from PKG archive!`, `Failed to set _PYI_PARENT_PROCESS_LEVEL environment variable!`, `Failed to convert DLL search path!`, `Extraction path length exceeds maximum path length!`. |
| `0x140001ad0` | 145 | `pyi_arch_open` / TOC load | `_wfopen` on the executable, `fseek` to `EOF-sizeof(cookie)`, `fread` cookie, field extraction, `fseek` to TOC start, `malloc`/`calloc` TOC buffer, `fread` TOC, `ferror`, `fclose`. Strings: `Failed to seek to cookie position!`, `Failed to read cookie!`, `Could not allocate memory for archive structure!`, `Could not allocate buffer for TOC!`, `Could not read full TOC!`, `Error on file.` This is the code path that reads the 17-entry TOC recorded above. |
| `0x1400015c0` | 120 | `pyi_decompress` / zlib inflate | `inflateInit` (version string `1.3.2`), `fread` → inflate loop → `memcpy` → `fwrite`, `ferror` checks. Strings: `Failed to extract %s: inflateInit() failed with return code %d!`, `Failed to extract %s: decompression resulted in return code %d!`. |
| `0x140004da0` | 159 | `pyi_arch_extract` | Builds the destination path with `%s%c%s`, creates parent directories, `fopen`/`fwrite`, sets the executable bit where the TOC flag says so. Strings: `Failed to extract entry: %s.`, `File already exists but should not: %s`, `Failed to create parent directory structure.`, `Extraction path length exceeds maximum path length!`. |
| `0x140001ec0` | 78 | `load_python_dll` | Pre-loads `%ls\ucrtbase.dll`, then `LoadLibraryExW` on `%ls\python314.dll` resolved from the `_internal` path, so a missing UCRT is reported separately. Strings: `Failed to load Python DLL '%ls'.`, `Path of Python DLL (%ls) and its name (%hs) exceed buffer size (%d).`, `Path of ucrtbase.dll (%ls) and its name exceed buffer size (%d).` |
| `0x140002020` | 556 | `import_python_symbols` | One `calloc` for a `DYLIB_PYTHON` structure followed by ~250 `GetProcAddress` calls, each with a failure message. Names requested include `PyConfig_InitIsolatedConfig`, `PyConfig_Read`, `PyConfig_SetString`, `PyConfig_SetBytesString`, `PyConfig_SetWideStringList`, `PyConfig_Clear`, `Py_DecodeLocale`, `Py_PreInitialize`, `Py_InitializeFromConfig`, `Py_RunMain`, `PyErr_Print`, `PyErr_Occurred`, `PyErr_Fetch`, `PyErr_NormalizeException`, `PyErr_Clear`, `Py_SetStandardStreamEncoding`, `PySys_GetObject`, `PyImport_ImportModule`. Strings: `Could not allocate memory for DYLIB_PYTHON structure.`, `Failed to import symbol %hs from Python DLL.` The CPython 3.14 isolated-config initialisation sequence is visible here; no symbol specific to this sample exists. |
| `0x140002e20` | 70 | `load_tcltk_dlls` | `LoadLibrary` of the two Tcl/Tk DLLs extracted from the archive. Strings: `Failed to load Tcl DLL '%ls'.`, `Failed to load Tk DLL '%ls'.`, `Failed to convert path to Tcl DLL to wide-char string.` |
| `0x140002f10` | 368 | `import_tcltk_symbols` | `calloc` of a `DYLIB_TCLTK` structure plus `GetProcAddress` for `Tcl_CreateInterp`, `Tcl_Eval`, `Tcl_Zipfs_Mount` (`TclZipfs_Mount`), `Tcl_CreateThread`, `Tcl_CreateObjCommand`, `Tcl_DoOneEvent`, `Tcl_Alloc`, `Tcl_ConditionWait`/`Notify`/`Finalize`, `Tcl_DeleteInterp`, and the `Tk_*` set. Strings: `Could not allocate memory for DYLIB_TCLTK structure.`, `Failed to import symbol %hs from Tcl DLL.`, `Failed to import symbol %hs from Tk DLL.` |
| `0x140009130` | 122 | `splash_init_resources` | Builds a `//zipfs:/` resource path, `strncpy`/`strncmp` over the archive entries, allocates the script buffers. String: `Could not allocate memory for splash screen resources.` |
| `0x1400093e0` | 93 | `splash_extract_requirement` | Looks a named entry up in the TOC and calls the extractor. Strings prefixed `SPLASH:`: `could not find requirement %s in archive.`, `could not extract requirement %s.`, `failed to create parent directory structure.`, `extraction path length exceeds maximum path length!`, `file already exists but should not: %s`. |
| `0x14000a4f0` | 205 | `create_temp_dir` (onefile path) | `GetTempPathW`, `_wtempnam`, `ExpandEnvironmentStringsW`, `_wfullpath`, `GetDriveTypeW`, `CreateDirectoryW` twice (parent then leaf), `_wputenv_s` for `TMP`/`TEMP`. Formats the directory as `_MEI%08x` from `_getpid`. Strings: `LOADER: failed to expand environment variables in the runtime-tmpdir.`, `LOADER: failed to obtain the absolute path of the runtime-tmpdir.`, `LOADER: runtime-tmpdir points to non-existent drive %ls (type: %d)!`, `LOADER: failed to set the TMP environment variable.`, `length of teporary directory path exceeds maximum path length!` (the typo is in the upstream source). Not exercised in this installation: the onedir marker entry makes the loader keep `_MEIPASS` at the application directory. |
| `0x14000ad60` | 74 | `build_temp_dir_sddl` | `AllocateAndInitializeSid` for `S-1-3-4` (LOGONID), `ConvertStringSecurityDescriptorToSecurityDescriptorW` with `D:(A;;FA;;;%s)` and `D:(A;;FA;;;%s)(A;;FA;;;%s)`. String: `Security descriptor string length exceeds PYI_PATH_MAX!` |
| `0x1400082d0` | 124 | `validate_parent_process` | `CreateToolhelp32Snapshot`, `Process32FirstW`/`Process32NextW` walk, `OpenProcess`, `QueryFullProcessImageNameW`, `_getpid`, depth counter. Strings: `Security validation failure: could not obtain process snapshot!`, `…could not walk the process snapshot!`, `…invalid originating onefile parent process (PID not found)!`, `…(different PID)!`, `…maximum process tree depth exceeded!`, `Security validation failure: failed to obtain executable path for current process!` |
| `0x14000a8a0` | 233 | `spawn_child_process` | `SetConsoleCtrlHandler`, `GetStartupInfoW`, `_get_osfhandle` on std handles, `GetCommandLineW`, `CreateProcessW`, then a message loop on a hidden window class `PyInstallerOnefileHiddenWindow` / title `PyInstaller Onefile Hidden Window`: `RegisterClassW`, `CreateWindowExW`, `ShowWindow`, `PeekMessageW`, `TranslateMessage`, `DispatchMessageW`, `MsgWaitForMultipleObjects`, `WaitForSingleObject`, `GetExitCodeProcess`, `TerminateProcess`, `DestroyWindow`, `QueryPerformanceCounter`. String: `Failed to create child process!` This is the multiprocessing re-exec path; it is absent from the two runs. |
| `0x140009e50` | 79 | `remove_temp_dir` | `FindFirstFileW`/`FindNextFileW` over `%s\*`, skips `.` and `..`, `DeleteFileW`, recursion, `RemoveDirectoryW`. |
| `0x140003c50` | 76 | `show_exception_dialog` | `DialogBoxIndirectParamW`-driven layout with the classes `BUTTON`, `EDIT`, `STATIC`, `CreateFontIndirectW`, `LoadIconMetric`, `SystemParametersInfoW`, `MulDiv`, `SendMessageW`. String: `Failed to execute script '%ls' due to unhandled exception: %ls`. |
| `0x1400040e0` | 68 | `unhandled_exception_filter` | `GetModuleHandleW`, `DestroyIcon`, `DestroyWindow`, `EndDialog`, `MessageBoxW`/`DialogBoxIndirectParamW`. String: `Unhandled exception in script`. |
| `0x140004860` | 89 | ` Logs to stderr/MessageBox` | Prefixes output with `[PYI-%d:ERROR] ` using `_getpid`, appends `%ls: `, calls `FormatMessageW` and `MessageBoxW` with caption `Error`; falls back to `<FormatMessageW failed.>`. |
| `0x140004320`, `0x140004420`, `0x140004520`, `0x1400046c0`, `0x140004730`, `0x140004650` | 24–89 | error sinks | `MessageBoxW`/`vswprintf` wrappers used by the whole loader; each prefixes `_getpid`. `0x140004730` adds `_wcserror`. |
| `0x140006260` | 27 | `open_archive_handle` | `_wfopen` wrapper returning the `FILE*` used by `pyi_arch_open`. |
| `0x1400062f0` | 50 | `create_symlink_or_copy` | `CreateSymbolicLinkW` with a fallback; used when extracting to a filesystem that rejects links. |
| `0x14000b170` | 26 | `resolve_final_path` | `CreateFileW` + `GetFinalPathNameByHandleW`, used to normalise the executable path. |
| `0x1400102e0` | 83 | `protect_image_section` | `VirtualQuery`/`VirtualProtect` over the loaded image, enumerating section flags. Strings: `VirtualProtect failed with code 0x%x`, `VirtualQuery failed for %d bytes at address %p`, `Address %p has no image-section`. |
| `0x14000a0c0` | 45 | `sid_of_current_token` | `OpenProcessToken`, `GetTokenInformation`, `ConvertSidToStringSidW`, `FreeSid` — supplies the `%s` used in the SDDL string. |
| `0x14000a1e0` | 112 | `module_path_match` | `QueryFullProcessImageNameW`-style comparison with `_wcsnicmp`, used by the parent validation. |
| `0x14000b010` | — | utf8↔utf16 | `MultiByteToWideChar` wrapper used at every archive path boundary. |

#### Native bootstrap: what the chain implies

1. The loader contains no code that is not accounted for by PyInstaller 6.x plus its bundled
   zlib 1.3.2 and the mingw-w64 CRT. No export, no TLS callback body, no imported API and no string in
   `.text`/`.rdata` refers to browsers, credential stores, `lightwain.com`, or to any registry key.
2. The import table holds 15 DLLs: `ADVAPI32` (4: `OpenProcessToken`, `GetTokenInformation`,
   `ConvertSidToStringSidW`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`), `COMCTL32`
   (`LoadIconMetric`), `GDI32` (3 font/object calls), `KERNEL32` (58), `USER32` (32), and eight
   `api-ms-win-crt-*` sets. Nothing is imported from `WININET`, `WINHTTP`, `WS2_32`, `CRYPT32`,
   `ADVAPI32` registry functions or `SHELL32`; the registry functions the installer imports
   (`RegOpenKeyExW`, `RegQueryValueExW`, `RegCloseKey`) are absent here. `CreateProcessW` is reached only from
   `spawn_child_process`, which the two runs did not exercise (the report shows one installed process, not
   a parent/child pair of the same image).
3. Because the layout is onedir, `create_temp_dir` and `remove_temp_dir` are dead for this installation;
   that is consistent with the file evidence, where no `_MEI*` directory appears in the temp listings and
   the only temp directories are `is-*.tmp` (Inno) and `HeadlessChrome*` (Chrome).
4. Everything sample-specific begins after `Py_RunMain` is called into `python314.dll`, i.e. in the Python
   layer documented below and inside the PyArmor container.

#### PyInstaller archive layout (verified)

The appended archive was parsed from the embedded cookie.

| Field | Value |
|---|---|
| Cookie magic `MEI\014\013\012\013\016` | file offset 728,537 (0xB1DD9), 88 bytes to end of file |
| `pkgLength` | 236,081 |
| `tocPos` | 235,209 (absolute file offset 727,753) |
| `tocLen` | 784 |
| `version` | 314 |
| Python library name field | `python314.dll` |
| Computed archive start | file offset 492,544 (0x78400) |

Table of contents, 17 entries (`m` = module in PYZ-less form, `s` = script, `o` = contents directory,
`z` = PYZ):

| Type | Name | Absolute offset | Stored length | Uncompressed length | zlib |
|---|---|---|---|---|---|
| m | `struct` | 0x00078400 | 233 | 291 | yes |
| m | `pyimod01_archive` | 0x000784e9 | 2,897 | 5,038 | yes |
| m | `pyimod02_importers` | 0x0007903a | 13,819 | 32,319 | yes |
| m | `pyimod03_ctypes` | 0x0007c635 | 2,877 | 6,619 | yes |
| m | `pyimod04_pywin32` | 0x0007d172 | 939 | 1,689 | yes |
| s | `pyiboot01_bootstrap` | 0x0007d51d | 1,158 | 2,048 | yes |
| s | `pyi_rth_inspect` | 0x0007d9a3 | 1,486 | 2,835 | yes |
| s | `pyi_rth_pkgutil` | 0x0007df71 | 955 | 1,568 | yes |
| s | `pyi_rth__tkinter` | 0x0007e32c | 471 | 834 | yes |
| s | `pyi_rth_multiprocessing` | 0x0007e503 | 1,337 | 2,393 | yes |
| s | `pyi_rth_pywintypes` | 0x0007ea3c | 323 | 527 | yes |
| s | `pyi_rth_pythoncom` | 0x0007eb7f | 327 | 526 | yes |
| s | `pyi_rth_setuptools` | 0x0007ecc6 | 661 | 1,023 | yes |
| s | `pyi_rth_cryptography_openssl` | 0x0007ef5b | 327 | 476 | yes |
| s | **`dxpjYdgRVu`** | 0x0007f0a2 | 207,377 | 429,124 | yes |
| o | `pyi-contents-directory _internal` | 0x000b1ab3 | 0 | 0 | no |
| z | `PYZ.pyz` | 0x000b1ab3 | 22 | 22 | no |

Observations that follow from this table:

1. The archive holds one application script, `dxpjYdgRVu`. Its `co_filename` is `dxpjYdgRVu.py`. No
   `__main__.pyc` exists in `_internal`, and `PYZ.pyz` is a 22-byte stub, so the application logic is not
   distributed as importable modules; it is this single script plus the files under `_internal`.
2. The runtime hooks name the bundled capability set: `pyi_rth_cryptography_openssl` (the
   `cryptography` package), `pyi_rth_pywintypes` and `pyi_rth_pythoncom` (pywin32), `pyi_rth__tkinter`
   (Tkinter GUI), `pyi_rth_multiprocessing`, `pyi_rth_pkgutil`, `pyi_rth_inspect`, `pyi_rth_setuptools`.
3. `pyi-contents-directory _internal` marks the onedir layout, so the bootstrap resolves
   `_MEIPASS` to the `Night Sterling` directory rather than unpacking to a temporary directory.

#### Packaged extension modules: import tables

The log gives names; the capabilities come from the files. Each import table below was computed from the module itself in the supplied `Night Sterling/_internal/` tree. None of these modules was executed and no call into any of them is recorded in the evidence, so every statement here is about what the bundle carries, not about what ran.

| File | Imported DLLs | Entry points of interest |
|---|---|---|
| `win32/win32crypt.pyd` | `CRYPT32.dll` (71), `ADVAPI32.dll` (26), `python314.dll`, `pywintypes314.dll`, `KERNEL32.dll`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`, `api-ms-win-crt-heap/runtime/string` | CRYPT32: `CryptProtectData`, `CryptUnprotectData`, `CryptDecodeObjectEx`, `CryptEncodeObjectEx`, `CryptEncryptMessage`, `CryptDecryptMessage`, `CryptSignMessage`, `CryptVerifyMessageSignature`, `CertOpenSystemStoreW`, `CertEnumSystemStore`, `CryptAcquireCertificatePrivateKey`, `PFXExportCertStoreEx`, `PFXImportCertStore`. ADVAPI32: `CryptAcquireContextW`, `CryptCreateHash`, `CryptHashData`, `CryptSignHashW`, `CryptEncrypt`, `CryptDecrypt`, `CryptGenKey`, `CryptImportKey`, `CryptExportKey`, `CryptGenRandom`, `CryptSetProviderExW`, `CryptGetUserKey` |
| `win32/win32api.pyd` | `USER32.dll`, `ADVAPI32.dll`, `SHELL32.dll`, `VERSION.dll`, `Secur32.dll`, `python314.dll`, `pywintypes314.dll`, `KERNEL32.dll`, CRT stubs | ADVAPI32 registry set: `RegCreateKeyExW`, `RegCreateKeyTransactedW`, `RegSetValueExW`, `RegSetValueW`, `RegDeleteValueW`, `RegDeleteKeyW`, `RegDeleteKeyExW`, `RegDeleteKeyTransactedW`, `RegEnumKeyExW`, `RegEnumValueW`, `RegQueryValueExW`, `RegSaveKeyW`, `RegSaveKeyExW`, `RegLoadKeyW`, `RegUnLoadKeyW`, `RegRestoreKeyW`, `RegCopyTreeW`, `RegDeleteTreeW`, `RegOverridePredefKey`, `RegConnectRegistryW`, `RegGetKeySecurity`, `RegSetKeySecurity`, `RegOpenCurrentUser`; plus `InitiateSystemShutdownW`, `AbortSystemShutdownW`, `OpenProcessToken`, `OpenThreadToken`, `GetUserNameW`, `GetTokenInformation` |
| `psutil/_psutil_windows.pyd` | `ADVAPI32.dll`, `KERNEL32.dll`, `pdh.dll`, `POWRPROF.dll`, `PSAPI.DLL`, `SHELL32.dll`, `WS2_32.dll`, `IPHLPAPI.DLL`, `python3.dll`, `VCRUNTIME140.dll`, CRT stubs | `OpenProcessToken`, `GetTokenInformation`, `LookupPrivilegeValueA`, `LookupAccountSidW`, `AdjustTokenPrivileges`, `ImpersonateSelf`, `RevertToSelf`, `OpenSCManagerA/W`, `OpenServiceW`, `StartServiceA`, `ControlService`, `QueryServiceConfigW`, `QueryServiceStatusEx`, `EnumServicesStatusExW`, `CloseServiceHandle` |
| `_sqlite3.pyd` | `python314.dll`, `sqlite3.dll`, `VCRUNTIME140.dll`, `api-ms-win-crt-runtime/string`, `KERNEL32.dll` | No crypto, registry or socket import; the SQLite engine is the separate `sqlite3.dll` |
| `win32/win32gui.pyd` | `GDI32.dll`, `USER32.dll`, `COMDLG32.dll`, `COMCTL32.dll`, `SHELL32.dll`, `MSIMG32.dll`, `python314.dll`, `pywintypes314.dll`, `KERNEL32.dll`, CRT stubs | window enumeration and message calls only; no `CRYPT32`, `ADVAPI32`, `WS2_32` or `WINHTTP` import |
| `win32/win32event.pyd` | `USER32.dll`, `python314.dll`, `pywintypes314.dll`, `KERNEL32.dll`, CRT stubs | wait/signal wrappers; no credential, registry or network import |
| `pythonwin/win32ui.pyd` | `mfc140u.dll`, `KERNEL32.dll`, `USER32.dll`, `GDI32.dll`, `WINSPOOL.DRV`, `SHELL32.dll`, `COMCTL32.dll`, `OLEAUT32.dll`, `python314.dll`, `pywintypes314.dll`, CRT stubs | MFC UI layer; no credential, registry or network import |

Consequence for the write-up: the DPAPI, registry-write and service-control capability of this package
lives in the extension modules, not in the bootstrap's import table. The bootstrap imports 15 DLLs and
`ADVAPI32` contributes 4 functions (`OpenProcessToken`, `GetTokenInformation`, `ConvertSidToStringSidW`,
`ConvertStringSecurityDescriptorToSecurityDescriptorW`), so an import-table review of `Night-Sterling.exe`
alone would report "no credential or registry access". The module inventory from `unins000.dat` is what
shows the gap; the interpretation stays bounded by the fact that these are stock pywin32 and psutil
builds, unsigned, shipped with thousands of unrelated applications.

### The Python payload behind the bootstrap


#### Entry script `dxpjYdgRVu`: obfuscation chain as recovered

The 429,124-byte payload of archive entry `s/dxpjYdgRVu` is a raw marshalled CPython 3.14 code object
(magic 3627, marshal version 5, no `.pyc` header). It was read with `marshal.loads` and disassembled
with `dis`. Nothing was executed.

Recovered primitives, each established from the script's own constants and bytecode:

| Primitive | What it actually is | How it was established |
|---|---|---|
| `ETtpR0mJA(s)` | base64 decode returning `bytes` | `ETtpR0mJA('<b64>')` outputs feed `.decode('utf-8')` and `exec()`; every argument decodes cleanly with the standard alphabet and the result is valid UTF-8 source text |
| `CuWZfzb(a, b)` | `random.randint(a, b)` | the first peeled layer is literally `from random import randint as CuWZfzb` (`/tmp/nswork/layers/c084_547.py`). Its 62 call sites are dead arithmetic, not a resolver |
| `dz3t9uulS(s)` | the built-in `eval` | the module holds the constant `b'ZHozdDl1dWxTID0gZXZhbA=='`, which base64-decodes to `dz3t9uulS = eval` |
| `int.from_bytes` / `'big'` | byte-to-integer helpers | peeled layer `/tmp/nswork/layers/c192_48.py` reads `r18e3gzyDmw = int.from_bytes` / `XsbnMs0B9zd = 'big'` |

Layer structure, from the shipped script inward:

1. Module level defines 93 code objects with randomised identifiers and firstlineno 1..1019
   (`xs4d7lmXLaioFr`, `xdjvrmO`, `ZnewOgYU`, `CYbHNqinS`, `ImUHaErIs6mX9b`, `Cj7GDHUWgo`,
   `SjXKf0DTIHx3lX`, `Xtib22NWbJxDN`, `E5olHLxB`, `uWqzjwDim`, `Txif5tQ`, `sRjB6Bzg`, `Tu8y2QeUJ`,
   `EsdlbAO8X3p`, `XRhkky`, `i3NKhZw1wQd8D`, `clQ3ZP905uLv`, `KZM2GCzNHeAJ`, `YVh9LT`,
   `LkAu8Tnr1a2Mmu`, `qgWAtv`, `tlzBb7Qpamp`, `qveBdbk`, `bbzW1R7hwF`, `nRvbTXL9kTryT`,
   `wGUNaYjoRFDL2I`, `HQbCzqwhzPVS`, `Z8FwoSM1I`, `CG24eBTshDqX`, and the remainder).
2. String constants hold nested `exec(ETtpR0mJA(<base64>))` wrappers. Peeling them yields further
   Python source. Largest recovered layers (`/tmp/nswork/layers/`):
   | Const index | Outer length | Base64 hops | Recovered length | First bytes of recovered text |
   |---|---|---|---|---|
   | 84 | 34,716 | 2 | 547 | `from random import randint as CuWZfzb` |
   | 138 | 6,216 | 1 | 3,473 | `def XNj9BYoIFUD2S(hFVsZCIxJid4Mk=3941120):` |
   | 232 | 5,728 | 1 | 3,199 | `def A4yiAwJe(xuIVC7pN89rPLy=80110.76932096641, ...)` |
   | 299 | 7,536 | 1 | 4,217 | `def Sb6rgJbIA(RNszrnW45kc74l=1863905, ...)` |
   | 325 | 8,480 | 1 | 4,747 | `def e5ggcp0m5hlg():` |
   | 235 | 152,012 | 1 | 85,496 | terminal layer, see item 4 |
3. Attribute names are built by concatenating module-level one-word fragments and passed to
   `dz3t9uulS` (`eval`) and to `getattr`/`replace` chains. Example fragment list recovered from
   const 139: `Xtnmh3cYTgm + FzS3vTGd3HfJj + zOT91lgR1Amn + yJqb0FK + DSWfYAiykKey + wmARqd +
   HShNH5BXmU + GZKuFZjsiD + H4i4JMfcKFLkaS + bJkKEt7vCvhtXO`. Fragments are module-level
   `STORE_NAME`s at `co_names` indices 53..62 and onward, so each path is resolvable by constant
   folding without executing anything.
4. Terminal layer. The 152,012-character constant at index 235 base64-decodes to 85,496 bytes. Those
   bytes XOR to ASCII with the single-byte key `0xBD`, giving:
   ```python
   from pyarmor_runtime_000000 import __pyarmor__
   __pyarmor__(__name__, __file__, b'PY000000\x00\x03\x0e\x00+\x0e\r\n\x80\x00\x01\x00\x08\x00\x00\x00...')
   ```
   The XOR-decoded text is 85,496 bytes. The Python `b'...'` literal starts at offset 82 (after the
   80-byte import/call prologue) and the closing `')` is at offset 85,492, so the literal occupies 85,410
   source bytes. Expanding the `\xNN`, `\r`, `\n` escapes in that literal yields a 29,886-byte binary
   blob (`/tmp/nswork/layers/pyarmor_blob.bin`, SHA-256 prefix `50593030303030`), whose first 64 bytes are:

   ```
   50 59 30 30 30 30 30 30 | "PY000000"            magic + license id 000000
   00 03                   | 3                     container format version
   0e 00                   | 14                    target CPython minor (3.14)
   2b 0e 0d 0a             | 3627                  CPython 3.14 .pyc magic
   80 00 01 00             | flags?
   08 00 00 00             | 8
   05 00 00 00             | 5
   40 00 00 00             | 64                    header size
   7e 74 00 00             | 29822                 29886 - 64
   12 09 04 00             | 264466
   a1 cf 6d 73 15 2c b3 bf | 8 opaque bytes
   00 * 16                 | 16 zero bytes
   ```

   Everything from offset 64 onward is the 29,822-byte encrypted body; `29886 mod 16 = 14`, so the body is
   not a whole number of cipher blocks as measured, which is consistent with a stream or CTR-style mode
   rather than CBC over the whole blob. Shannon entropy of the pre-escape-decoded XOR output is 4.28 bits
   per byte over 97 distinct values; the de-escaped body spans all 256 byte values and all 1,866
   complete 16-byte blocks after offset 24 are distinct. The `PY000000` marker and this
   field structure identify the container as PyArmor's own format rather than a cipher written by the
   sample's author.

#### Entry script `dxpjYdgRVu`: module-level bindings

Source file name recorded inside the code objects is `dxpjYdgRVu.py`. The module code object holds 487
constants and 91 nested code objects (93 in total including itself), and the recovered source spans at
least 3,152 lines. Line numbers below are the `co_firstlineno` values, i.e. positions in the original
source, not offsets in this binary.

| Line | Name assigned | Value | How established |
|---|---|---|---|
| 278 | `QmzqexxUlY` | the `builtins` module | `IMPORT_NAME builtins` with `fromlist=None`, `level=0`, then `STORE_NAME QmzqexxUlY` |
| 348 | `GR022r1KDYbq` | `builtins.chr` | `getattr(QmzqexxUlY, 'cslhlijkrta'.replace('t','').replace('i','').replace('k','').replace('l','').replace('a','').replace('l','').replace('j','').replace('s',''))` — the seven removals leave the three characters `c`, `h`, `r` |
| 410 | `dumxupjvH` | `builtins.exec` | same construction on the seed `'evodaxnezc'` with removals `z, o, n, a, d, v` |
| 317 / 346 | `sRjB6Bzg` | a function taking one keyword argument | code object at line 317, called at line 346 with `CALL_KW 1` and keyword tuple `('k5aN9YFwnHMi8u',)` |
| 384 / 408 | `EsdlbAO8X3p` | a function taking one keyword argument | code object at line 384, called at line 408 with keyword `('T4FKYZvC3ZXqUq',)` |
| 411 | `XRhkky` | a function taking no positional arguments | code object created at line 411 immediately after `builtins.exec` is fetched |
| 715 | `bbzW1R7hwF` | a function referencing the decoder set | code object at line 715; `co_names` = `CuWZfzb, dz3t9uulS, ETtpR0mJA, decode, Exception` |

`CuWZfzb`, `ETtpR0mJA` and `dz3t9uulS` are *not* bound by any module-level `STORE_NAME`; the only
module-level `STORE_NAME` operations in that region are the four rows above. They are bound from inside
decoded layer text passed to `builtins.exec`. One such layer is recovered in full
(`/tmp/nswork/layers/c084_547.py`, 547 bytes, from constant index 84 after two base64 hops) and its first
line is `from random import randint as CuWZfzb`, which fixes `CuWZfzb` as `random.randint`. The remaining
two bindings were not recovered and are listed under *Unresolved*.

The `exec`/`eval`-style calls used throughout the module (`dz3t9uulS(ETtpR0mJA('<base64>').decode())`)
appear at module lines 714, 1396, 1411, 1412, 1413, 1414, 1553, 1704, 1923, 2044 and 2045, and the call
results are discarded with `POP_TOP`, i.e. they are executed for their effect on the module namespace.

#### Entry script `dxpjYdgRVu`: the 93 code objects

Every code object was enumerated from the marshalled archive entry (`/tmp/nswork/pyi/s_dxpjYdgRVu`,
read with `marshal.loads`, not executed). 89 of the 93 reference nothing outside the obfuscation set
(`CuWZfzb`, `ETtpR0mJA`, `dz3t9uulS`, `decode`, `len`, `Exception`, `getattr`, `replace`, `builtins`) and
contain only assignments of numeric literals, arithmetic combinations of them, `%` and comparison
predicates that rewrite the same local, and a `return` of a value derived from those numbers. They are
dead-arithmetic wrappers, and their parameters are dummy defaults (for example
`def A4yiAwJe(xuIVC7pN89rPLy=80110.76932096641, os6pVCCfVOOsT=4045075, XCAh3F0vZP=2608569,
u3fnTslGuylbw=36967.17179805745)` in `/tmp/nswork/layers/c232_3199.py`). Because `CuWZfzb` is
`random.randint`, the values they return are non-deterministic, which is itself evidence that no
downstream computation depends on them.

Full enumeration (params = `co_argcount`, consts = `len(co_consts)`, inner = nested code objects):

| # | code object | first line | params | locals | consts | inner | names outside the obfuscation set |
|---|---|---|---|---|---|---|---|
| 1 | `<module>` | 1 | 0 | 0 | 487 | 91 | QmzqexxUlY, GR022r1KDYbq, dumxupjvH, RqkzhnqGNcpY, Xtnmh3cYTgm, FzS3vTGd3HfJj, zOT91lgR1Amn, yJqb0FK |
| 2 | `xs4d7lmXLaioFr` | 1 | 4 | 17 | 9 | 0 | none (dead-arithmetic wrapper) |
| 3 | `xdjvrmO` | 26 | 4 | 20 | 9 | 0 | none (dead-arithmetic wrapper) |
| 4 | `ZnewOgYU` | 56 | 0 | 18 | 9 | 0 | none (dead-arithmetic wrapper) |
| 5 | `CYbHNqinS` | 86 | 1 | 15 | 9 | 0 | none (dead-arithmetic wrapper) |
| 6 | `ImUHaErIs6mX9b` | 113 | 0 | 13 | 9 | 0 | none (dead-arithmetic wrapper) |
| 7 | `Cj7GDHUWgo` | 140 | 3 | 16 | 10 | 0 | none (dead-arithmetic wrapper) |
| 8 | `SjXKf0DTIHx3lX` | 170 | 3 | 17 | 9 | 0 | none (dead-arithmetic wrapper) |
| 9 | `Xtib22NWbJxDN` | 199 | 0 | 14 | 9 | 0 | none (dead-arithmetic wrapper) |
| 10 | `E5olHLxB` | 223 | 0 | 15 | 10 | 0 | none (dead-arithmetic wrapper) |
| 11 | `uWqzjwDim` | 250 | 0 | 18 | 9 | 0 | none (dead-arithmetic wrapper) |
| 12 | `Txif5tQ` | 279 | 3 | 24 | 12 | 0 | none (dead-arithmetic wrapper) |
| 13 | `sRjB6Bzg` | 317 | 1 | 21 | 12 | 0 | none (dead-arithmetic wrapper) |
| 14 | `Tu8y2QeUJ` | 349 | 2 | 19 | 11 | 0 | none (dead-arithmetic wrapper) |
| 15 | `EsdlbAO8X3p` | 384 | 1 | 16 | 12 | 0 | none (dead-arithmetic wrapper) |
| 16 | `XRhkky` | 411 | 0 | 19 | 14 | 0 | none (dead-arithmetic wrapper) |
| 17 | `i3NKhZw1wQd8D` | 438 | 0 | 23 | 14 | 0 | none (dead-arithmetic wrapper) |
| 18 | `clQ3ZP905uLv` | 475 | 0 | 18 | 14 | 0 | none (dead-arithmetic wrapper) |
| 19 | `KZM2GCzNHeAJ` | 504 | 3 | 22 | 13 | 0 | none (dead-arithmetic wrapper) |
| 20 | `YVh9LT` | 538 | 0 | 19 | 13 | 0 | none (dead-arithmetic wrapper) |
| 21 | `LkAu8Tnr1a2Mmu` | 567 | 3 | 22 | 14 | 0 | none (dead-arithmetic wrapper) |
| 22 | `qgWAtv` | 604 | 0 | 23 | 15 | 0 | none (dead-arithmetic wrapper) |
| 23 | `tlzBb7Qpamp` | 643 | 3 | 23 | 16 | 0 | none (dead-arithmetic wrapper) |
| 24 | `qveBdbk` | 678 | 2 | 24 | 16 | 0 | none (dead-arithmetic wrapper) |
| 25 | `bbzW1R7hwF` | 715 | 0 | 21 | 17 | 0 | none (dead-arithmetic wrapper) |
| 26 | `nRvbTXL9kTryT` | 746 | 0 | 19 | 17 | 0 | none (dead-arithmetic wrapper) |
| 27 | `wGUNaYjoRFDL2I` | 773 | 2 | 23 | 17 | 0 | none (dead-arithmetic wrapper) |
| 28 | `HQbCzqwhzPVS` | 806 | 2 | 37 | 21 | 1 | UQO4gfhwoS |
| 29 | `<genexpr>` | 823 | 1 | 2 | 1 | 0 | none (dead-arithmetic wrapper) |
| 30 | `Z8FwoSM1I` | 848 | 0 | 13 | 11 | 0 | none (dead-arithmetic wrapper) |
| 31 | `adVI8aavf` | 869 | 1 | 17 | 9 | 0 | none (dead-arithmetic wrapper) |
| 32 | `uJIDCvLLl` | 900 | 3 | 20 | 9 | 0 | none (dead-arithmetic wrapper) |
| 33 | `AjlUsR` | 934 | 2 | 19 | 12 | 0 | none (dead-arithmetic wrapper) |
| 34 | `DqhrCfi0wJ` | 961 | 1 | 16 | 10 | 0 | none (dead-arithmetic wrapper) |
| 35 | `J8Ym7WkEh` | 991 | 2 | 18 | 10 | 0 | none (dead-arithmetic wrapper) |
| 36 | `CG24eBTshDqX` | 1019 | 1 | 35 | 17 | 0 | KJRtooCHilY, unpadder, update, finalize |
| 37 | `gieL3ld9X` | 1070 | 0 | 19 | 16 | 0 | none (dead-arithmetic wrapper) |
| 38 | `Z6G5mvDISilPt` | 1101 | 0 | 16 | 13 | 0 | none (dead-arithmetic wrapper) |
| 39 | `lYIpBs1Zzkd` | 1129 | 0 | 18 | 16 | 0 | none (dead-arithmetic wrapper) |
| 40 | `cH1tzp8s5hV` | 1159 | 0 | 18 | 12 | 0 | none (dead-arithmetic wrapper) |
| 41 | `RFZgLD` | 1191 | 2 | 46 | 24 | 0 | bcFX38K8jzJK, zGfpz7dg0liD, NUGeAgeA, uxkDMHX6R, decryptor, update, finalize |
| 42 | `qeMD0Y` | 1251 | 3 | 24 | 17 | 0 | none (dead-arithmetic wrapper) |
| 43 | `FiBzVV5rWF` | 1285 | 2 | 24 | 19 | 0 | none (dead-arithmetic wrapper) |
| 44 | `fsR4zf` | 1317 | 0 | 23 | 18 | 0 | none (dead-arithmetic wrapper) |
| 45 | `k5nwXAGES` | 1358 | 0 | 23 | 19 | 0 | none (dead-arithmetic wrapper) |
| 46 | `Ma2MZx` | 1418 | 2 | 23 | 18 | 0 | none (dead-arithmetic wrapper) |
| 47 | `uLsPEBDW2Ed` | 1449 | 4 | 25 | 18 | 0 | none (dead-arithmetic wrapper) |
| 48 | `Eezh2g` | 1482 | 0 | 16 | 13 | 0 | none (dead-arithmetic wrapper) |
| 49 | `EU2Q7Wyzd` | 1508 | 1 | 18 | 16 | 0 | none (dead-arithmetic wrapper) |
| 50 | `hXuIX24ybI` | 1557 | 4 | 16 | 10 | 0 | none (dead-arithmetic wrapper) |
| 51 | `C9CWYQf` | 1581 | 0 | 14 | 12 | 0 | none (dead-arithmetic wrapper) |
| 52 | `TNdZpxP3I1Ai` | 1609 | 4 | 18 | 11 | 0 | none (dead-arithmetic wrapper) |
| 53 | `OzbH5QLmGh` | 1635 | 0 | 14 | 11 | 0 | none (dead-arithmetic wrapper) |
| 54 | `IAC7zKGJIdQJ` | 1661 | 0 | 14 | 10 | 0 | none (dead-arithmetic wrapper) |
| 55 | `vVwDW2DgWoiKvI` | 1705 | 3 | 27 | 16 | 0 | none (dead-arithmetic wrapper) |
| 56 | `AcYrqFa` | 1744 | 0 | 19 | 19 | 0 | none (dead-arithmetic wrapper) |
| 57 | `thHGHvwEuU0Q5h` | 1771 | 0 | 22 | 19 | 0 | none (dead-arithmetic wrapper) |
| 58 | `jZp1sl9CBNub` | 1809 | 0 | 23 | 18 | 0 | none (dead-arithmetic wrapper) |
| 59 | `hZh5te` | 1844 | 0 | 21 | 19 | 0 | none (dead-arithmetic wrapper) |
| 60 | `onjWKZmPB` | 1877 | 2 | 21 | 21 | 0 | none (dead-arithmetic wrapper) |
| 61 | `BpYi0oqx5zY9E` | 1928 | 1 | 22 | 14 | 0 | none (dead-arithmetic wrapper) |
| 62 | `p18aP0F1vo` | 1962 | 0 | 19 | 14 | 0 | none (dead-arithmetic wrapper) |
| 63 | `OrFzxAmC5rzRCf` | 1997 | 0 | 17 | 18 | 0 | none (dead-arithmetic wrapper) |
| 64 | `NLI88NsKNYB` | 2068 | 4 | 25 | 18 | 0 | none (dead-arithmetic wrapper) |
| 65 | `f50RLJFxZVr1b` | 2103 | 2 | 27 | 20 | 0 | none (dead-arithmetic wrapper) |
| 66 | `GEHGmlOiW5btL` | 2142 | 0 | 23 | 21 | 0 | none (dead-arithmetic wrapper) |
| 67 | `JPACKjf` | 2173 | 3 | 23 | 20 | 0 | none (dead-arithmetic wrapper) |
| 68 | `q1F5zazxP829SV` | 2230 | 4 | 21 | 16 | 0 | none (dead-arithmetic wrapper) |
| 69 | `wbd4OQ49FwTI` | 2259 | 2 | 22 | 14 | 0 | none (dead-arithmetic wrapper) |
| 70 | `e5G5m1acXwCUx` | 2297 | 3 | 20 | 16 | 0 | none (dead-arithmetic wrapper) |
| 71 | `c1fq72KyLdfIiz` | 2325 | 3 | 19 | 12 | 0 | none (dead-arithmetic wrapper) |
| 72 | `VQPfMcPj` | 2372 | 0 | 17 | 18 | 0 | none (dead-arithmetic wrapper) |
| 73 | `AlgCiN0cImw5FF` | 2405 | 2 | 22 | 14 | 0 | none (dead-arithmetic wrapper) |
| 74 | `EwOV1VtF0t` | 2435 | 2 | 21 | 15 | 0 | none (dead-arithmetic wrapper) |
| 75 | `acRP41LfhstLA` | 2470 | 0 | 19 | 12 | 0 | none (dead-arithmetic wrapper) |
| 76 | `NHw7p1LSp6exfC` | 2509 | 4 | 23 | 14 | 0 | none (dead-arithmetic wrapper) |
| 77 | `cJBglP1x4X87tc` | 2599 | 1 | 23 | 22 | 0 | none (dead-arithmetic wrapper) |
| 78 | `rQ3S2qXHmtVGL` | 2636 | 3 | 23 | 20 | 0 | none (dead-arithmetic wrapper) |
| 79 | `zGINbQ` | 2667 | 1 | 19 | 18 | 0 | none (dead-arithmetic wrapper) |
| 80 | `QPSlBSxtyBH4o` | 2696 | 0 | 22 | 19 | 0 | none (dead-arithmetic wrapper) |
| 81 | `ciJ4JZAAPEtzb` | 2730 | 3 | 22 | 18 | 0 | none (dead-arithmetic wrapper) |
| 82 | `jqFyZHA6QlFO` | 2764 | 0 | 21 | 18 | 0 | none (dead-arithmetic wrapper) |
| 83 | `bXCoN1vr` | 2844 | 3 | 16 | 7 | 0 | none (dead-arithmetic wrapper) |
| 84 | `Aw7Jm2U` | 2872 | 2 | 18 | 12 | 0 | none (dead-arithmetic wrapper) |
| 85 | `b0ihEupk` | 2906 | 0 | 15 | 8 | 0 | none (dead-arithmetic wrapper) |
| 86 | `MOJRBLSMZgU` | 2960 | 0 | 13 | 10 | 0 | none (dead-arithmetic wrapper) |
| 87 | `B6Hmww8NgfA` | 2981 | 2 | 13 | 11 | 0 | none (dead-arithmetic wrapper) |
| 88 | `Nzu9J1RV5oT` | 3008 | 1 | 16 | 8 | 0 | none (dead-arithmetic wrapper) |
| 89 | `deupV3BMSnZ` | 3034 | 4 | 20 | 8 | 0 | none (dead-arithmetic wrapper) |
| 90 | `OvAQnsG0KWpii` | 3074 | 0 | 13 | 13 | 0 | none (dead-arithmetic wrapper) |
| 91 | `UIiHxgsiqD` | 3099 | 4 | 20 | 9 | 0 | none (dead-arithmetic wrapper) |
| 92 | `TCABa75maPUT` | 3131 | 0 | 13 | 10 | 0 | none (dead-arithmetic wrapper) |
| 93 | `nxKlyFy` | 3152 | 0 | 12 | 8 | 0 | none (dead-arithmetic wrapper) |

Only four objects do anything that is not arithmetic on literals.


**`<module>` (line 1)**


Chronological actions, in source-line order, all read from the disassembly:

1. Lines 1..276: 27 function definitions (`xs4d7lmXLaioFr` at line 1 through `Xtib22NWbJxDN` at line 199,
   `E5olHLxB` at 223, `uWqzjwDim` at 250, `Txif5tQ` at 279, ...) interleaved with calls to them
   (`sRjB6Bzg(4030168, k5aN9YFwnHMi8u=...)` at line 346, result discarded).
2. Line 278: `builtins` imported as `QmzqexxUlY`.
3. Line 348: `builtins.chr` fetched through the letter-stripping construction into `GR022r1KDYbq`.
4. Line 410: `builtins.exec` fetched the same way into `dumxupjvH`.
5. Lines 411 onward: further function definitions, then module-level calls of the form
   `dz3t9uulS(ETtpR0mJA('<base64>').decode())`, which is how the decoded layers enter the namespace.
6. Constants 437..449 are tuples of integers (for example `(219823, 1236798, 2644819, 927563)`), used as
   the numeric pools for the dead wrappers. Only two human-readable short lowercase strings occur in the
   entire 487-constant pool: `cslhlijkrta` and `evodaxnezc`, both consumed by the letter-stripping
   construction described above. Neither appears anywhere else in the case folder.


**`CG24eBTshDqX` (line 1019, 1 parameter)**


Actions in order:

| Line | Action |
|---|---|
| 1021..1032 | twelve numeric literals stored to locals (dead arithmetic) |
| 1033..1042 | arithmetic and comparison predicates on those locals (dead) |
| 1043 | `eYVOTUlZCE = 128` |
| 1044 | `S4DzGmm3uQ = KJRtooCHilY(128).unpadder()` — a padder object parameterised by 128, then its unpadder |
| 1045 | `RiebJM0NQ = S4DzGmm3uQ.update(knfOpm)` — `knfOpm` is the single parameter, the data to unpad |
| 1046 | `... .finalize()` and return of the concatenated result |
| 1065 | `dz3t9uulS(ETtpR0mJA('QVVKaExYbnpkNk1tYiArIEk2RXdoTCAr...').decode())`, whose decoded text is the local-name sum `AUJhLXnzd6Mmb + I6EwhL + LO5APRmUg + XvQ44Fl + e59Qi1jH9xbq9K + EZeYFpU1Ph + ZmJcvku` |

`KJRtooCHilY` is a module-level name resolved through an encoded attribute path; the `(128).unpadder()`
shape and the `update`/`finalize` pair match a PKCS7 unpadder from the `cryptography` package, where the
argument is the block size in bits (128 for AES). Callers: referenced as a name by `RFZgLD`. Callees:
`KJRtooCHilY`, `unpadder`, `update`, `finalize`, `dz3t9uulS`, `ETtpR0mJA`, `decode`.


**`RFZgLD` (line 1191, 2 parameters `RiebJM0NQ`, `GEXknxFT`)**


Actions in order:

| Line | Action |
|---|---|
| 1193..1204 | twelve numeric literals to locals (dead arithmetic); `BZeS6JmDeN = 8` |
| 1205..1216 | arithmetic and comparison predicates on those locals (dead) |
| 1217 | `dz3t9uulS(ETtpR0mJA('QlplUzZKbURlTiArIFRXWlpkbFBIbnUg...').decode())` → `BZeS6JmDeN + TWZZdlPHnu + pCR2Gvap + Qj7ceT + QCMhtfPAOCuv + rvZWcoC + En0zPsserFab + Qb5skBIKK + CpONgvxagja7Y + V71jjMxH + Zq5q14pUanZDS + SQKTs83SCvw` |
| 1219 | a three-argument call made with keyword arguments (`CALL_KW 3`) whose keyword tuple is `('backend',)`; the callable and two of the arguments come from names produced by that decoded path (`bcFX38K8jzJK`, `zGfpz7dg0liD`, `NUGeAgeA`, `uxkDMHX6R`) |
| 1220 | `.decryptor()` on the object returned at 1219 |
| 1246 | `.update(<ciphertext>)` then `.finalize()` |
| 1247 | `CG24eBTshDqX(<result>)`, i.e. the padding is removed from the decrypted bytes |

Taken together, lines 1219..1247 form one decrypt operation: cipher construction with an explicit
`backend` keyword, decryptor creation, feed, finalise, unpad. The `backend` keyword and the
`decryptor`/`update`/`finalize` trio are the API of the `cryptography` package, which is consistent with
the runtime hook `pyi_rth_cryptography_openssl` present in the archive TOC. Neither the algorithm name,
the mode, nor the key or IV bytes appear as literals in this function; they are reached through the
encoded attribute path resolved at line 1217, and the values that feed it are the function's own
arguments and module-level state. Callers: `RFZgLD` is one of the 91 inner code objects and is bound at
module level (`co_names` index 48). Callees: `dz3t9uulS`, `ETtpR0mJA`, `decode`, `decryptor`, `update`,
`finalize`, `CG24eBTshDqX`.


**`HQbCzqwhzPVS` (line 806, 2 parameters, 37 locals, 21 consts)**


Contains a nested `<genexpr>` at line 823 and three decoded-layer calls:

| Line | Decoded content |
|---|---|
| 822 | local-name sum `w2kfFaYcjh + CrfM5MbIfm4CV + OnqbBOnlX73L + QoYjqoTnLxAMmj + ZvXGsTn + uNEJ1d + OueBRy + QMHYcAvlRypQ + dbQSxXf` |
| 844 | `exec(ETtpR0mJA('ZGVtIFlpU0M5NUtRTFp5dzFRKCk6...').decode())` — innermost text begins `def YiSC95KQLZyw1Q():` followed by the same numeric-literal/random pattern |
| 845 | local-name sum `gyho9th + f3ROD5S8kA + qhynedBBmSd + tP7KFKMxUWv + cHgUcLcL + KfFfIA + vstXx7PkMxc + GzrQfGpCy38X + vhoHtGj0RUHV + ryVzHQr + vfVppdeW9YO` |

The module-level name `UQO4gfhwoS` is referenced here. No file, network or registry operation is
identifiable in this function.

#### PyArmor boundary

`/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling/Night Sterling/_internal/pyarmor_runtime_000000/` contains:

| File | Size | Notes |
|---|---|---|
| `pyarmor_runtime.pyd` | 643,072 | PE32+ x86-64. Strings include `PyArmor v8+ runtime module`, `PyInit_pyarmor_runtime`, `pyarmor-vax-000000`, `i.non-profits`, `.pyarmor.ikey`, `PYARMOR_RKEY`, `PYARMOR_LANG`, `AES Encrypt`, `AES Decrypt`, `SHA256`, `src/ciphers/aes/aes.c`, `src/hashes/sha2/sha256.c`, `missing license key to run the script`, `this license key is expired`, `this license key is not for this machine`, `Hardware informations got by PyArmor:`, `User-Agent: PYARMOR.CORE` |
| `__init__.pyc` | 255,377 | CPython 3.14 pyc (magic `2b0e0d0a`). Its own code objects use the same randomised-identifier style as the entry script (`uuKe4b`, `Kuu6yq6s5z`, `PfkxzIMZngWLrb`, ... with `getattr`/`replace`/`builtins` in `co_names`), so the runtime's Python wrapper is obfuscated but not encrypted, and is readable with `dis` |

`i.non-profits` and license id `000000` mark the free/trial class of PyArmor licence. The runtime's
hardware-fingerprint and expiry strings show the licence check is enforced inside the `.pyd`.

#### The `.gui` module store

13 files with the extension `.gui` exist under `_internal`, 3,991,856 bytes in total. Every one is
base64 text (no NUL bytes, entropy 5.64 bits per byte over the whole file) and every one has the same
record layout after one base64 pass:

```
.gui file = base64( inner_text )
inner_text = record_0 "\n" record_1 "\n" record_2 ... record_N "\n" [empty line] record_last
record_0   : variable length, not 16-byte aligned (58, 74, 89, 100, ... bytes)
record_1   : exactly 16 bytes
record_2..N: each an exact multiple of 16 bytes
record before the last: exactly 16 bytes
record_last: variable length, not 16-byte aligned (30..43 bytes)
```

Measured record lengths (bytes after the inner base64 pass):

| File | Records |
|---|---|
| `ZjfdHROKpms/vXlaxxBYR.gui` | 74, 16, 16640, 34320, 19664, 26576, 26928, 38448, 13504, 16, 33 |
| `kxGsflfjHTY/AssXZfHWkIEz.gui` | 89, 16, 17024, 34368, 22336, 26624, 26480, 26752, 21600, 17808, 4448, 16, 30 |
| `kxGsflfjHTY/yCmsQCDy/DyLvTNzdRUgw/JbbXntUqf.gui` | 51, 16, 16160, 35312, 24432, 26464, 21072, 17616, 12032, 16, 31 |
| `kxGsflfjHTY/yCmsQCDy/uTxNnNpZvPO/sjemory.gui` | 100, 16, 20496, 40944, 40816, 20480, 20432, 13536, 16, 43 |
| `mOqwXkwMkS.gui` | 58, 16, 16272, 34912, 20752, 26528, 26384, 26624, 23408, 17328, 11552, 16, 42 |

The 16-byte-aligned middle records are consistent with a block cipher in CBC mode; the 16-byte records
adjacent to them are consistent with per-file IVs; the two unaligned records at the start and end are not
CBC ciphertext and were not resolved.

Across all thirteen files the two passes give: 3,991,856 bytes of base64 text → 2,993,883 bytes of inner
text → 147 non-empty records, all of which decode → 2,245,130 bytes of record payload. The counts were
recomputed from the files rather than taken from the report.

Full file list (name, size, SHA-256 prefix):

| Path (relative to `_internal`) | Size | SHA-256 (first 16 hex) |
|---|---|---|
| `ZjfdHROKpms/vXlaxxBYR.gui` | 313,316 | `f7fd9e9517112d47` |
| `kxGsflfjHTY/AssXZfHWkIEz.gui` | 351,316 | `897e38ce2028dfe4` |
| `kxGsflfjHTY/yCmsQCDy/DyLvTNzdRUgw/JbbXntUqf.gui` | 272,396 | `068f48260404eacd` |
| `kxGsflfjHTY/yCmsQCDy/DyLvTNzdRUgw/byxjtmvKURCX.gui` | 294,620 | `a9e6409d5c82e265` |
| `kxGsflfjHTY/yCmsQCDy/XzdkESBNLEKR/dctWgvRIzPT.gui` | 284,752 | `fbff935a8daa3007` |
| `kxGsflfjHTY/yCmsQCDy/havURFHHYVc/NBFMvKRVPl.gui` | 288,608 | `30b8caab65678b16` |
| `kxGsflfjHTY/yCmsQCDy/uTxNnNpZvPO/AEEPnRJBG.gui` | 377,304 | `6fb695aa017cd8b1` |
| `kxGsflfjHTY/yCmsQCDy/uTxNnNpZvPO/AIwgoLaMWXsm.gui` | 317,756 | `cd100497270aaee8` |
| `kxGsflfjHTY/yCmsQCDy/uTxNnNpZvPO/WuatcBwXqRmj.gui` | 279,544 | `4f9bf17c29ef9598` |
| `kxGsflfjHTY/yCmsQCDy/uTxNnNpZvPO/myKYBGDe.gui` | 276,408 | `7f380f70b15cd9ce` |
| `kxGsflfjHTY/yCmsQCDy/uTxNnNpZvPO/sjemory.gui` | 278,932 | `a7ba2ea0f0353e48` |
| `kxGsflfjHTY/yCmsQCDy/zhaedlvOQA/uDJyeMmMV.gui` | 294,384 | `546e7a3d1a9c8872` |
| `mOqwXkwMkS.gui` | 362,520 | `9d0fea0235a959ec` |

#### Key stores

Two files are JSON dictionaries mapping an 8-byte identifier to a 48-byte value, both base64-wrapped:

`_internal/whVXSWVwGP/bes50nOIMUd` (756 bytes, SHA-256
`042f8486105d884596e5f0e6690c1d5a6eebd67500025a828aff7a723eff087f`), 9 entries:

| Key (base64) | Identifier hex | Value length |
|---|---|---|
| `AqQb7jZ7G/E=` | `02a41bee367b1bf1` | 48 |
| `V8OLDEfcVGI=` | `57c38b0c47dc5462` | 48 |
| `EAm1m3vfCBQ=` | `1009b59b7bdf0814` | 48 |
| `vtcHd+eira0=` | `bed70777e7a2adad` | 48 |
| `VLaulmu8GTk=` | `54b6ae966bbc1939` | 48 |
| `1pgOVf2rBaM=` | `d6980e55fdab05a3` | 48 |
| `M5anIXPd6Lw=` | `3396a72173dde8bc` | 48 |
| `ocTdO7BdkK8=` | `a1c4dd3bb05d90af` | 48 |
| `W/k8CQ7lMvI=` | `5bf93c090ee532f2` | 48 |

`_internal/NeSwfjQy/bJuCdSdmy` (112 bytes) is the same shape with one entry: key `rJVPKNfdQpk=`
(identifier `ac954f28d7dd4299`, 8 bytes), value 64 base64 characters decoding to 48 bytes
(`c0062ae5bd85f1184fb06719d1afb73d2154cc885f1cb7f0bc21e8cc585dd921c65b631dd11603c6970c87c6cf4afa03`).

Nine entries against thirteen `.gui` files, and the identifiers do not match any hash of the `.gui`
file names: the mapping from identifier to file is made in code, not in the files.

Attempts made, all negative (each tested against every `.gui` record and both key stores):

- AES-128/AES-256-CBC with every 16- and 32-byte slice of all ten 48-byte values as key, and with the
  IV taken from the file's own 16-byte record, from the value's remaining bytes, from the first 16
  ciphertext bytes, and from zero.
- AES-GCM treating each 48-byte value and each `record_0` as `nonce || ciphertext || tag` with 12- and
  16-byte nonces, keyed by the same slice set and by SHA-256 and MD5 of the file names, the identifiers
  and the string `Night Sterling`.
- Direct use of the 48-byte values as `salt || key` or `key || salt` for PBKDF2-HMAC-SHA1/SHA256 at
  common iteration counts.

No candidate produced printable output, so the master key or the PBKDF2 password is not in these files;
it is supplied by the code that is inside the PyArmor container.

#### Sibling stores

`_internal/ZjfdHROKpms/WzqAScCTyGE/` holds six single-line base64 files (`Hjjm5ry.txt` 14,296 B,
`vK3inWT.txt` 11,816 B, `QI1dxGg.txt` 5,220 B, `ydnaLF8q.txt` 1,412 B, `XzN9hZ.txt` 908 B,
`vOvFsG5i.txt` 280 B). Their decoded lengths are not multiples of 16, so they are not CBC ciphertext of
the same layout as the `.gui` records. `_internal/lYYIjaDAdAX/` holds the `.ico` and `.png` image assets
used by the window. The 82 `.enc`, 145 `.msg` and 5 `.tm` files are Tcl/Tk runtime data shipped with the
bundled Tkinter, not application data.

#### Files the payload wrote, and what they contain

Nine artefacts were recovered from the sandbox output and are stored in
`/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/PWSWin32UnknownFamily!exe_night-sterling/`.
Their MD5 values match the file-event entries of the Windows 11 run in the triage report, which gives the
write paths as:

| Recovered file | MD5 | Path recorded in the sandbox report |
|---|---|---|
| `shgksjjr` | `628ea3e0e108cd5bd4d22edc46753be9` | `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\shgksjjr` |
| `sxhwsurt.zip` | `c0dcb7c08fa0c29767d711507916b05a` | `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\sxhwsurt` |
| `fgzydmp` | `ff31531214b9f3757fa5cc853b77221c` | `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\fgzydmp` |
| `bes50nOIMUd` | `ad52a5c44ceaecc7a05336878b4f2ff4` | `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\Luggage Folder basketballs\bes50nOIMUd` |
| `UserInformation.txt` | `504435c6fcd80beda742bdba552f07c3` | `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\Quantum Gravity Absolute\UserInformation.txt` |
| `Logs.txt` | `4b857eaccd6061981d9183cd6912b1ea` | `C:\Users\Admin\AppData\Local\Banana Birthday Basketball\Quantum Gravity Absolute\Debugging\Logs.txt` |
| `Logs_F.txt` | `a446cc19d21cbcbec4bddd96fa53ccaa` | `...\Quantum Gravity Absolute\Debugging\Logs_F.txt` |
| `Logs_Firefox.txt` | `408ae473df9231494a072a83d2efa1b4` | `...\Quantum Gravity Absolute\Debugging\Logs_Firefox.txt` |
| `Night Sterling.lnk` | `33e0a214678c2f7d3af4455a1eaf1ec1` | Start Menu shortcut recorded by the capture, see below |

The `.zip` suffix on `sxhwsurt.zip` was added when the artefact was copied out of the sandbox; the report
records the name without it. The Windows 10 run wrote the same layout under different generated names
(`shgrdbz`, `sxagaingrt`, `fgzmusxzs`, `Harbor Sunset basketballs`, `Umpire Lantern Absolute`) plus one
extra file, `...\Umpire Lantern Absolute\Cookies\Cookies_Chrome_Default.txt`, which is not present in the
Windows 11 list. The three-letter/word folder components therefore vary per run while
`Banana Birthday Basketball` and `bes50nOIMUd` do not.

Contents, decoded offline:

| File | Size | Decoded content |
|---|---|---|
| `Logs.txt` | 288 B | `[Chrome] - Force closing browser before extraction` / `Browser: chrome \| WM Close` / `[Chrome \| Default] No Google account found - skipping full purge` / `Start: chrome` / `[Chrome] - Successfully received V20 key` / `[Edge] - Skipped (too few cookies)` / `Browser: Firefox \| Profiles: Default, Profile 1` |
| `Logs_F.txt` | 51 B | blank line + `Browser: Firefox \| Profiles: Default, Profile 1` |
| `Logs_Firefox.txt` | 145 B | `No logins.json or key4.db \| Firefox - Default` / `The cookie does not exist \| Firefox - Profile 1` / `No logins.json or key4.db \| Firefox - Profile 1` |
| `UserInformation.txt` | 491 B | plain key/value host profile, CRLF-terminated, blank-line separated into four blocks (time/timezone, identity, network, features): `Timezone: (UTC+00:00) Dublin, Edinburgh, Lisbon, London`, `Time: Sat Oct 17 06:01:58 2026`, `Language OS: en-US`, `Username: Admin`, `PC Name: UNSUOWXK`, `OS: Microsoft Windows 11 Pro`, `HWID: 11111111-1111-1111-1111-111111111111`, `IP: 85.203.46.110 ` (trailing space), `Country: United Kingdom (GB)`, `Region: England`, `City: London`, `CPU: Intel Core Processor (Broadwell)`, `Count of CPU cores: 2`, then further CPU/RAM/GPU/screen lines |
| `fgzydmp` | 12 B | base64 `MzEzMDU2NDY=` decoding to the ASCII string `31305646` |
| `shgksjjr` | 332 B | base64 decoding to a 13-line (249-byte) LF-terminated profile block: `HWID: 11111111-1111-1111-1111-111111111111`, `IP: 85.203.46.110`, `IPV6: None`, `Country: United Kingdom`, `Region: England`, `City: London`, `CountryIso: GB`, `Cores: 2`, `Threads: 2`, `Proc: Intel Core Processor (Broadwell)`, `MemInfo: 15.78`, `GPU: NVIDIA GeForce 210`, `Time: 5.39` |
| `bes50nOIMUd` | 756 B | the key store described above; byte-identical to `_internal/whVXSWVwGP/bes50nOIMUd` (both SHA-256 `042f8486105d884596e5f0e6690c1d5a6eebd67500025a828aff7a723eff087f`) |
| `sxhwsurt.zip` | 1,316 B | SHA-256 `3bfaf9e1f4580a63b8a1e357f7b2e078a1eb5acff37fc0139263db341ef36a63`, entropy 7.44 bits/byte over 219 distinct values, first bytes `12 4e e7 12 f8 ce e3 5d 8a 03 a9 6a 20 a9 45 52`. `file` reports plain `data`. There is no `PK\x03\x04` local-header magic and no `PK\x05\x06` end-of-central-directory record, so the `.zip` extension does not correspond to a ZIP container. Repeating-key tests found no key length from 1 to 32 that maps the file into a base64 alphabet or into printable ASCII, so no simple XOR-over-text layer is present. Contents not resolved |
| `Night Sterling.lnk` | 1,350 B | Windows shortcut. Embedded target string `C:\Users\w10analysis\AppData\Local\Programs\Night Sterling\Night-Sterling.exe`, volume/-directory runs `AppData`, `Local`, `Programs`, `NIGHTS~1`, `NIGHT-~1.EXE`, machine id `desktop-embra04`. Written by the installer's application-shortcut step, not by the payload |

The `HWID`, IP address and machine name in the profile files belong to the analysis VM and its egress
address, not to a victim.

#### Plaintext-marker test

`grep -a` over the three executables and the whole `_internal` tree, restricted to the binaries
(evidence documents excluded), found:

| Search term | Present in a binary? |
|---|---|
| `dxpjYdgRVu` | yes, once, in the bootstrap (the CArchive TOC name) |
| `pyi-contents-directory` | yes, twice, in the bootstrap |
| `Inno Setup` | yes, in the installer and in `unins000.exe` |
| `lightwain` | no |
| `ifconfig` | only inside `uuid.pyc` (CPython's own `getnode` fallback) |
| `xylophone`, `dolphin`, `NS_fbrqw`, `Local State`, `MetaMask`, `Exodus`, `Electrum` | no |
| `logins.json`, `key4.db` | only in the dropped file `Logs_Firefox.txt`, which the payload wrote |
| `ETtpR0mJA(`, `dz3t9uulS(`, `CuWZfzb(` | no (they appear only after the archive entry is inflated and the base64 layers are peeled) |

So no command-and-control host, URL path, mutex name or credential-store path is readable in the shipped
files. The browser targets are known from the payload's own log output, and the C2 host is known from the
packet capture and DNS telemetry, not from the binaries.

#### Unresolved, with reasons

1. **The PyArmor container body.** The 29,822-byte encrypted body of the terminal layer (offsets 64..end
   of the decoded `__pyarmor__` argument), and by extension the module bodies that `__pyarmor__` produces,
   are encrypted with PyArmor's own key. Recovering them needs the key schedule inside
   `pyarmor_runtime.pyd`, which is a 643 KB stripped C module; that was not completed in this pass.
   Everything after this boundary is therefore described from bytecode that precedes it, from the
   payload's own dropped files, and from the packet capture.
2. **The decoded attribute paths.** `KJRtooCHilY`, `bcFX38K8jzJK`, `zGfpz7dg0liD`, `NUGeAgeA`,
   `uxkDMHX6R`, `UQO4gfhwoS` and `QmzqexxUlY`-derived paths are assembled from base64 layers and
   identifier concatenation. The call *shapes* are visible in the bytecode, but the concrete module and
   class names they resolve to were not recovered without executing the decoder, which was excluded by
   the analysis constraints.
3. **The `.gui` module ciphertext.** The container layout is established, but no key candidate drawn from
   the two key stores, the file names or standard hashes decrypted any record. The password or master key
   is supplied by code inside the PyArmor container, so this item depends on item 1.
4. **`record_0` and `record_last` of each `.gui` file.** Unaligned to 16 bytes and not CBC; their role
   (wrapped key, path, MAC) is not established.
5. **Identifier-to-file mapping for the nine key-store entries.** Not present in any file; it is in code.
6. **The 89 dead-arithmetic code objects.** Enumerated and classified (see the inventory table) but not
   transcribed individually; each is a numeric-literal pool plus arithmetic predicates returning a
   non-deterministic value, and none reaches a file, registry, process or socket API.
7. **Native bootstrap functions.** Documented above (25 functions of the reachable chain). The other 231
   functions of the 456 in the image are unreached from the entry points or are mingw-w64 CRT and zlib
   support routines; they were not transcribed individually because they carry no string, import or
   constant that is specific to this sample.

### YARA-relevant features

Three groups of features survived testing as discriminators, listed in the order a hunter would meet them.

- **Package identity.** The TOC entry name `dxpjYdgRVu` next to `pyi-contents-directory _internal` and `python314.dll` appears only in this build's bootstrap. The name is random per build, so it is a build indicator, not a family one.
- **The `.gui` container shape.** Thirteen files, each a single base64 run longer than 200 characters starting at offset 0, sizes between 250 KB and 5 MB. Generic for the container, specific to this toolchain.
- **Dropped-file text.** The profile labels `Timezone: (UTC`, `Language OS:`, `PC Name:`, `HWID:`, `Network:`, `Screen:` and the log sentences `Force closing browser before extraction`, `Successfully received V20 key`, `No logins.json or key4.db`, `The cookie does not exist`, `Skipped (too few cookies)`, `No Google account found - skipping full purge`.
- **Path and name patterns.** `%LOCALAPPDATA%\Banana Birthday Basketball\`, two-word subfolder names, the `.gui` extension, the folder name `Night Sterling`, and the `is-*.tmp\Night-Sterling.tmp` self-copy shape.

Non-discriminators, worth listing because they look like indicators and are not: the strings `SetupMutex` and `AppMutex` in the installer are Inno's own RTTI field names for script directives; `PBKDF2`, `ChaCha20`, `ISHA256`, `Shared.EncryptionFunc` in `PACKAGEINFO` are Inno unit names; `lzma1smalldecompressor` is Inno's decompressor; `[PYI-%d:%s]` and `_MEI%08x` are PyInstaller's; `wine_get_version` appears in the Delphi runtimes of many installers.

## Detection

The rules below were run with `yara` 4.5.0 against the three binaries, the thirteen `.gui` files, the nine dropped artefacts and the rest of the local corpus. Each rule names the data source it belongs to.

**File system.** The install layout is the cheapest signal: `%LOCALAPPDATA%\Programs\Night Sterling\` with `_internal` beside the executable, and `%LOCALAPPDATA%\Banana Birthday Basketball\` with two-word subfolders and `Debugging\Logs*.txt` under it. The collected folder names change between runs; the two root names do not.

**File content.** The version resource of the installer states `CompanyName` = `A-SOFTWARE Sp. z o.o.` with `FileDescription` = `Night Sterling` while `Comments` says the installation was built with Inno Setup; that combination is unusual for a genuine build of that vendor's product and matches the stub's own `FileVersion` 1.2.3.1 against the `7.0.0.3` data marker.

**Bundle inventory.** `unins000.dat` parses without decryption and lists every path the installer wrote, so the obfuscated directory names are searchable before any container is opened: the `_internal` children `kxGsflfjHTY`, `ZjfdHROKpms`, `lYYIjaDAdAX`, `NeSwfjQy`, `whVXSWVwGP`, the thirteen `.gui` stores including `kxGsflfjHTY\yCmsQCDy\uTxNnNpZvPO\sjemory.gui`, and the eight-character `.txt` names under `ZjfdHROKpms\WzqAScCTyGE\`. An install whose `_internal` tree pairs `Crypto`, `Cryptodome`, `pyzipper`, `psutil` and `win32\win32crypt.pyd` with randomly named package directories is a shape worth querying on its own; the same combination occurs in legitimate builds, so it is a hunt condition rather than a verdict.

**Process.** A three-generation chain of the same base name (`Night-Sterling.exe` → `is-*.tmp\Night-Sterling.tmp` → `Programs\Night Sterling\Night-Sterling.exe`) followed by `chrome.exe --headless --no-first-run --no-default-browser-check --disable-extensions --disable-popup-blocking --mute-audio` with a `--user-data-dir` under `%TEMP%\HeadlessChrome<digits>` is the strongest runtime signal. A `SeDebugPrivilege` token row on a Python-family process whose command line has no arguments is the companion.

**Registry.** No write is available as a detection point. The read-only pair `Services\Tcpip\Parameters\Hostname` and `…\Domain` by a process under `%LOCALAPPDATA%\Programs\` is a weak, discovery-shaped signal. The uninstall registration `Software\Microsoft\Windows\CurrentVersion\Uninstall\{F77A5A14-6205-4059-9DF8-6BA5110A9380}_is1` is written by an installer, not by the sample's own code path, and appears in the uninstall log rather than in either run's registry events.

**Network.** JA3 `7291ea5e449f2c7b17582541703e549d` to a Cloudflare-fronted host on 443 with four sessions in two pairs about 36 seconds apart, following an `ifconfig.co` lookup, and no HTTP request in cleartext. The JA3 value is shared with any Python TLS client of that configuration, so it should be paired with the destination or the timing pattern.

```yara
rule NS_PyInstaller_Bootstrap_Entry
{
    meta:
        description = "PyInstaller onedir bootstrap carrying the Night-Sterling entry script name"
        author = "Y2GX64"
        date = "2026-12-10"
    strings:
        $toc  = "dxpjYdgRVu" ascii
        $pyi1 = "pyi-contents-directory _internal" ascii
        $pyi2 = "[PYI-%d:%s]" ascii
        $lib  = "python314.dll" ascii wide
    condition:
        uint16be(0) == 0x4d5a and $toc and 1 of ($pyi1, $pyi2) and $lib
}

rule NS_Inno_Setup_Installer_Stub
{
    meta:
        description = "Inno Setup 7.0.0.x stub (generic for the packer)"
        author = "Y2GX64"
        date = "2026-12-10"
    strings:
        $m1 = "Inno Setup Setup Data (7.0.0" ascii
        $m2 = "Inno Setup Messages (" ascii
    condition:
        uint16be(0) == 0x4d5a and all of ($m*)
}

rule NS_PyArmor_Trial_Runtime
{
    meta:
        description = "PyArmor v8+ runtime module with trial license id 000000"
        author = "Y2GX64"
        date = "2026-12-10"
        note = "packer-level indicator, not sample-specific"
    strings:
        $a = "PyArmor v8+ runtime module" ascii
        $b = "pyarmor-vax-000000" ascii
        $c = "i.non-profits" ascii
        $d = "PYARMOR_RKEY" ascii
    condition:
        uint16be(0) == 0x4d5a and 3 of them
}

rule NS_Encrypted_Module_Store
{
    meta:
        description = "container layout of the .gui store: base64 of newline-separated base64 records"
        author = "Y2GX64"
        date = "2026-12-10"
    strings:
        $rec = /^[A-Za-z0-9+\/]{200,}/
    condition:
        filesize > 250000 and filesize < 5000000 and @rec[1] <= 1
}

rule NS_Obfuscated_Entry_Script_Layer
{
    meta:
        description = "base64 chain loader with the decoder and integer-from-bytes helpers"
        author = "Y2GX64"
        date = "2026-12-10"
    strings:
        $d = "ETtpR0mJA(" ascii
        $e = "dz3t9uulS(" ascii
        $f = "CuWZfzb(" ascii
        $g = "ZXhlYyhFVHRwUjBtSkEo" ascii
        $h = "from random import randint as CuWZfzb" ascii
    condition:
        3 of them
}

rule NS_Dropped_Host_Profile
{
    meta:
        description = "UserInformation.txt host profile written by the payload"
        author = "Y2GX64"
        date = "2026-12-10"
    strings:
        $a = "Timezone: (UTC" ascii
        $b = "Language OS:" ascii
        $c = "PC Name:" ascii
        $d = "HWID:" ascii
        $e = "Network:" ascii
        $f = "Screen:" ascii
    condition:
        filesize < 4096 and 5 of them
}

rule NS_Dropped_Browser_Log
{
    meta:
        description = "Logs*.txt browser-collection progress log written by the payload"
        author = "Y2GX64"
        date = "2026-12-10"
    strings:
        $a = "Force closing browser before extraction" ascii
        $b = "Successfully received V20 key" ascii
        $c = "No logins.json or key4.db" ascii
        $d = "The cookie does not exist" ascii
        $e = "Skipped (too few cookies)" ascii
        $f = "No Google account found - skipping full purge" ascii
    condition:
        filesize < 8192 and 3 of them
}
```

| Rule | Fires on | Limit |
|---|---|---|
| `NS_PyInstaller_Bootstrap_Entry` | `Night Sterling\Night-Sterling.exe` only | build-specific: the TOC name changes with every re-pack |
| `NS_Inno_Setup_Installer_Stub` | the installer and `unins000.exe` | packer-level, matches any Inno Setup 7.0.0.x stub |
| `NS_PyArmor_Trial_Runtime` | `pyarmor_runtime_000000\pyarmor_runtime.pyd` | packer-level, any PyArmor v8+ trial runtime |
| `NS_Encrypted_Module_Store` | the thirteen `.gui` files | layout rule; matches other base64-of-base64 stores |
| `NS_Obfuscated_Entry_Script_Layer` | the peeled layer files only | the markers exist only after CArchive extraction and decompression |
| `NS_Dropped_Host_Profile` | `UserInformation.txt` | five of six labels required, so an edited profile can still match |
| `NS_Dropped_Browser_Log` | `Logs.txt` | three of six sentences; `Logs_Firefox.txt` matches 2 of 6 and `Logs_F.txt` 1 of 6, so neither fires |


## MITRE ATT&CK

Rows marked **sandbox** are the report's own Part 2 / Enterprise Matrix V16 mappings. Rows marked **own** are added by this analysis and carry the evidence that supports them. The evidence column states whether the behaviour was observed at runtime or read from code.

| Tactic | Technique | Evidence | Source |
|---|---|---|---|
| Execution TA0002 | T1059 Command and Scripting Interpreter → T1059.003 Windows Command Shell | `C:\Windows\system32\cmd.exe /c "ver"`, win10 process table only; the report names no parent for it | sandbox |
| Execution TA0002 | T1106 Native API (as the child-launch mechanism) | `0x4aa830` in the installer builds a command line and calls `CreateProcessW`; the resulting child is the installed executable, seen in both runs | own, code + runtime |
| Credential Access TA0006 | T1555 Credentials from Password Storage → T1555.003 Credentials from Web Browsers | `Logs.txt`: `[Chrome] - Force closing browser before extraction`, `[Chrome] - Successfully received V20 key`, `[Edge] - Skipped (too few cookies)`, `Browser: Firefox \| Profiles: Default, Profile 1`; observed at runtime, performed by code inside the PyArmor container. The `unins000.dat` inventory shows the means: `_sqlite3.pyd` with `sqlite3.dll` for the browser stores and `win32\win32crypt.pyd` for DPAPI, which is how the unprotect call is reachable although the bootstrap imports no `CRYPT32` | sandbox, capability from the log |
| Credential Access TA0006 | T1552 Unsecured Credentials → T1552.001 Credentials In Files | `Cookies_Chrome_Default.txt` in the win10 file list, `shgksjjr` and `sxhwsurt` under `Banana Birthday Basketball\`; the signature row itself has no indicator | sandbox |
| Discovery TA0007 | T1012 Query Registry | `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Hostname` and `…\Domain`, attributed to the installed process | sandbox |
| Discovery TA0007 | T1082 System Information Discovery | `UserInformation.txt` fields (OS, CPU, cores, RAM, GPU, screen, `HWID`); the two `System\BIOS`/`CentralProcessor` rows belong to `chrome.exe` | sandbox |
| Discovery TA0007 | T1614 System Location Discovery → T1614.001 System Language Discovery | `Control\NLS\Language` open plus `Language OS: en-US` and the `(UTC+00:00) Dublin, Edinburgh, Lisbon, London` line; the key read is also a CPython start-up effect | sandbox |
| Discovery TA0007 | T1016 System Network Configuration Discovery → T1016.001 Internet Connection Discovery | the two `Tcpip\Parameters` queries and the `ifconfig.co` lookup (win11 frames 6, 7, 13) | sandbox |
| Discovery TA0007 | T1124 System Time Discovery | the report maps it from a row attributed to `chrome.exe`; the sample-side evidence is the `Time: Sat Oct 17 06:01:58 2026` line in the written profile | sandbox, with caveat |
| Discovery TA0007 | T1057 Process Discovery | 16 `EnumeratesProcesses` rows against the installed process, and the `WM Close` log line that names a browser window to close. The packaged `psutil\_psutil_windows.pyd` supplies PSAPI and `pdh.dll` enumeration, which is the mechanism the rows are consistent with | own |
| Discovery TA0007 | T1083 File and Directory Discovery | the log lines enumerate Firefox profile directory names `Default` and `Profile 1` and report missing `logins.json`/`key4.db` | own |
| Collection TA0009 | T1005 Data from Local System | the written host profile, the four `Logs*.txt` files and the three generated data files under `Banana Birthday Basketball\` | sandbox |
| Defense Evasion TA0005 | T1027 Obfuscated Files or Information | Inno stub → PyInstaller CArchive → base64 `exec` chain → PyArmor v8+ trial container → `.gui` record stores; read from code | own |
| Defense Evasion TA0005 | T1140 Deobfuscate/Decode Files or Information | `ETtpR0mJA` (base64 decode) plus the XOR-`0xBD` hop in the entry script, and the AES/PKCS7 helper pair at lines 1019 and 1191; read from code, not traced at runtime | own |
| Command and Control TA0011 | T1573 Encrypted Channel | four TLS sessions per run to `lightwain.com` on 443, JA3 `7291ea5e449f2c7b17582541703e549d` with no GREASE values, resolved by a guest DNS query whose second A record was never dialled | own |
| Exfiltration TA0010 | T1041 Exfiltration Over C2 Channel | guest-to-server payload of 3,426 / 3,456 / 5,815 / 2,112 bytes in the two post-collection pairs, no such volume in the `ifconfig.co` session; contents not recovered | own |
| — (capability only) | Reachable but unobserved: T1555.003 DPAPI, T1057/T1489 service and process control, registry writes | Import tables of the packaged modules: `win32\win32crypt.pyd` brings `CryptProtectData`/`CryptUnprotectData` from `CRYPT32.dll` and the CryptoAPI provider set from `ADVAPI32.dll`; `win32\win32api.pyd` brings `RegSetValueExW`, `RegCreateKeyExW`, `RegDeleteKeyExW`, `RegSaveKeyW`; `psutil\_psutil_windows.pyd` brings `AdjustTokenPrivileges`, `OpenSCManagerW`, `ControlService`, `StartServiceA`, `EnumServicesStatusExW`. No call to any of them is recorded in the evidence, so these rows are capability, not behaviour | own, files only |

Techniques deliberately not tagged:

- **T1055 Process Injection.** The `WriteProcessMemory` rows are the Inno self-relaunch, the installer starting its own payload, and Chrome spawning Chrome. No third-party target appears.
- **T1053.005 Scheduled Task and T1047 Windows Management Instrumentation.** No scheduled-task or WMI event is in the report.
- **T1547.001 Registry Run Keys / Startup Folder.** The report records no registry write by any sample process; only a Start Menu `.lnk` was created, which is an installer artifact of the same package. `win32\win32api.pyd` imports the value-writing functions, so the technique is expressible from the bundle, but no auto-start location appears in either run's file or registry events.
- **T1105 Ingress Tool Transfer.** Nothing is downloaded to disk in either run.
- **T1071.001 Web Protocols.** No HTTP request line exists in either capture; assuming a specific application protocol is not supported.
- **T1497 Virtualization/Sandbox Evasion.** The installer's `ntdll!wine_get_version` lookup is the only environment check found, and it is Delphi runtime code; no timing, artifact or debugging check was observed.
- **T1486 Data Encrypted for Impact and T1490 Prevent System Image Recovery.** The AES/PKCS7 calls decrypt data rather than encrypt it, and no shadow-copy or recovery-console command appears.
- **T1560 Archive Collected Data.** `pyzipper`, an AES-encrypted ZIP writer, is present in the bundle inventory, and four TLS sessions carry 3,426 / 3,456 / 5,815 / 2,112 bytes of guest data. No archive file appears in either run's file list, so the packaging step itself is not observed.
- **T1027.009 Obfuscated Files or Information: Embedded Code.** The payload ships as separate `.pyc` modules, a CArchive and `.gui` stores rather than as code embedded in a document or a binary of another type; the layering is already covered by T1027 and T1140.
- **T1489 Service Stop.** `psutil\_psutil_windows.pyd` imports `ControlService`, `OpenSCManagerW` and `StartServiceA`, and the browser log says the browser was force-closed, but no service control operation is recorded against the sample's processes.
- **T1070.004 File Deletion.** `0x4a9d84` deletes files with a retry loop, but the observed targets are the installer's own temporary copies.


## Confidence and limits

**Observed.** The two runs produced the Inno self-relaunch with its `/SL5=` argument, the install tree under `%LOCALAPPDATA%\Programs\Night Sterling\`, the start of the installed executable, the `--headless` Chrome launch with its profile directory under `%TEMP%`, the written host profile and four log files, three generated data files, two read-only registry queries by the installed process, one `ifconfig.co` DNS lookup with its TLS session, and four TLS sessions to `lightwain.com` in two pairs. The `SeDebugPrivilege` token row and the 16 process-enumeration rows belong to the installed process.

**From the code only.** The CArchive layout, the 17-entry table of contents, the entry-script obfuscation chain, the two `cryptography`-shaped helper functions, the PyArmor container header and body size, the `.gui` record layout, both key stores, and the native bootstrap chain in all three binaries. The `unins000.dat` inventory — record structure, 2,157 file and 198 directory names, the extension histogram, the identifier pool and the header strings — came from parsing that file; the capability statements about `win32crypt.pyd`, `win32api.pyd`, `_psutil_windows.pyd` and `_sqlite3.pyd` came from their import tables in the supplied `_internal` tree. None of these were traced during execution: the report contains no module load, memory-map or API-call detail for them, and the file events name 55 `_internal` paths but do not state which process opened them.

**Inferred.** That the four post-collection TLS sessions carry the collected data, from their position after the log entries, their upload-heavy byte balance and the absence of any other network use by the guest. That the `V20 key` mentioned in `Logs.txt` is Chrome's app-bound key, from the name and the surrounding browser lines. That the `bes50nOIMUd` copy under the collected tree came from `_internal` rather than being generated, from the byte-identical SHA-256. That the process-enumeration and `SeDebugPrivilege` rows correspond to closing the browser.

**Not established.** The contents of any of the eight sessions to `lightwain.com`: the embedded key-log material in both captures covers Google sessions only, and no client random from the sample's sessions appears in it. The identity of the code that reads the browser stores, which is inside the PyArmor container. The role of `sxhwsurt` / `sxagaingrt`, whose entropy is 7.44 bits/byte and which has no ZIP header and no repeating-key transformation of length ≤ 32 that produces base64 or printable text. Whether any credential was actually obtained: `Logs_Firefox.txt` reports missing `logins.json` and `key4.db` for both profiles, `Logs_F.txt` does not state a cookie count, and `Cookies_Chrome_Default.txt` was not recovered. Whether the process exited on its own or was stopped by the analysis timeout. Whether the malware, as opposed to the installer, creates a mutex: the report has no kernel-object events at all, and the installer imports no mutex function.

One further limit applies to everything read from the supplied directory rather than from the captures: the uninstall log identifies the install that produced that tree as `C:\Users\w10analysis\AppData\Local\Programs\Night Sterling` on a host named `DESKTOP-EMBRA04`, while both runs installed under `C:\Users\Admin`. The files are the same package, but they are not the bytes the sandbox wrote, and no hash ties the supplied `_internal` content to a run.

Evidence not analysed, with the reason: the 28,202,084-byte overlay of the installer beyond its LZMA block boundaries (decompression was not performed, so the `[Run]`, `[Files]` and `[Setup]` script text is unavailable); the 29,822-byte PyArmor body and the 3,991,856 bytes of `.gui` ciphertext (keys come from code inside the PyArmor body); the 643 KB `pyarmor_runtime.pyd`; the `Memory capture` entries in the file lists (12 win11 rows) and the report's static section beyond the PE facts re-computed from the files; `unins000.exe` was analysed statically and was not executed in either run, so its WinHTTP and registry-write imports describe a capability the uninstaller carries rather than behaviour observed; the nine recovered artefacts' timestamps, which the report does not record; and any host memory or disk image, which was not supplied.


## References

- Microsoft malware naming convention, the `Type:Platform/Family.Variant!suffix` form used in the title: <https://learn.microsoft.com/en-us/defender-xdr/malware-naming>
- MITRE ATT&CK enterprise matrix: <https://attack.mitre.org/matrices/enterprise/>
- Techniques cited: [T1555.003](https://attack.mitre.org/techniques/T1555/003/), [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1012](https://attack.mitre.org/techniques/T1012/), [T1082](https://attack.mitre.org/techniques/T1082/), [T1614.001](https://attack.mitre.org/techniques/T1614/001/), [T1016.001](https://attack.mitre.org/techniques/T1016/001/), [T1005](https://attack.mitre.org/techniques/T1005/), [T1057](https://attack.mitre.org/techniques/T1057/), [T1083](https://attack.mitre.org/techniques/T1083/), [T1027](https://attack.mitre.org/techniques/T1027/), [T1140](https://attack.mitre.org/techniques/T1140/), [T1573](https://attack.mitre.org/techniques/T1573/), [T1041](https://attack.mitre.org/techniques/T1041/)
- PyInstaller bootloader and CArchive documentation: <https://pyinstaller.org/en/stable/>
- Inno Setup command-line parameters, including the internal `/SL5` form: <https://jrsoftware.org/ishelp/index.php?topic=setupcmdline>
- PyArmor documentation: <https://pyarmor.dashingsoft.com/>
- `cryptography` package, cipher and padding API shapes used by the two helpers: <https://cryptography.io/en/latest/hazmat/primitives/ciphers/>
- JA3 fingerprinting: <https://github.com/salesforce/ja3>
- CPython `marshal` and `dis`, the modules used to read the entry script without executing it: <https://docs.python.org/3/library/dis.html>
- YARA: <https://github.com/VirusTotal/yara>
- Ghidra: <https://ghidra-sre.org/>
- Case folder `/home/remnux/malware_analysis/QODER/Gcomplete.PWSWin32!exe_night-sterling/`: `PWSWin32UnknowmFamily!exe_night_sterling_output/` holds `triage.pdf`, `triage_win10.pcapng`, `triage_win11.pcapng`; `PWSWin32UnknownFamily!exe_night-sterling_programs/` holds the submitted installer; `PWSWin32UnknownFamily!exe_night-sterling/` holds the installed tree `Night Sterling/`, the nine recovered artefacts and `ns_rules.yar`; `PWSWin32UnknownFamily!exe_night-sterling_deliverables/` holds the analyst flow chart, `Night-Sterling.drawio.png`

