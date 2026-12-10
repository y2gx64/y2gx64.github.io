---
title: "PWS:Win32/Unknown!exe (GTA V.exe)"
description: "A 252,312-byte 64-bit .NET Framework 4.0 executable named `GTA V.exe`, shipped in `build_2026-11-13.zip` (11.1 MB, 47 entries) beside `Updater.proj` and a bundled Python 3.13 runtime. Its .NET module name is `MSBuild.exe`, its PE header timestamp is 24 June 2022 (can be altered), and it carries a Microsoft Authenticode certificate table that Windows reports as not valid. No earlier build or related family is named in the evidence."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-11-23
---

*Analysis date: 23 November 2026. Triage ran the archive on 18 November 2026 (Windows 10 and Windows 11); the local run was on a Windows 10 VM whose clock read 31 October 2026. The analyst's report (version 1, 20 to 23 November 2026) covers the same archive. This post re-checks that report against the Triage PDF, three packet captures, the Procmon CSV export, the Regshot diff, a Process Explorer snapshot and the sample files, so some details differ from the report. The differences are listed at the end. Network indicators are defanged.*

## Summary

`build_2026-11-13.zip` contains `GTA V.exe`, `Updater.proj` and a `data\bin` folder with a Python 3.13 runtime, a .NET DLL named `_runner.pyd` and a Blender file named `blen.blend`. `GTA V.exe` is a .NET executable whose module name is `MSBuild.exe`. When started, it read `Updater.proj` from its own folder, wrote one Internet Explorer feature-control value, created a 1-byte file `data\bin\_state.pyd`, and started `data\bin\python.exe` with the arguments `- "data\bin\blen.blend"`. The Python process looked up the public IP address through `api.ipify.org`, opened a TLS connection to `185[.]162[.]233[.]6:8443`, received 2,196 bytes, and exited with status 1 about 0.12 s later.

**The chain from the archive to a request for a second-stage Python module was observed in three runs with identical byte counts; execution of that module was not observed in any run.** The decrypted first-stage code names the module `mod-stealc.py` and passes it to `exec`, but the TLS 1.3 traffic was not decrypted, no child process, file write or further connection followed, and the module's content is unknown. No autostart entry, no credential or file collection, and no exfiltration was observed.

| | |
|---|---|
| Sample | `build_2026-11-13.zip`, 11.1 MB (23,194,794 bytes uncompressed, 47 entries). Main executable `GTA V.exe`, 252,312 B, PE32+ x86-64, .NET Framework 4.0 (C#) |
| SHA-256 | Archive: `d51ccc272a34958a0ec7f41ca5bfd615f73c3024f9d2c956455c3aae69417f2c` (Triage PDF, confirmed by local hashing). `GTA V.exe`: `3f0c1313bac92a2e20966ff0819ad0d59da93dea23e6d946713bd82367db066c` (local hashing). The analyst's report lists the archive hash in the `GTA V.exe` row; see the corrections |
| Detection-style name | None. Neither the Triage PDF (tags adware, discovery, spyware; no family) nor the analyst's report gives a malware name, and no Microsoft detection was checked, so the title is descriptive |
| Header timestamp | `GTA V.exe`: 2022-06-24 22:26:18 UTC (can be altered). `_runner.pyd`: 2026-11-13 12:41:07 UTC (can be altered) |
| Environment | Triage sample 261118-n85qqsey7v, `win10v2004-20260911-en` and `win11-20260911-en`, score 6/10. Local Windows 10 VM, user `w10analysis`, with internet access (the server at `185[.]162[.]233[.]6:8443` answered; this was not a simulated internet) |
| Evidence | Triage PDF (9 pages), `triage_win10.pcapng` (1,220 frames, 786.5 s), `triage_win11.pcapng` (440 frames, 792.6 s), `gtav.pcapng` (1,433 frames, 297.0 s), `gtav.CSV` (Procmon export, 50,414 events), `~res-x64.txt` (Regshot, 1,102 changes), `gtavpexp1.txt` (Process Explorer), the sample files, the analyst's PDF report (21 pages) and its screenshots |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **MSBuild project file.** `MSBuild.exe` builds from an XML `.proj` file. A `UsingTask` element can load a .NET assembly and run it as a build task. Here the task assembly is `data\bin\_runner.pyd`, a .NET DLL with a Python-style extension.
- **Renamed system utility.** `GTA V.exe` has the .NET module name `MSBuild.exe`, and Windows records its description as `MSBuild.exe` from `Microsoft Corporation` (MuiCache). With no arguments, MSBuild builds the project file in its working directory, which is why `Updater.proj` is read without a command-line argument.
- **Blender `.blend` file as a container.** A `.blend` file stores named Text blocks. `blen.blend` holds one block named `blen.py`. The code in `Updater.proj` reads the file, finds Text blocks whose names end in `.py` and passes them to `exec`.
- **`python.exe -`.** A lone `-` argument makes Python read its program from standard input. The bootstrap code in `Updater.proj` takes the file path from `sys.argv[1]`, which matches the second argument `data\bin\blen.blend`.
- **`FEATURE_BROWSER_EMULATION`.** A per-executable registry value under `HKCU\...\Internet Explorer\Main\FeatureControl`. Programs that host the Internet Explorer web-browser control write it to select a rendering mode; 11001 (0x2AF9) selects IE11 standards mode.
- **TLS 1.3.** The record contents of the two connections are encrypted and no key log was available, so only sizes, timing and addresses are known.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">GTA V DLSS booster archive at a glance</div><div class="fig-sub">What was observed, in order. The final stage was requested but not observed</div></div><div class="fig-draw" role="img" aria-label="Six steps. One: the archive is opened and GTA V.exe, which has the module name MSBuild.exe, is started. Two: it reads Updater.proj, which loads the task DLL _runner.pyd. Three: it writes the FEATURE_BROWSER_EMULATION value, creates a 1-byte file _state.pyd and starts python.exe with the argument blen.blend. Four: python.exe reads the Python text block in blen.blend and decrypts the stage-2 code. Five: stage 2 looks up the public IP at api.ipify.org and sends a request to 185.162.233.6 port 8443. Six, drawn dashed because it was not observed: execution of the returned module mod-stealc.py."><svg viewBox="0 0 600 372" width="600" height="372" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg" style="font-family:var(--sans);max-width:100%;height:auto"><path d="M11 26 L11 340" fill="none" stroke-width="1" style="stroke:var(--line)"/><circle cx="11" cy="26" r="7" style="fill:var(--bg);stroke:var(--ink-3)" stroke-width="1.2"/><text x="34" y="24" font-size="15" style="fill:var(--ink)">Open the archive, start GTA V.exe</text><text x="34" y="42" font-size="13" style="fill:var(--ink-3)">.NET module name MSBuild.exe; started from Explorer (local run) or by Triage</text><circle cx="11" cy="84" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="84" r="3" style="fill:var(--accent)"/><text x="34" y="82" font-size="15" style="fill:var(--ink)">Read Updater.proj</text><text x="34" y="100" font-size="13" style="fill:var(--ink-3)">UsingTask loads data\bin\_runner.pyd (.NET DLL)</text><circle cx="11" cy="142" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="142" r="3" style="fill:var(--accent)"/><text x="34" y="140" font-size="15" style="fill:var(--ink)">Registry value, _state.pyd, python.exe</text><text x="34" y="158" font-size="13" style="fill:var(--ink-3)">FEATURE_BROWSER_EMULATION\GTA V.exe = 11001; python.exe - "data\bin\blen.blend"</text><circle cx="11" cy="200" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="200" r="3" style="fill:var(--accent)"/><text x="34" y="198" font-size="15" style="fill:var(--ink)">Run the Python text block in blen.blend</text><text x="34" y="216" font-size="13" style="fill:var(--ink-3)">Decrypts and runs a second Python stage (about 3 s after python.exe starts)</text><circle cx="11" cy="258" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="258" r="3" style="fill:var(--accent)"/><text x="34" y="256" font-size="15" style="fill:var(--ink)">Public-IP lookup, then request to 185[.]162[.]233[.]6:8443</text><text x="34" y="274" font-size="13" style="fill:var(--ink-3)">api.ipify.org, then TLS: 1,000 B sent, 2,196 B received, python.exe exits with status 1</text><circle cx="11" cy="316" r="7" style="fill:var(--bg);stroke:var(--ink-3);stroke-dasharray:3 3" stroke-width="1.2"/><text x="34" y="314" font-size="15" style="fill:var(--ink-3)">Execution of mod-stealc.py</text><text x="34" y="332" font-size="13" style="fill:var(--ink-3)">Named in the code. No child process, file write or connection followed in any run</text></svg></div></figure>

The analyst's own flow chart (Figure 1 of the report) follows. It labels the `api.ipify.org` step "geolocation" and ends with the module running in memory; both points are corrected below.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Analyst flow chart</div><div class="fig-sub">Figure 1 of the analyst's report, as drawn</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/analyst-flow-chart.png" alt="Vertical flow chart. User executes GTA V.exe, GTA V.exe executes Updater.proj, GTA V.exe runs Updater.proj, _runner.pyd runs data\bin\python.exe, python code extracted and executed from blender.blend, retrieves geolocation from api.ipify.org, retrieves computer details and stores them in a string with v, n and ip fields and encodes it in base64, retrieves file mod-stealc.py from the 185.162.233.6 port 8443 jorkeamcrkge path, mod-stealc.py runs in memory" width="342" height="912" loading="lazy" /></div></figure>

## Indicators of compromise

### Files

Full paths. `w10analysis` is the lab user and the local run started from `C:\Users\w10analysis\Desktop\build_2026-11-13\`. Both Triage runs used `C:\Users\Admin\Documents\build_2026-11-13\` with the same file names and listed the archive as `C:\Users\Admin\AppData\Local\Temp\build_2026-11-13.zip` (the argument of `Explorer.exe /idlist`). No file was downloaded: the module requested by stage 2 was not written to disk in any run.

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\Users\w10analysis\Desktop\build_2026-11-13\data\bin\_state.pyd` | Dropped | Not recorded (1 byte written; content not read) | Created by `GTA V.exe` (Procmon: `CreateFile` with `OverwriteIf` at 6:12:53.804, `WriteFile` offset 0, length 1 at 6:12:53.806, about 20 ms before `python.exe` was created). Not in the archive. Appears as a ProcDot node in the analyst's Figure 6 but is not listed in the report's tables. Purpose not established. Not listed by Triage |
| `C:\Users\w10analysis\Desktop\build_2026-11-13\GTA V.exe` | Pre-existing | SHA-256 `3f0c1313bac92a2e20966ff0819ad0d59da93dea23e6d946713bd82367db066c` | The sample as launched (also `C:\Users\Admin\Documents\build_2026-11-13\GTA V.exe` in Triage). 252,312 B, .NET module name `MSBuild.exe`, Microsoft certificate table present and reported not valid. Extracted by the user from the archive |
| `C:\Users\w10analysis\Desktop\build_2026-11-13\Updater.proj` | Pre-existing | SHA-256 `ea4fe6c6c35fec0e0cd9fd4eb2f20228205d26979ff1b5b2788d0e201506b365` | 9,284-byte MSBuild project: `UsingTask LoadAndRun` from `data\bin\_runner.pyd` and a base64 `BootstrapCode` property. Opened and read by `GTA V.exe` in Procmon |
| `C:\Users\w10analysis\Desktop\build_2026-11-13\data\bin\_runner.pyd` | Pre-existing | SHA-256 `dad9ca5a71864aefa77e69144ad0e438de699fccecaeadc918d90f7e50b5068b` | 31,744-byte 32-bit .NET DLL (assembly `_runner` 0.0.0.0, no strong name, 18 methods). Queried by `GTA V.exe` at 6:12:53.66, 6:12:55.52 and 6:12:55.69. Code was not decompiled. Role as the `LoadAndRun` task comes from `Updater.proj` |
| `C:\Users\w10analysis\Desktop\build_2026-11-13\data\bin\blen.blend` | Pre-existing | SHA-256 `6d43ba0eb18c0313b7b36cdffabcde8739231ccc06a6c64934e610561c0b5542` | 348,998-byte Blender 5.0 container (header `BLENDER17-01v0502`). One Text block `blen.py` (3,235 B, SHA-256 `319c684e77a482aae5177e43119e11759ddb17c1f52d02d0e0d547cb6707fd5f`). Opened by `python.exe` at 6:12:54.365 |
| `C:\Users\w10analysis\Desktop\build_2026-11-13\data\bin\python.exe` | Pre-existing | SHA-256 `d932e5e2f324d57f392e8fd063dcf6d0185be8a664c57c6d24e7762ed02c28ca` | Python 3.13 interpreter started by `GTA V.exe`. Named like the stock embeddable distribution; not compared with an upstream hash |
| `C:\Users\Admin\AppData\Local\Temp\build_2026-11-13.zip` | Pre-existing | SHA-256 `d51ccc272a34958a0ec7f41ca5bfd615f73c3024f9d2c956455c3aae69417f2c` | The archive as Triage opened it (`Explorer.exe /idlist,,…`). Source in the analyst's report: `hxxps[:]//github[.]com/inunuatob1981/GTA5-DLSS5-Booster` (the repository was not accessed for this post) |

Excluded: the other 40 files under `data\bin\` (including `python313.zip`, `python313.dll`, `libcrypto-3.dll`, `libssl-3.dll`, `sqlite3.dll`, the `.pyd` extension modules, `python.cat`, `pythonw.exe` and `zstandard\`). They carry the names, sizes and `2026-11-01 17:20` timestamps of a stock Python 3.13 embeddable runtime plus a zstandard package; they were not compared against upstream hashes, so they are listed as bulk third-party files, not as verified-benign. Also excluded: Triage's nine `memory/<PID>-…-memory.dmp` entries per run (sandbox memory dumps of `GTA V.exe`, not files written by the sample). No exfiltration bundle, no harvested-data file, no ransom note and no self-copy was observed.

### Registry

| Key | Value | Purpose |
|---|---|---|
| `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BROWSER_EMULATION\GTA V.exe` (local, Procmon 6:12:53.803 and Regshot) | REG_DWORD `11001` (`0x00002AF9`) | Selects IE11 mode for the executable name `GTA V.exe`. Written by `GTA V.exe`. Triage records the same value under `\REGISTRY\USER\S-1-5-21-338007942-693956180-937915117-1000\Software\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BROWSER_EMULATION\GTA V.exe` (Windows 11) and `\REGISTRY\USER\S-1-5-21-2091445952-3649787497-104050984-1000\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BROWSER_EMULATION\GTA V.exe` (Windows 10). This is the only registry write attributed to the sample by Triage. Not an autostart key |
| `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\5.0\Cache\Content\CachePrefix`, `…\Cookies\CachePrefix`, `…\History\CachePrefix` | REG_SZ (empty), `Cookie:`, `Visited:` | Written by `GTA V.exe` at 6:12:55.58 to 6:12:55.59 after `WININET.dll` and `MLANG.dll` were probed. Default WinINet cache prefixes created when the web-browser control starts. OS side effect, not configuration by the sample |
| `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-3777368691-943496736-2945925315-1001\\Device\HarddiskVolume3\Users\w10analysis\Desktop\build_2026-11-13\GTA V.exe` (also under `ControlSet001`) | Binary timestamp | Execution trace written by Windows (Background Activity Moderator) |
| `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched\C:\Users\w10analysis\Desktop\build_2026-11-13\GTA V.exe` | REG_DWORD `0x00000001` | Execution trace written by Windows |
| `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store\C:\Users\w10analysis\Desktop\build_2026-11-13\GTA V.exe` | Binary | Execution trace written by Windows |
| `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache\C:\Users\w10analysis\Desktop\build_2026-11-13\GTA V.exe.FriendlyAppName` and `.ApplicationCompany` | `MSBuild.exe` and `Microsoft Corporation` | Execution trace written by Windows. Shows the file's version-info description, which identifies the file as MSBuild (also under `…-1001_Classes`) |

Persistence: the Regshot diff (keys added 35, deleted 1; values added 935, modified 130, deleted 1) contains no `Run`, `RunOnce`, `Winlogon`, service-image or `TaskCache` entry for the sample. The 35 added keys are .NET 3.0 service `Linkage` keys, shell `BagMRU`, `Bags` and `ComDlg` keys, `QtProject` keys and one `OpenSavePidlMRU\txt` key. A search of the Procmon CSV found no `RegCreateKey` event for the `Linkage` keys, so their creator is not attributed. The `QtProject`, `OpenSavePidlMRU` and `Bags` entries are consistent with a Qt file dialog opened by an analysis tool, not with the sample (inferred). The Autoruns output was not analysed.

### Mutexes

Not recorded in the evidence used for this post. Triage lists none, and Procmon, Regshot and Process Explorer do not record mutex creation. `GTA V.exe` was not decompiled and stage 2 contains no mutex call.

### Command lines

```text
C:\Windows\Explorer.exe /idlist,,C:\Users\Admin\AppData\Local\Temp\build_2026-11-13.zip
C:\Windows\System32\rundll32.exe C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {9aa46009-3ce0-458a-a354-715610a075e6} -Embedding
"C:\Users\Admin\Documents\build_2026-11-13\GTA V.exe"
"data\bin\python.exe" - "data\bin\blen.blend"
"C:\Users\w10analysis\Desktop\build_2026-11-13\GTA V.exe"
"data\bin\python.exe" - "data\bin\blen.blend"
```

Lines 1 to 4 are the Triage process tree, identical in both runs (lines 1 and 2 are Windows shell processes started when the archive is opened). Lines 5 and 6 are the local run from Procmon (`Process Start` PID 5644, parent Explorer PID 3124, and `Process Create` PID 8260, parent PID 5644). Line 6 ran with the working directory `C:\Users\w10analysis\Desktop\build_2026-11-13\`. `GTA V.exe` was started without arguments; the project file was found by name in the working directory.

### Network

Indicators are defanged.

| Indicator | Role |
|---|---|
| `185[.]162[.]233[.]6:8443` (TCP, TLS 1.3) | Server that `python.exe` connected to in all three runs. The first-stage code builds the URL `hxxps[:]//185[.]162[.]233[.]6:8443/jorkeamcrkge/<encrypted-text>` and sends HTTP Basic credentials, a Firefox 132 User-Agent and a request for the file name `mod-stealc.py`. Certificate validation is disabled in the code. A reverse lookup returned the name `alex`. Ownership and reputation were not checked |
| `jorkeamcrkge` | Fixed URL path prefix (from the code, not visible in the capture because of TLS) |
| `op` / `hFihRjYbJK7tirvct264` | Basic-authentication user and password, and the string used to derive the key (from the code) |
| `api.ipify.org` (`104[.]26[.]13[.]205`, `104[.]26[.]12[.]205`, `172[.]67[.]74[.]152`) | Public-IP lookup service queried by `python.exe`. A legitimate service; the lookup is the behaviour, not the host |
| `8.8.8.8:53`, `192.168.122.x`, `10.127.x.x` | Resolver and lab or sandbox addresses. Not indicators |
| `c.pki.goog` (`172[.]217[.]76[.]94:80`, Triage Windows 10), `ocsp.verisign.com`, `crl.verisign.com`, `ocsp.digicert.com`, `crl3.digicert.com`, `www.intel.com`, `certificates.intel.com`, `subca.ocsp-certum.com` and other certificate-revocation hosts | Certificate-status lookups by Windows. Procmon records no `GTA V.exe` or `python.exe` connection to them. Not indicators |
| `mobile.events.data.microsoft.com`, `4[.]145[.]79[.]80`, `4[.]145[.]79[.]82`, `20[.]184[.]175[.]16`, `172[.]212[.]113[.]197`, `150[.]171[.]28[.]10`, `www.google.com`, `dns.google` | Windows, Chrome and background traffic (the sandbox browser and the OS). Procmon attributes TCP connects to `150.171.28.10` and `172.212.113.197` to `chrome.exe`. Not attributed to the sample |

### Packet correlation

Frame numbers are per capture. "Local" is `gtav.pcapng`, "W10" is `triage_win10.pcapng`, "W11" is `triage_win11.pcapng`. Times are seconds from the start of each capture. The local pcap and Procmon clocks agree: the Procmon `TCP Connect` to `104.26.13.205` at 6:12:57.042 matches the SYN in Local frame 1102 at 118.467 s, so `GTA V.exe` started at about 111.9 s.

| Frames | Endpoint | Bytes | Step |
|---|---|---|---|
| Local 1085–1097 (112.6 s to 118.0 s) | None attributable to the sample | Not summed | 2 to 5. Retransmitted FINs from existing connections, STP and ARP only |
| Local 1098–1101 (118.41 s to 118.45 s) | `8.8.8.8:53`, `A api.ipify.org` (query sent twice) | 4 DNS frames | 6. Answer `104.26.13.205`, `172.67.74.152`, `104.26.12.205` |
| Local 1102–1118 (118.47 s to 118.88 s) | `104.26.13.205:443`, client port 50145, SNI `api.ipify.org` | 17 frames, 5,278 B on the wire (736 B payload sent, 3,553 B received) | 6. Procmon attributes it to `python.exe` PID 8260 |
| Local 1119–1139 (118.88 s to 119.69 s) | `185.162.233.6:8443`, client port 50146, ClientHello 517 B | 16 frames, 4,107 B on the wire (1,444 B up, 2,663 B down; TCP payload 1,000 B sent, 2,196 B received) | 7. Server data in frames 1127 (1,391 B frame), 1134 (309 B), 1136 (657 B); server FIN in 1137; client RST in 1139. Procmon attributes it to `python.exe` PID 8260 (sends 517, 80 and 403 B; receives 1,337, 255 and 603 B) |
| Local 1140–1143 (120.06 s to 120.41 s) | `8.8.8.8:53`, PTR for `6.233.162.185.in-addr.arpa` | 4 DNS frames | Not attributed. Reverse lookups were also made for `104.26.13.205`, `8.8.8.8`, `142.250.4.94` and a multicast address, which is consistent with name resolution in the capture tool (inferred). Answer: `alex` |
| W10 768–787 (72.48 s to 72.68 s) | `api.ipify.org` resolved by DNS (frame 768), then `172.67.74.152:443` | Not summed | 6. Client payload 736 B, server 3,553 B, as in the local run |
| W10 788–803 (72.68 s to 72.82 s) | `185.162.233.6:8443`, client port 49887 | Client payload 1,000 B, server 2,196 B | 7. Frame sizes 1,384 + 61, 309 and 657 B (MSS 1300 instead of 1360 splits the first record) |
| W11 102–123 (197.57 s to 197.84 s) | `api.ipify.org`, `104.26.13.205:443` | Same payload sizes | 6 |
| W11 124–139 (197.85 s to 198.02 s) | `185.162.233.6:8443`, client port 49923 | Client payload 1,000 B, server 2,196 B | 7. Same frame sizes as W10 |
| Local 1145 onward; W10 804 onward; W11 140 onward | Microsoft, Google and certificate hosts | Not summed | Not the sample. No further connection to `185.162.233.6` in any capture |

### Cross-run consistency

Identical in the local run and both Triage runs: the process chain (`GTA V.exe` with no arguments, then `"data\bin\python.exe" - "data\bin\blen.blend"` as its child); the registry value `FEATURE_BROWSER_EMULATION\GTA V.exe` = 11001; the order of events (public-IP lookup, then the connection to `185[.]162[.]233[.]6:8443`, with the two connections 0.16 s (W10), 0.23 s (W11) and 0.41 s (local) apart); and the byte counts on the second connection (1,000 B sent, 2,196 B received, with the same record sizes of 309 and 657 B).

Different: the user (`Admin` against `w10analysis`), the SIDs, the PIDs, the folder (`Documents` against `Desktop`), and which `api.ipify.org` address was used (`172.67.74.152` in Triage Windows 10, `104.26.13.205` in Triage Windows 11 and the local run, which is a DNS answer rotation). The first record is split differently (MSS 1360 locally, 1300 in Triage). The identical lengths do not show identical content, because the content is encrypted. Triage lists the same `memory/…` dumps for both runs; the local run produced none. The `_state.pyd` file was observed locally only, because Triage does not list files written under the sample's own folder.

### Other indicators

- First-stage code strings: variable names `ptkl`, `xagidb`, `bqzem`, `ssnuywfijg`, `gneltyxl`, `kgoagnbcjq`; stage-2 names `znpaxvij`, `mhpus`, `yqnnwmdl`, `_myip`, `_fetch`, `coghih`, `lkppdfv`. Randomised, so they are weak indicators.
- Stage-2 request fields (from the code): the string `<file name>|v=<volume serial as decimal>|n=<64-bit random number>|ip=<public IP>`, XOR-encrypted with a SHA-256 counter stream and base64-encoded into the URL path. PBKDF2-HMAC-SHA256 with 4,096 iterations and the 16-byte salt `a67a7bbf0e9975724165e2dc2ff676a3` derives the key from `hFihRjYbJK7tirvct264`. In the local run the volume serial reported by Procmon was `B4F6-7E71`, which the code would send as `3036053105`; this is a lab value.
- Stage-2 request headers: `User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0`, `Accept: text/html,application/xhtml+xml`, and `Authorization: Basic` for `op:hFihRjYbJK7tirvct264`. These were not seen on the wire (TLS).
- TLS fingerprints from the local capture: client JA3 `8a9d5d0f12f7d43ee3af1c51d2998d99`, server JA3S `15af977ce25de452b96affa2addb1036` (Local frame 1127). Both fields come from Wireshark's dissector.
- The analyst stored the archive's files with `.bnuy` extensions in the analysis folder (`GTA V.bnuy`, `blen.bnuy`); this is a lab handling convention, not a sample property.

## Execution flow

### 1. Delivery

The analyst's report states the archive came from the GitHub repository `hxxps[:]//github[.]com/inunuatob1981/GTA5-DLSS5-Booster` and lists the repository's many `gta-v-*` topic tags and a profile with one repository as indicators. The repository, its creation date and its history were not re-checked. The screenshots do not show the account's creation date, so the report's statement that the account was "freshly made" cannot be confirmed from them. In Triage, `Explorer.exe /idlist,,C:\Users\Admin\AppData\Local\Temp\build_2026-11-13.zip` opened the archive. Locally, `Explorer.EXE` created and wrote files under the `build_2026-11-13` folder at 6:12:39 to 6:12:40, consistent with extraction. The archive's download is not in any capture. No network activity in this window that can be attributed to the sample.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Repository topic tags</div><div class="fig-sub">Figure 2 of the analyst's report</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/github-tags.png" alt="Blue topic tags on a GitHub repository page: gta-v-4k, gta-v-ai, gta-v-booster, gta-v-dll, gta-v-dlss, gta-v-dlss5, gta-v-download, gta-v-enhanced, gta-v-fps, gta-v-framegen, gta-v-gaming, gta-v-graphics, gta-v-mod, gta-v-modding, gta-v-nvidia, gta-v-pc, gta-v-performance, gta-v-rtx, gta-v-upscaling, gta-v-windows" width="358" height="211" loading="lazy" /></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Repository owner profile</div><div class="fig-sub">Figure 3 of the analyst's report</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/github-profile.png" alt="GitHub profile of user inunuatob1981 showing one repository, GTA5-DLSS5-Booster, described as a drop-in NVIDIA DLSS 5 upgrade package for GTA V, one star, and 1,377 contributions in the last year" width="707" height="285" loading="lazy" /></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Contents of data\bin</div><div class="fig-sub">Figure 4 of the analyst's report. Python 3.13 runtime files with the modified date 11/1/2026</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/data-bin-listing.png" alt="File Explorer listing of libffi-8.dll, libssl-3.dll, LICENSE.txt, pyexpat.pyd, python.cat, python.exe, python3.dll, python313._pth, python313.dll, python313.zip, pythonw.exe, select.pyd, sqlite3.dll and unicodedata.pyd, all modified 11/1/2026 8:20 AM" width="685" height="390" loading="lazy" /></div></figure>

### 2. Launch of `GTA V.exe`

Locally, `Explorer.EXE` (PID 3124) started `"C:\Users\w10analysis\Desktop\build_2026-11-13\GTA V.exe"` at 6:12:50.498 (PID 5644). Procmon shows lookups for `GTA V.exe.config`, `GTA V.INI`, `MSBuild.rsp` and `MSBuild.exe` in the same folder (all `NAME NOT FOUND`) and enumeration of `HKLM\SOFTWARE\Microsoft\MSBuild\ToolsVersions\2.0`, `3.5` and `4.0`. Static facts: PE32+ x86-64, .NET Framework 4.0, C#, header timestamp 2022-06-24 22:26:18 UTC; module name `MSBuild.exe` (ILSpy); a 10,136-byte Authenticode table whose signer is `Microsoft Corporation` (issuer `Microsoft Code Signing PCA 2011`, certificate valid 2021-09-02 to 2022-09-01); Windows reports "This digital signature is not valid" and Triage reports "Codesign digest Mismatch". Whether the file differs from a genuine `MSBuild.exe` was not checked, because no reference copy was available. No network activity in this window (Local frames 1085–1097 contain no sample traffic).

<figure class="art-fig"><div class="fig-head"><div class="fig-title">File information in Detect It Easy</div><div class="fig-sub">Figure 11 of the analyst's report</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/die-file-info.png" alt="Detect It Easy output for PE64: operating system Windows (Server 2003) AMD64 64-bit GUI, linker Microsoft linker 48.00, compiler Visual C#, language C#, library .NET v4.0.30319, debug data PDB file link 7.0" width="532" height="175" loading="lazy" /></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Module name in ILSpy</div><div class="fig-sub">Figure 13 of the analyst's report</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/ilspy-module-name.png" alt="ILSpy metadata table 00 Module showing RID 1, token 00000001, name MSBuild.exe, for the assembly GTA V 4.0.0.0 targeting .NETFramework v4.0" width="1393" height="224" loading="lazy" /></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Digital signature details</div><div class="fig-sub">Figure 12 of the analyst's report. The file is shown under the analyst's .bnuy name</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/signature-details.png" alt="Windows Digital Signature Details dialog for GTA V.bnuy: This digital signature is not valid. Signer Microsoft Corporation, signing time Friday, June 24, 2022 6:09:46 PM" width="546" height="354" loading="lazy" /></div></figure>

### 3. `Updater.proj` is read and the task DLL is referenced

`GTA V.exe` opened and read `Updater.proj` at 6:12:52.68 and again at 6:12:53.05, and queried `data\bin\_runner.pyd` at 6:12:53.66. The project declares `<UsingTask TaskName="LoadAndRun" AssemblyFile="data\bin\_runner.pyd" />`, a `BootstrapCode` property with 8,812 base64 characters, and a default target `Run` that calls `LoadAndRun` with `PythonExe="$(RootDir)data\bin\python.exe"`, `BlendPath="$(RootDir)data\bin\blen.blend"` and `Bootstrap="$(BootstrapCode)"`. Decoded, `BootstrapCode` starts with 6 characters of non-code text (`Vx82Kq`) and then 6,603 bytes of Python (SHA-256 `602e678892b9ecc783a7a546153ddee09fa6a4e5ebee7cd2683095bfd89eaad3` after removing the prefix). The Python reads the `.blend` file given as `sys.argv[1]`, accepts it if it begins with `BLENDER` (otherwise it tries zstandard decompression), parses the Blender schema, collects every Text block whose name ends in `.py`, and runs the text with `exec`. How `_runner.pyd` passes this code to `python.exe` was not observed (the `-` argument indicates standard input) because the DLL was not decompiled. No network activity in this window.

### 4. Registry value, `_state.pyd` and `python.exe`

At 6:12:53.803, `GTA V.exe` set `HKCU\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BROWSER_EMULATION\GTA V.exe` to 11001. At 6:12:53.804 it created `data\bin\_state.pyd` and wrote 1 byte. At 6:12:53.824 it created `python.exe` (PID 8260) with the command `"data\bin\python.exe" - "data\bin\blen.blend"`; `Conhost.exe` (PID 5776) first appears at 6:12:53.860. From 6:12:54.5 `GTA V.exe` loaded font-link and Internet Settings values, probed `Microsoft.mshtml.dll` and `WININET.dll`, and wrote the WinINet cache prefixes, which indicates a web-browser control being created in its own process. The analyst's report describes a window that searches for an update and offers an "update" button; no screenshot of the window is in the evidence, so the window was not verified here. Triage records, for `GTA V.exe`, `SeDebugPrivilege` in `AdjustPrivilegeToken`, `SetWindowsHookEx` twice, process enumeration, and a `WriteProcessMemory` into the `python.exe` it started (Windows 11: PID 5344 into 5504; Windows 10: PID 1068 into 5192). The data written is not shown. No network activity in this window.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Registry value in ProcDot</div><div class="fig-sub">Figure 5 of the analyst's report. PID 5756 is the ProcDot node for the sample's process</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/procdot-registry-value.png" alt="ProcDot graph with a red edge from process node 5756 to a yellow registry node HKCU\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BROWSER_EMULATION\GTA V.exe" width="959" height="153" loading="lazy" /></div><div class="fig-cap">The node ID 5756 differs from the Procmon PID 5644 for the same process; ProcDot labels thread-owner nodes separately. The mapping was not checked.</div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">_state.pyd and python.exe in ProcDot</div><div class="fig-sub">Figure 6 of the analyst's report</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/procdot-state-pyd-python.png" alt="ProcDot graph with a CREATE FILE edge from process node 5756 to the file C:\Users\w10analysis\Desktop\build_2026-11-13\data\bin\_state.pyd and a CREATE PROCESS edge to python.exe PID 8260" width="848" height="260" loading="lazy" /></div><div class="fig-cap">The report's text mentions the process creation but not the <code>_state.pyd</code> file shown here.</div></figure>

### 5. `python.exe` runs the Python text block

`python.exe` read `python313._pth`, `python313.zip` and `blen.blend` (6:12:54.365), then loaded `_hashlib.pyd`, `libcrypto-3.dll`, `_socket.pyd`, `select.pyd`, `_ssl.pyd`, `libssl-3.dll`, `_bz2.pyd`, `_lzma.pyd`, `_ctypes.pyd`, `libffi-8.dll` and `unicodedata.pyd`. The Text block `blen.py` was extracted with the bootstrap's own parser and matches the analyst's `blen.py` byte for byte. It holds a 2,652-character base64 string, a 32-byte key and the line `exec(compile(kgoagnbcjq(ssnuywfijg.b64decode(ptkl), xagidb), '<x>', 'exec'))`, where `kgoagnbcjq` XORs the data with a SHA-256 counter stream. Decrypting the string without executing it gives the 1,989-byte stage-2 script, identical to the analyst's `stage2_decrypted.py` (SHA-256 `b27ee0a7cc96d9a645b3e952a9252eab4061b1ba9919223f446762d3611dde64`). The stage-2 script is described in the next steps. No network activity in this window (Local frames 1085–1097).

### 6. Public-IP lookup

Stage 2 calls `urllib.request.urlopen("https://api.ipify.org", timeout=6)` inside a `try` block and keeps the result as the `ip` field; on failure the field stays empty. Procmon shows `python.exe` connecting to `104.26.13.205:443` at 6:12:57.042, about 3.2 s after it started. Network activity in this window: Local frames 1098–1118 (W10 768–787, W11 102–123). The service returns the caller's public IP address as text; no location lookup is present in the code.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">api.ipify.org in Wireshark</div><div class="fig-sub">Figure 8 of the analyst's report (Local frames 1100 to 1115)</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/wireshark-ipify.png" alt="Wireshark packet list: DNS query and response for api.ipify.org at 118.44 s, TCP handshake to 104.26.13.205 port 443, a TLS Client Hello with SNI api.ipify.org in frame 1105, Server Hello in frame 1107 and Application Data records" width="1124" height="330" loading="lazy" /></div></figure>

### 7. Request to `185[.]162[.]233[.]6:8443`

Stage 2 sleeps 1.0 to 2.9 s, builds the string `mod-stealc.py|v=<volume serial>|n=<random>|ip=<public IP>`, encrypts and base64-encodes it, requests `/jorkeamcrkge/<encoded>` with the Basic credentials and a Firefox User-Agent, decrypts the reply with a key derived from the serial and random number, decodes it as UTF-8 and runs it with `exec` in a copy of its globals. Procmon shows the TCP connect to `185.162.233.6:8443` at 6:12:57.456, and sends of 517, 80 and 403 bytes and receives of 1,337, 255 and 603 bytes. The 517 B is a TLS ClientHello; the 403 B record is the size of the request. The server's three data records and a FIN followed (Local frames 1127, 1134, 1136, 1137). The reply content was not decrypted. Network activity in this window: Local frames 1119–1139 (W10 788–803, W11 124–139).

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Connection to 185.162.233.6 in Wireshark</div><div class="fig-sub">Figure 10 of the analyst's report, filter ip.addr == 185.162.233.6 (Local frames 1119 to 1139)</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Unknown!exe_GTAV/wireshark-c2.png" alt="Wireshark packet list filtered on ip.addr == 185.162.233.6: SYN, SYN ACK, ACK, TLS Client Hello of 571 bytes in frame 1122, Server Hello of 1391 bytes in frame 1127, application data of 457 bytes sent in frame 1129, 309 bytes received in frame 1134, 657 bytes received in frame 1136, FIN from the server in frame 1137 and RST from the client in frame 1139" width="1180" height="401" loading="lazy" /></div></figure>

### 8. End of the Python process

`python.exe` exited at 6:12:58.299 with `Exit Status: 1` (user time 0.36 s, kernel time 0.53 s), about 0.12 s after the last receive, and about 0.03 s after the client RST (frame 1139 at 119.69 s). Status 1 is the status Python returns after an unhandled exception. The code has no handler around the request to `185[.]162[.]233[.]6`, so an HTTP error status or a decoding error would produce it; the exception type was not observed, so the cause is not established. No child process, no file write, no registry write and no further connection by `python.exe` appears in Procmon, and Triage lists none in either run. `GTA V.exe` continued to run until 6:14:18.818 (exit status 1, user time 31.2 s, kernel time 13.3 s); Process Explorer later shows it at 23.48 % CPU. What `GTA V.exe` did in that time, and what ended it, were not established. No network activity in this window attributable to the sample.

### Sandbox tags and heuristics reviewed

- **Score 6/10, tags adware, discovery, spyware; "Shows suspicious behavior".** No family or detection name was given. The adware and spyware tags both rest on one signature; see the next item.
- **"Modifies Internet Explorer settings" (adware, spyware; T1112).** Attributed to `GTA V.exe`. The write occurred, but it is the per-executable `FEATURE_BROWSER_EMULATION` value (11001) that applications hosting the Internet Explorer control write for themselves. No home page, proxy, search or security setting was changed in the Regshot diff. The value does not show adware or spyware behaviour. The analyst's own conclusion that adware cannot be concluded is consistent with this.
- **"Looks up external IP address via web service" (discovery; T1016.001).** Supported. Process attributed in Procmon: `python.exe`. Frames Local 1098–1118. The sandbox lists no process for it.
- **"Suspicious use of WriteProcessMemory".** Attributed to `GTA V.exe` into the `python.exe` it started. The bytes written are not shown, `python.exe` is the sample's own child, and no foreign process was written to. Not confirmed as injection.
- **"Suspicious use of AdjustPrivilegeToken" (SeDebugPrivilege).** Attributed to `GTA V.exe`. The privilege adjustment is recorded; no use of the privilege was observed. Procmon does not record it.
- **"Suspicious use of SetWindowsHookEx" (twice) and "EnumeratesProcesses".** Both attributed to `GTA V.exe`. A GUI process hosting a web-browser control makes hook and window calls in normal operation. No keystroke capture or process-list output was observed. Not established.
- **"Codesign digest Mismatch" and "Unsigned PE".** The mismatch matches Windows' "not valid" dialog for the Microsoft certificate on `GTA V.exe`. The sandbox lists no target for "Unsigned PE", so which files it refers to is unknown; `_runner.pyd` was not checked for a certificate table.
- **Triage `memory/…-memory.dmp` entries.** Memory dumps of `GTA V.exe` made by the sandbox, not files written by the sample.
- **`rundll32.exe … SHCreateLocalServerRunDll {9aa46009-3ce0-458a-a354-715610a075e6} -Embedding` and `Explorer.exe /idlist`.** Windows shell processes started when Triage opens the archive. Nothing links them to the sample.
- **`c.pki.goog` in Triage Windows 10.** A certificate-status host queried by Windows. Not attributed to the sample.
- **`mod-stealc.py` as a file name.** The name contains `stealc`, but only the name was observed. No credential or browser-data access, and no module content, was observed in any run.

## Reverse engineering notes

Static work was limited to what is needed to explain the chain; `GTA V.exe` and `_runner.pyd` were not decompiled.

- **Container and parser.** `blen.blend` is a plain Blender file (header `BLENDER17-01v0502`, not zstandard-compressed). Running only the parsing half of the `Updater.proj` bootstrap on it returns exactly one Text block, `blen.py`, whose SHA-256 equals the analyst's extracted copy. The report states the code was extracted "using AI"; the local check reproduces it with the file's own parser.
- **Stage 1 (`blen.py`).** `ptkl` is the encrypted stage-2 script in base64 (2,652 characters), `xagidb` is a 32-byte raw key, and `kgoagnbcjq` XORs data with `SHA-256(key || counter_le64)` blocks. The key is not base64-decoded, as the report states. `bqzem` (24 characters) is assigned and never used.
- **Stage 2.** Derives a 32-byte key with PBKDF2-HMAC-SHA256 (4,096 iterations, fixed 16-byte salt) from `hFihRjYbJK7tirvct264`; reads the C: volume serial through `GetVolumeInformationW`; builds `name|v=…|n=…|ip=…`; encrypts it with the same XOR stream; requests `/jorkeamcrkge/<base64>` with certificate checks disabled (`CERT_NONE`, `check_hostname = False`); decrypts the reply with `SHA-256(key || "|v|n")` as the stream key; `exec`s it.
- **What the request carries.** Per the code: a file name, the C: volume serial number, a 64-bit random number and the public IP. No document, credential or browser data is read by stage 2.
- **Not done.** No YARA rule was written or tested. `_runner.pyd` was not decompiled, so how it starts `python.exe`, how it supplies the bootstrap, and the `WriteProcessMemory` seen by Triage are not explained. The file `_state.pyd` is not explained.

## Detection

- **File:** a `GTA V.exe` with a Microsoft certificate table that Windows reports as not valid, the .NET module name `MSBuild.exe` and the version-info description `MSBuild.exe` next to `Updater.proj`; a `.proj` with `UsingTask … AssemblyFile="data\bin\_runner.pyd"` and a `BootstrapCode` property; a `.pyd` file that is a .NET assembly (PE with a CLI header, not a native Python extension); a `.blend` file whose Text block is Python; `python.exe` inside the same folder tree. A 1-byte `data\bin\_state.pyd` created at launch.
- **Registry:** `FEATURE_BROWSER_EMULATION` value named after an executable that is not a browser, set to 11001 by a process whose image description is `MSBuild.exe`. This alone is weak, because legitimate applications write the same value. No autostart key was observed.
- **Process:** an executable whose version info says `MSBuild.exe` but whose file name does not, started from a user folder (Desktop, Documents, Downloads) and launching `python.exe` from a relative `data\bin\` path with the arguments `-` and `data\bin\blen.blend`. Python started by a .NET host that is not `MSBuild.exe` under its usual name and path.
- **Network:** a Python process that queries `api.ipify.org` and then opens TLS to `185[.]162[.]233[.]6:8443`, with 1,000 B sent and 2,196 B received (client JA3 `8a9d5d0f12f7d43ee3af1c51d2998d99` for this Python build). The URL path prefix `/jorkeamcrkge/` is visible only after TLS inspection. No YARA rule was written or tested for this post.

## MITRE ATT&CK

| Tactic | Technique | Evidence |
|---|---|---|
| Defense Evasion | T1112 Modify Registry (in Triage's matrix) | `FEATURE_BROWSER_EMULATION\GTA V.exe` = 11001. Weak: see the heuristics review |
| Discovery | T1016 System Network Configuration Discovery and T1016.001 Internet Connection Discovery (in Triage's matrix) | `api.ipify.org` lookup by `python.exe` (Local frames 1098–1118) |
| Defense Evasion | T1127.001 Trusted Developer Utilities Proxy Execution: MSBuild. Analyst mapping, not in Triage's matrix | `GTA V.exe` (MSBuild module) read `Updater.proj` and the `UsingTask` loaded `_runner.pyd` (Procmon 6:12:52.68 to 6:12:53.66). The report names this LOLBAS technique |
| Defense Evasion | T1036.003 Rename System Utilities. Analyst mapping, not in Triage's matrix | MuiCache `FriendlyAppName` `MSBuild.exe`, ILSpy module name `MSBuild.exe`, Process Explorer description `MSBuild.exe`, file name `GTA V.exe` |
| Execution | T1059.006 Python. Analyst mapping, not in Triage's matrix | `"data\bin\python.exe" - "data\bin\blen.blend"` |
| Defense Evasion | T1027 Obfuscated Files or Information and T1140 Deobfuscate/Decode Files or Information. Analyst mappings | Python embedded in a `.blend` Text block; stage 2 stored as an XOR-stream-encrypted base64 string (decrypted locally without execution) |
| Discovery | T1082 System Information Discovery. Analyst mapping, from the code only | `GetVolumeInformationW` for the C: serial in stage 2. The call was not observed in Procmon |
| Command and Control | T1071.001 Web Protocols. Analyst mapping | TLS to `185[.]162[.]233[.]6:8443` (Local frames 1119–1139); HTTP request semantics from the code only |
| Execution | T1204.002 User Execution: Malicious File. Analyst mapping | `GTA V.exe` started by Explorer; describes the lab launch, not a confirmed delivery method |

Not tagged: T1105 Ingress Tool Transfer and T1620 Reflective Code Loading (stage 2 requests a module and runs it with `exec`, but receipt and execution were not shown); T1055 Process Injection (the `WriteProcessMemory` is into the sample's own child and its content is not shown); T1134 Access Token Manipulation (the `SeDebugPrivilege` adjustment is recorded without use); T1056 Input Capture (the hook calls are consistent with a GUI host; no capture seen); T1057 Process Discovery (Triage's flag is unexplained); T1547 Boot or Logon Autostart Execution (no autostart entry in Regshot; Autoruns not analysed); T1041 Exfiltration Over C2 Channel, T1005, T1555 and T1217 (no collection or upload observed; the request carries only a file name, a serial, a random number and the public IP, per the code); T1573 Encrypted Channel (TLS is standard; the XOR layer is from the code only).

## Confidence and limits

**Observed.** In the local run and both Triage runs: `GTA V.exe` (module name `MSBuild.exe`) started `python.exe` with `- "data\bin\blen.blend"`; the `FEATURE_BROWSER_EMULATION\GTA V.exe` = 11001 write; the public-IP lookup to `api.ipify.org`; and a TLS connection to `185[.]162[.]233[.]6:8443` with 1,000 B sent and 2,196 B received. Locally: `Updater.proj` and `_runner.pyd` accessed by `GTA V.exe`, the 1-byte `_state.pyd`, the `blen.blend` read by `python.exe`, and `python.exe` exiting with status 1 about 0.12 s after the server's last record. No further process, file, registry or network activity by `python.exe` after that, and no autostart entry in the Regshot diff.

**From the code only.** Everything about stage 1 and stage 2 that is not visible on the wire: the decryption method, the key derivation, the contents of the request (file name, serial, random number, public IP), the Basic credentials and User-Agent, disabled certificate validation, and `exec` of the reply. These were read from `blen.py` and from the stage-2 text decrypted locally without execution (SHA-256 identical to the analyst's copy). The task DLL `_runner.pyd` and `GTA V.exe` were not decompiled.

**Inferred.** That `_runner.pyd` passes `Updater.proj`'s bootstrap to `python.exe` through standard input (from the `-` argument and the bootstrap's use of `sys.argv[1]`). That the `python.exe` exit status 1 followed an unhandled exception in stage 2. That the server at `185[.]162[.]233[.]6:8443` is the one the analyst calls C2 because stage 2 requests its module from it. That the registry value comes from a web-browser control hosted in `GTA V.exe`'s process.

**Not established.** What `185[.]162[.]233[.]6:8443` returned (the traffic is TLS 1.3 and no key log exists), so whether `mod-stealc.py` was delivered, and what it would do. Why `python.exe` exited with status 1. The purpose of `_state.pyd`. The content of the window described in the report, and whether `GTA V.exe` differs from a genuine `MSBuild.exe` beyond the invalid signature. What `GTA V.exe` did during its 88 s of run time after `python.exe` exited, and why it consumed 31.2 s of user CPU. Who owns `185[.]162[.]233[.]6` and whether it still serves content. Whether the repository named in the report still hosts the archive. Evidence not analysed: the 31 MB Procmon `.PML` (only the CSV export was read), the `before-gtav.hivu` and `after-gtav.hivu` snapshots (not parsed; Regshot used instead), the Autoruns output, Triage's memory dumps and static sections beyond the PDF summary, the GitHub repository itself, and any decryption of the TLS traffic. The local VM clock (31 October 2026) is earlier than the sample's file timestamps (13 November 2026), so local times in this post are VM time and were aligned to the pcap only by matching events.

### Corrections to earlier reports

| Earlier report | What the data shows |
|---|---|
| File-attributes table (Table 4) gives `GTA V.exe` the SHA-256 `d51ccc272a34958a0ec7f41ca5bfd615f73c3024f9d2c956455c3aae69417f2c` | That is the SHA-256 of `build_2026-11-13.zip` (Triage PDF and local hashing). `GTA V.exe` is `3f0c1313bac92a2e20966ff0819ad0d59da93dea23e6d946713bd82367db066c`. The TLSH values in the table were not re-checked |
| `api.ipify.org` "retrieves geolocation" (flow chart, Table 3, text) | The service returns the caller's public IP address. Stage 2 uses it as the `ip=` field. No location data is requested |
| The delay "is just buying time to extract and upload the user's data to the C2 server" | No data upload was observed. The request carries a file name, the C: volume serial, a random number and the public IP, per the code. No collection of user files, credentials or browser data was observed in any run |
| After retrieval the module is "executed in memory leaving no artifacts behind" | Retrieval and execution were not observed. `python.exe` exited with status 1 about 0.12 s after the server's last record and started no process, wrote no file and made no further connection |
| Stage 1 "decoded the hardcoded key using base64" | The base64 string is the encrypted stage-2 script. The 32-byte key `xagidb` is a raw byte string and is not base64-decoded. The script is decrypted with a SHA-256 counter-stream XOR |
| Table 1 lists the command `…\python.exe` with the remark "Start python interpreter" | The command line is `"data\bin\python.exe" - "data\bin\blen.blend"` (Procmon, both Triage runs). The launch of `GTA V.exe` itself is not listed. Table 1 uses the local path (`w10analysis`) and Table 2 uses a Triage Windows 10 SID, without saying so |
| Registry table: the `FEATURE_BROWSER_EMULATION` value "modifies how webpages are displayed … commonly used by adware" | The value is written per executable name by programs that host the Internet Explorer control, and no browser setting was changed. The report's conclusion that adware cannot be concluded matches this |
| The IOC section for dropped files is empty and the report text lists only files read by `python.exe` | `data\bin\_state.pyd` was created by `GTA V.exe` (visible in the report's Figure 6 but not in its text) |
| The repository owner's profile "is a freshly made account" | The screenshot shows one repository, one star and 1,377 contributions in the last year, and no account creation date. The claim cannot be confirmed from the evidence |
| The file `blen.blend` is called "Blen.blender" and "blender.blend" in the table, text and flow chart | The file name is `blen.blend` (Procmon, Triage, `Updater.proj`) |

*Sources: Triage report 261118-n85qqsey7v (PDF, 9 pages), `triage_win10.pcapng`, `triage_win11.pcapng`, `gtav.pcapng`, `gtav.CSV` (Procmon export), `~res-x64.txt` (Regshot), `gtavpexp1.txt` (Process Explorer), the sample files in `build_2026-11-13`, `blen.py`, `stage2_decrypted.py`, and the analyst's PDF report with its screenshots.*

## References

- Analyst report, "gtav-DLSS-booster", version 1, 20 to 23 November 2026.
- Triage report: `hxxps[:]//tria[.]ge/261118-n85qqsey7v/behavioral1` and `…/behavioral2`.
- LOLBAS project, Msbuild: `hxxps[:]//lolbas-project[.]github[.]io/lolbas/Binaries/Msbuild/`.
- Repository named in the analyst's report: `hxxps[:]//github[.]com/inunuatob1981/GTA5-DLSS5-Booster` (not accessed).
