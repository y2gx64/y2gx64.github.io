---
title: "Ransom:Win32/Cryptolocker!exe(cryptolocker-2014-1002)"
description: "A 257,024-byte PE32 .NET Framework (CLR v2.0.50727) executable protected with Confuser v1.9.0.0. The header timestamp is 2014-01-20 10:25:57 UTC and can be altered. Its version information reads Microsoft Windows Auto Update; its window title reads CryptoLocker. The evidence used here does not establish a relation to other builds."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-12-03
---

*Analysis date: 2026-12-03. Static analysis of one binary, with local lab records, two Triage sandbox runs and three packet captures. No sample code was executed during the static analysis.*

## Summary

The sample is a .NET file-encrypting ransomware program. Its code derives a 10-character host identifier from the Windows `MachineGuid`, installs a copy of itself in `%APPDATA%` with two autostart values, requests an RSA public key over HTTP, encrypts files with 75 listed extensions on fixed, removable and network drives, and displays a window that demands payment. The runtime evidence shows the installation, the autostart values, the self-copy, a second instance and, in the local lab, four HTTP requests to `cabin.su`.

**No file encryption was observed; the code explains this by a simulated internet reply that was accepted as the public key and then failed to parse as a status number.** The encryption, payment, decryption and removal paths are therefore described from the code only. No genuine server response is available.

| | |
|---|---|
| Sample | `CryptoLocker_2014_1002.exe`, 257,024 bytes |
| SHA-256 | `5291232b297dfcb56f88b020ec7b896728f139b98cef7ab33d4f84c85a06d553` |
| Detection-style name | `Ransom:Win32/Cryptolocker!exe` is converted from the case label `RansomwareWin32Cryptolocker!exe`. It is not a checked Microsoft detection. The label says `Win32`; the file is a .NET (MSIL) assembly |
| Header timestamp | 2014-01-20 10:25:57 UTC (can be altered) |
| Environment | Local Windows 10 x64 VM with a simulated internet; Triage Windows 10 2004 and Windows 11 x64 |
| Evidence | The binary; Procmon log, Regshot comparison, Autoruns save, Process Explorer list, screenshots and packet capture from the local VM; Triage report PDF and two Triage packet captures |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **.NET (MSIL) assembly.** A program stored as intermediate language and compiled at run time. Native disassemblers do not interpret its method bodies.
- **Confuser.** A .NET protector. In this file it encrypts resources and constants, replaces calls with runtime-built delegates, flattens control flow and adds anti-debug and anti-dump routines.
- **Hybrid encryption.** File contents are encrypted with a symmetric cipher (AES); the symmetric key is encrypted with a public key (RSA) so that only the holder of the private key can recover it.
- **Run and RunOnce.** Registry keys whose values are started at user logon. A `*` prefix on a RunOnce value also applies it in Safe Mode.
- **Delete on reboot.** `MoveFileEx` with a null destination records the file in `PendingFileRenameOperations`; Windows removes it at the next start.
- **Simulated internet.** The lab answers every DNS name and HTTP request itself. Its replies are not attacker data.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">Execution overview</div><div class="fig-sub">Dashed outline and the label "code only": stage not observed in the runtime evidence</div></div><div class="fig-draw">
<svg viewBox="0 0 640 666" role="img" aria-label="Ten stages of execution, from unpacking to removal" style="width:100%;height:auto;font:13px sans-serif"><rect x="70" y="6" width="500" height="48" rx="6" fill="none" stroke="var(--ink-3)" stroke-width="1.6" stroke-dasharray="7 5"/><text x="86" y="26" fill="var(--ink)" font-weight="600">1. Unpack in memory (Confuser)</text><text x="86" y="44" fill="var(--ink-3)">resources, constants, anti-debug</text><text x="556" y="26" fill="var(--ink-3)" text-anchor="end">code only</text><path d="M320 54 V68 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="72" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="92" fill="var(--ink)" font-weight="600">2. Host ID, registry keys, autostart</text><text x="86" y="110" fill="var(--ink-3)">HKCU Software\&lt;ID&gt;, Run, RunOnce</text><path d="M320 120 V134 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="138" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="158" fill="var(--ink)" font-weight="600">3. Self-copy to %APPDATA% and restart</text><text x="86" y="176" fill="var(--ink-3)">taskkill; original set to be deleted on reboot</text><path d="M320 186 V200 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="204" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="224" fill="var(--ink)" font-weight="600">4. Server selection and public key request</text><text x="86" y="242" fill="var(--ink-3)">cabin.su; HTTP GET</text><path d="M320 252 V266 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="270" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="290" fill="var(--ink)" font-weight="600">5. Second instance (watchdog)</text><text x="86" y="308" fill="var(--ink-3)">at least two processes kept running</text><path d="M320 318 V332 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="336" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="356" fill="var(--ink)" font-weight="600">6. Status request</text><text x="86" y="374" fill="var(--ink-3)">encrypt only on reply 1 or 0</text><path d="M320 384 V398 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="402" width="500" height="48" rx="6" fill="none" stroke="var(--ink-3)" stroke-width="1.6" stroke-dasharray="7 5"/><text x="86" y="422" fill="var(--ink)" font-weight="600">7. File encryption</text><text x="86" y="440" fill="var(--ink-3)">AES-128 per file, RSA-wrapped key</text><text x="556" y="422" fill="var(--ink-3)" text-anchor="end">code only</text><path d="M320 450 V464 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="468" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="488" fill="var(--ink)" font-weight="600">8. Ransom window and wallpaper request</text><text x="86" y="506" fill="var(--ink-3)">wallpaper change itself not observed</text><path d="M320 516 V530 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="534" width="500" height="48" rx="6" fill="none" stroke="var(--ink-3)" stroke-width="1.6" stroke-dasharray="7 5"/><text x="86" y="554" fill="var(--ink)" font-weight="600">9. Payment submission and waiting</text><text x="86" y="572" fill="var(--ink-3)">Bitcoin, MoneyPak, Ukash</text><text x="556" y="554" fill="var(--ink-3)" text-anchor="end">code only</text><path d="M320 582 V596 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="600" width="500" height="48" rx="6" fill="none" stroke="var(--ink-3)" stroke-width="1.6" stroke-dasharray="7 5"/><text x="86" y="620" fill="var(--ink)" font-weight="600">10. Decryption and removal</text><text x="86" y="638" fill="var(--ink-3)">private key from server</text><text x="556" y="620" fill="var(--ink-3)" text-anchor="end">code only</text></svg>
</div></figure>

A dashed outline marks a stage that was read from the code and not observed at runtime. For stage 1, the process ran, but the in-memory unpacking itself is not visible in the evidence used.

## Indicators of compromise

### Files

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\Users\w10analysis\AppData\Roaming\750569DBD0.img` | Downloaded | SHA-256 `f0a3eec2709682107edae2372e8984e15bd3b2b7e3de9878ba76cd69cc556ce0` | Reply to the wallpaper request from `cabin.su`. The content is the 258-byte default page of the simulated internet, so the hash is a lab artifact. The path pattern is the indicator |
| `C:\Users\w10analysis\AppData\Roaming\750569DBD0.exe` | Dropped | SHA-256 `5291232b297dfcb56f88b020ec7b896728f139b98cef7ab33d4f84c85a06d553` | Self-copy, local VM |
| `C:\Users\Admin\AppData\Roaming\52B87B2FC5.exe` | Dropped | Same SHA-256, as reported by Triage (file not available) | Self-copy, Triage Windows 10 |
| `C:\Users\Admin\AppData\Roaming\611F174BC2.exe` | Dropped | Same SHA-256, as reported by Triage (file not available) | Self-copy, Triage Windows 11 |
| `C:\Users\w10analysis\Desktop\CryptoLocker_2014_1002.exe` | Modified | Same SHA-256; MD5 `829dde7015c32d7d77d8128665390dab`; SHA-1 `a4185032072a2ee7629c53bda54067e0022600f8` | The launched original. Hidden attribute set (code); scheduled for deletion on reboot (observed) |
| `C:\Windows\System32\taskkill.exe` | Pre-existing | Not recorded | Ships with Windows; used to terminate the original |

Paths built by the code but not observed: `%APPDATA%\<ID>.bmp` (converted wallpaper) and `<original file path>.tmp` (temporary ciphertext, renamed over the original). No ransom-note file is written by the code. No exfiltration bundle was observed, and the code contains no file upload. Bulk files left out of the table: 13 files that Triage Windows 10 lists in the Chrome profile. They belong to the browser in the sandbox and are given here for completeness:

```text
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\5a9cdf63-43df-42ef-9459-3c386147e9eb.tmp
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\Network\ee91ec5e-7564-41f4-82ec-e106bd9ee0a9.tmp
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\6c4024ee-544b-4ee9-acbb-57852bcd4667.tmp
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Crashpad\settings.dat
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\Service Worker\ScriptCache\index-dir\temp-index
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\eab763ad-55a0-4dfa-b08f-17f38fba0fb0.tmp
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\914db205-c56f-4fd5-83e4-246a606723ba.tmp
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\495091c8-5aa8-4670-afcd-39f62e621f21.tmp
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\Code Cache\js\index-dir\temp-index
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\Network\4cf629fe-23fd-46b9-b459-f063f276ae60.tmp
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\Network\706575de-8364-42b4-a562-506da1397a78.tmp
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\BrowsingTopicsState
C:\Users\Admin\AppData\Local\Google\Chrome\User Data\GrShaderCache\data_1
```

Triage Windows 11 lists only the self-copy.

### Registry

`<ID>` is `750569DBD0` in the local VM. SID of the local user: `S-1-5-21-3777368691-943496736-2945925315-1001`.

| Key | Value | Purpose |
|---|---|---|
| `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` | `750569DBD0` = `C:\Users\w10analysis\AppData\Roaming\750569DBD0.exe` | Autostart (observed) |
| `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce` | `*750569DBD0` = `C:\Users\w10analysis\AppData\Roaming\750569DBD0.exe` | Autostart, also in Safe Mode (observed) |
| `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\750569DBD0\Files` | `(Default)` = empty; per encrypted file: name = full path, REG_DWORD = 344 | Encrypted-file list. Only the default value was present |
| `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\750569DBD0\Keys` | `(Default)` = empty | Key store (observed) |
| `...\SOFTWARE\750569DBD0\Keys` | `Public` = REG_SZ, 518 bytes: the simulated internet HTML page | Server public key. The data is a lab artifact (observed) |
| `...\SOFTWARE\750569DBD0\Keys` | `Wallpaper` = REG_BINARY, 258 bytes: the same HTML page | Wallpaper image from the server (observed) |
| `...\SOFTWARE\750569DBD0\Keys` | `Private` | Server private key after payment (code only) |
| `HKCU\Control Panel\Desktop` | `WallpaperStyle` = 0 | Wallpaper change (code only) |
| `HKLM\SYSTEM\ControlSet001\Control\Session Manager` (also `CurrentControlSet`) | `PendingFileRenameOperations` = `\??\C:\Users\w10analysis\Desktop\CryptoLocker_2014_1002.exe`, empty destination | Delete original on reboot (observed) |
| `\REGISTRY\USER\S-1-5-21-681733028-2344970462-962213935-1000\...\CurrentVersion\Run` and `RunOnce` | `52B87B2FC5`, `*52B87B2FC5` = `"C:\\Users\\Admin\\AppData\\Roaming\\52B87B2FC5.exe"` (as printed by Triage) | Autostart, Triage Windows 10 |
| `\REGISTRY\USER\S-1-5-21-4077919521-2131189092-3796306753-1000\...\CurrentVersion\Run` and `RunOnce` | `611F174BC2`, `*611F174BC2` = `"C:\\Users\\Admin\\AppData\\Roaming\\611F174BC2.exe"` (as printed by Triage) | Autostart, Triage Windows 11 |

Registry reads that Triage attributes to sample processes (reads, not changes; no code in the sample requests them):

| Key | Value | Purpose |
|---|---|---|
| `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters` | `Hostname`, `Domain` queried | Original and copy; consistent with name resolution in the framework |
| `\REGISTRY\USER\<SID>\Control Panel\International\Geo` | `Nation` queried | Original; consistent with framework or shell activity |

Operating-system side effects, not set by the sample's code: `HKLM\SOFTWARE\Microsoft\Tracing\` keys `750569DBD0_RASAPI32`, `750569DBD0_RASMANCS`, `CryptoLocker_2014_1002_RASAPI32`, `CryptoLocker_2014_1002_RASMANCS` (each with `EnableFileTracing` 0, `EnableAutoFileTracing` 0, `EnableConsoleTracing` 0, `FileTracingMask` `0xFFFF0000`, `ConsoleTracingMask` `0xFFFF0000`, `MaxFileSize` `0x00100000`, `FileDirectory` `%windir%\tracing`); background activity moderator (`bam`) entries; Compatibility Assistant `Store` entry for the original path; `MuiCache` `FriendlyAppName` = `Microsoft Windows Auto Update`; `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SlowContextMenuEntries` written by the original and the copy (shell activity).

### Mutexes

| Name | Source |
|---|---|
| `CryptoLocker` | From the code (`0x0040ea58`). Not recorded at runtime; the tools used do not list mutexes |

A second, unnamed mutex is also created.

### Command lines

Local VM (Procmon), then Triage Windows 10, then Triage Windows 11:

```text
"C:\Users\w10analysis\Desktop\CryptoLocker_2014_1002.exe"
"C:\Users\w10analysis\AppData\Roaming\750569DBD0.exe"
"taskkill" /F /IM CryptoLocker_2014_1002.exe

"C:\Users\Admin\AppData\Local\Temp\CryptoLocker_2014_1002.exe"
"C:\Users\Admin\AppData\Roaming\52B87B2FC5.exe"
"taskkill" /F /IM CryptoLocker_2014_1002.exe

"C:\Users\Admin\AppData\Local\Temp\CryptoLocker_2014_1002.exe"
"C:\Users\Admin\AppData\Roaming\611F174BC2.exe"
"taskkill" /F /IM CryptoLocker_2014_1002.exe
```

The second instance of the copy (local PID 4700) used the same command line as the first.

### Network

| Indicator | Role |
|---|---|
| `cabin.su` | First server name; the only one contacted over HTTP in the local VM |
| `wrax.ru` | Second server name |
| `icals.ru`, `hips.su`, `yot.su` | Fallback names, tried when both of the first two fail to resolve |
| `GET /<344 Base64 characters>` over TCP port 80, no `User-Agent` header | Request format |
| `192.168.122.10` (DNS, HTTP, SMB file share), `www.inetsim.org`, `Server: INetSim HTTP Server` | Lab infrastructure. Not an indicator |
| `client.wns.windows.com`, `mobile.events.data.microsoft.com` (TLS, local capture); Microsoft, Google and certificate hosts (Triage captures) | Windows and browser traffic. Not indicators |

### Packet correlation

Local capture `cryptolocker_2014_1002.pcapng` (victim `192.168.122.205`, server `192.168.122.10:80`). Request types are inferred from order and code, because the request body is RSA encrypted.

| Frames | Endpoint | Bytes | Step |
|---|---|---|---|
| 741–742 | DNS `cabin.su` → `192.168.122.10` | 68 + 84 | Server selection |
| 744–753 (request 747) | source port 50221 | 1,386 | Public key request |
| 756–764 (request 759) | source port 50222 | 1,308 | Status request |
| 766–775 (request 769) | source port 50223 | 1,362 | Wallpaper request |
| 776–786 (request 779) | source port 50224 | 1,440 | Status request of the second instance |

| Triage capture | Frames | Content |
|---|---|---|
| `triage_win10.pcapng` | 996–999, 1026 | First queries for `cabin.su` and `wrax.ru` (NXDOMAIN) |
| `triage_win10.pcapng` | 1955–2872, 3048–3049 | `cabin.su`, `wrax.ru`, `icals.ru`, `hips.su` (NXDOMAIN) and `yot.su` (server failure) |
| `triage_win10.pcapng` | 3053–5787 | Repeated `cabin.su` queries (177 queries in total); a further `wrax.ru`–`yot.su` sequence near frame 3200 |
| `triage_win11.pcapng` | 6–15 | One query each for the five names |
| `triage_win11.pcapng` | 103–967 | Repeated `cabin.su` queries (261 in total); a further sequence at frames 351–363 |

### Cross-run consistency

| Property | Local VM | Triage Windows 10 | Triage Windows 11 |
|---|---|---|---|
| Host identifier | `750569DBD0` | `52B87B2FC5` | `611F174BC2` |
| Self-copy, `taskkill`, `Run`, `RunOnce\*` | Yes | Yes | Yes |
| Server names resolved | `cabin.su` (answered by the lab) | all five, no address | all five, no address |
| HTTP requests | 4 | none | none |
| File encryption | Not observed | Not observed | Not observed |

Triage repeats `cabin.su` queries at a mean interval of 4.99 s (Windows 10, 177 queries) and 3.40 s (Windows 11, 261 queries).

The local capture was recorded inside the guest (a Windows `\Device\NPF_` adapter), so it and Procmon use the same clock. The local Procmon log and the local packet capture nevertheless do not record the same source ports (50223–50226 against 50221–50224) and their clocks differ by about 5.1 s, although request order and sizes match. They are treated as records of separate executions. Times in this post are from Procmon unless a frame number is given. A Process Explorer list from the local VM shows `750569DBD0.exe` as PID 2368 with child PID 408; those identifiers do not appear in the Procmon log and the list has no recorded time.

### Other indicators

- Window title `CryptoLocker`; heading `Your personal files are encrypted!`; demand `300 USD / 300 EUR`.
- Version information: `Microsoft Windows Auto Update`, `Microsoft Windows Auto Update.exe`, version 1.0.0.0, `Copyright ©  2013`.
- Assembly GUID `cfefd6f2-f8aa-45fa-bab9-3522be66bf82`; attribute `Confuser v1.9.0.0`.
- Window texts, verbatim, under Reverse engineering notes, Embedded resources.
- Embedded Bitcoin address `18CJpdtdK1i5T6HvS2r6MrLZWkDW84NuKo`. It is a designer default that the code replaces with a server-supplied address.
- Embedded RSA-2048 public key (see Reverse engineering notes).
- Console string `Public already exsits`.

## Execution flow

Times are UTC on 2026-10-31 from the local Procmon log. "Network" states whether network activity occurred in the step's window.

### 1. Start and in-memory unpacking

- **Code:** `0x0043fdde`, `0x0040205c`, `0x00402a84`, `0x004023a4`, `0x0040267c`, `0x00418744`, `0x00418998`.
- **Evidence:** read from the code.
- **Network:** not established.

The delivery method is not established: the file was started by hand in each run.

The module initializer decrypts the constant pool, hooks resource resolution to load a hidden resource DLL from memory, and starts the anti-debug and anti-dump routines. `Main` (`0x00415358`) then creates `Form1`, whose `Load` handler (`0x0040ea58`) drives the following steps.

### 2. Host identifier, registry keys and autostart

- **Code:** `0x00412a3c` (identifier), `0x00411ec4` (installation).
- **Evidence:** observed (13:12:38.936, PID 5948).
- **Network:** none by this process in the Procmon log.

The identifier is the first 10 hex characters of SHA-1 over the AES-128-CBC encryption of `MachineGuid`. With the lab `MachineGuid` `615847be-d041-4218-b350-999a7017292d`, the algorithm gives `750569DBD0`, which matches the observed name. The process creates `Keys` and `Files` under `HKCU\Software\750569DBD0` and sets both autostart values before the copy exists on disk.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Autostart values</div><div class="fig-sub">ProcDot, local VM</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2014-1002/procdot-autostart.png" alt="Process graph showing the Run and RunOnce values for 750569DBD0 being set, next to RAS tracing keys" width="1191" height="340"></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">State keys</div><div class="fig-sub">ProcDot, local VM</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2014-1002/procdot-registry-keys.png" alt="Registry nodes for the Keys and Files default values under HKCU SOFTWARE 750569DBD0" width="581" height="160"></div></figure>

### 3. Self-copy, restart from `%APPDATA%` and deletion of the original

- **Code:** `0x00411ec4`.
- **Evidence:** observed (13:12:48.96 to 51.794).
- **Network:** no TCP connection by the original; it loaded `winhttp`, `rasapi32` and `rasman` libraries before it was terminated.

After `Sleep(10000)` the process copies itself to `%APPDATA%\750569DBD0.exe` (written 13:12:49.857), starts the copy (PID 8260, 50.246), schedules the original for deletion on reboot (50.262) and runs `taskkill` (PID 4808, 50.290).

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Self-copy</div><div class="fig-sub">ProcDot, local VM</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2014-1002/procdot-self-copy.png" alt="File node for 750569DBD0.exe in the AppData Roaming folder" width="629" height="122"></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Start of the copy</div><div class="fig-sub">ProcDot, local VM</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2014-1002/procdot-child-process.png" alt="Process graph: CryptoLocker_2014_1002.exe PID 5948 creates 750569DBD0.exe PID 8260" width="757" height="287"></div></figure>

### 4. Server selection

- **Code:** `0x004124f0`.
- **Evidence:** DNS observed (local frames 741–742; Triage captures).
- **Network:** yes.

`cabin.su` and `wrax.ru` are tried first, then `icals.ru`, `hips.su` and `yot.su`. If none resolves, `cabin.su` is returned. In Triage no name resolved, and the repeated `cabin.su` queries that follow are consistent with the HTTP routine, which repeats without delay after a `WebException` (`0x00412bb0`).

### 5. Public key request

- **Code:** `0x00413308`, `0x00412d34`, `0x00412bb0`.
- **Evidence:** request and registry write observed (PID 8260, 51.862 to 52.919; frames 744–753).
- **Network:** yes.

The reply is stored in `Keys\Public` without validation. In the lab this is an HTML page.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">First request and the simulated reply</div><div class="fig-sub">TCP stream 14 of the local capture</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2014-1002/wireshark-follow-stream.png" alt="HTTP GET to cabin.su with a long Base64 path and a 200 reply containing the INetSim default HTML page" width="991" height="523"></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Keys\Public data</div><div class="fig-sub">ProcDot, local VM: REG_SZ, 518 bytes, HTML text</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2014-1002/procdot-keys-public.png" alt="Registry data view of Keys Public showing REG_SZ entries of length 518 that begin with an HTML tag" width="979" height="203"></div></figure>

### 6. Watchdog and second instance

- **Code:** `0x00411d84`, `0x004123fc`.
- **Evidence:** second process observed (PID 4700, 53.381, child of PID 8260). The watchdog loop itself is from the code.
- **Network:** none attributable to the thread.

Once a public key is stored, a thread starts another instance whenever fewer than two processes with the sample's name exist, checking every 500 ms. In both Triage runs no key was received and only one instance of the copy is listed, which agrees with this condition. The second instance rewrites the autostart values (53.909).

### 7. Status request

- **Code:** `0x00412358`.
- **Evidence:** request observed (52.938; frames 756–764); its type is inferred.
- **Network:** yes.

Encryption starts only if the server answers `1` or `0`. The reply is passed to `Convert.ToInt32`; the HTML page raises `FormatException`, which the empty handler in `Form1_Load` catches. Encryption and the settings request are skipped.

### 8. File enumeration and encryption

- **Code:** `0x00412754`, `0x00414250`, `0x004128b8`, `0x00413ad4`.
- **Evidence:** read from the code. Not observed: no user document was opened and `Files` held only its default value.
- **Network:** none in the routines.

Every fixed, removable and network drive is walked. For each listed extension a random 16-byte value is used as both AES-128 key and IV, encrypted with the server's RSA key and appended to the file as 344 Base64 characters. The file keeps its name, and its path is recorded under `Files`.

### 9. Settings request

- **Code:** `0x00413900`.
- **Evidence:** read from the code. Not sent in the local run (see step 7).
- **Network:** not observed.

The reply format is `<seconds>+<Bitcoin address>`. Without it the countdown stays at 7,200 s.

### 10. Ransom window and wallpaper

- **Code:** `0x0040ea58`, `0x004130cc`, `0x00412ed4`, `0x0040eee4`.
- **Evidence:** window observed (screenshot); wallpaper request, `Keys\Wallpaper` and the `.img` file observed (54.009 to 55.068; frames 766–775). Wallpaper change not observed.
- **Network:** yes (wallpaper request).

The reply is written to `.img`, stored in the registry and the file deleted; `ApplyWallpaper` then writes it again. `Image.FromFile` cannot read HTML, which matches the file remaining on disk and no `.bmp` being created.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Wallpaper data written to disk</div><div class="fig-sub">ProcDot, local VM</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2014-1002/procdot-img-file.png" alt="Process graph showing the creation of 750569DBD0.img in the AppData Roaming folder" width="1077" height="393"></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Ransom window</div><div class="fig-sub">Local VM. The window states that files are encrypted; no encrypted file was observed in the runtime evidence</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2014-1002/ransom-window.png" alt="CryptoLocker window with a red background, ransom text, a deadline of 10/31/2026 8:13:00 AM, a countdown and a Next button" width="883" height="731"></div></figure>

The window's close button is disabled, it cannot be moved and is not shown in the taskbar. Its deadline is two hours after a time that matches the third request if the guest used a UTC−7 offset; the guest time zone was not read.

### 11. Second instance waits

- **Code:** `0x0040ea58`.
- **Evidence:** its status request is observed (PID 4700, about 54.49; frames 776–786, type inferred). The wait is inferred.
- **Network:** one request.

The second instance sends a status request, fails on the same reply and then waits on the named mutex `CryptoLocker`, which the first instance holds. This matches the absence of a fifth request.

### 12. Payment submission and waiting

- **Code:** `0x0040f010`, `0x00409c14`, `0x004136a4`, `0x0040c2ac`.
- **Evidence:** read from the code.
- **Network:** not observed.

`<< Back` on the payment window creates a new `Form1`, which runs the whole `Load` sequence again, including a further drive walk when the status reply is `1` or `0`. `Next >>` asks for status `4` (go to decryption) and `3` (go to waiting), otherwise shows the payment window. Submitted voucher codes or the Bitcoin transaction ID are sent RSA-encrypted. The waiting window polls every 30 s on a thread without an exception handler, so a non-numeric reply terminates that process.

### 13. Decryption and removal

- **Code:** `0x0040aa10`, `0x00413510`, `0x00413e88`, `0x00414680`, `0x00414860`.
- **Evidence:** read from the code.
- **Network:** not observed (private key request).

The private key is requested until the reply differs from `503`, listed files are decrypted, a Retry/Cancel message offers a second pass over the Desktop, and the program removes its autostart values and registry key, schedules its copy for deletion and terminates.

### Sandbox tags and heuristics reviewed

Triage submission `261109-nhagxaeh47` scored 7/10 with tags `defense_evasion`, `discovery` and `persistence`.

| Tag or heuristic | Attributed to | Assessment |
|---|---|---|
| Executes dropped EXE; Adds Run key; Kills process with taskkill | Sample processes | Consistent with the code (steps 2 and 3) |
| Checks computer location settings (`Control Panel\International\Geo\Nation`) | Original | No code in the sample reads this value; consistent with framework or shell activity |
| Reads TCP/IP hostname and domain (`Services\Tcpip\Parameters`) | Sample processes | No code reads these keys; consistent with name resolution in the framework |
| `AdjustPrivilegeToken` SeDebugPrivilege | Original, copy, `taskkill` | The sample requests no privilege explicitly; consistent with .NET `Process` class and `taskkill` behaviour |
| `WriteProcessMemory` original → copy and → `taskkill` | Original | No `WriteProcessMemory` call exists in the code; consistent with ordinary process creation. No injection established |
| System time discovery, BIOS and processor checks, process enumeration, shell tray and shutdown-privilege entries, other process writes | Chrome in the sandbox | Browser behaviour, not the sample |
| Browser information discovery; enumerates physical storage devices | No process given | Not attributed. The code enumerates drives (step 8) but reads no browser data |
| Unsigned PE | File | Correct; not specific |
| `rundll32.exe C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {9aa46009-3ce0-458a-a354-715610a075e6} -Embedding`; `svchost.exe -k LocalSystemNetworkRestricted -p -s NgcSvc`; `svchost.exe -k LocalServiceNetworkRestricted -p -s NgcCtnrSvc`; `chrome.exe`; `elevation_service.exe` | Windows and Chrome | Not started by the sample's code |
| A further `CryptoLocker_2014_1002.exe` process entry | Sample | Listed by Triage; its origin is not recorded |
| High `.text` entropy (6.99); `Microsoft Windows Auto Update` strings | File | Entropy is consistent with encrypted resources. The version strings do not match the program's function |
| Declared `NtQueryInformationProcess`, `IsDebuggerPresent`, `OutputDebugString` | File | Declared with no call site; they do not indicate use |
| `bitcoin.org`, `howtobuybitcoins.info`, `moneypak.com`, `ukash.com` links | File | Third-party sites opened only on a link click. Not attacker infrastructure |

## Reverse engineering notes

### Binary, method and tool limits

**Binary:** `CryptoLocker_2014_1002.exe`, PE32, image base `0x00400000`, only import `mscoree.dll!_CorExeMain`, no overlay, TLS callbacks or exports, resources `RT_VERSION` and `RT_MANIFEST` (`asInvoker`). Sections: `.text` (virtual address `0x2000`, size `0x3dde4`), `.rsrc` (`0x40000`), `.reloc` (`0x42000`). 217 types, 958 methods.

Ghidra 12.1.2 has no processor for .NET intermediate language. It was used for the native entry stub, function addresses and metadata names; its x86 disassembly and decompiler output of managed methods are not valid and were not used. Behaviour was read from the IL with ILSpy, ikdasm and Mono.Cecil. Addresses given for functions are the first instruction after the method header. Assigned names are this analysis's own.

### Unpacking and deobfuscation

1. **Constant pool.** The resource named by the bytes `C4 A7 53 6E` is processed with an XOR stream, AES-256-CBC (key = signature blob of token `0x11000001`, `07007919095c55756e275702263702621e51205c0714176633115a117323080a`; IV = its MD5) and Deflate, giving 4,814 bytes. 785 constant uses decode to strings.
2. **Hidden resource DLL.** The 91,844-byte resource is XORed with a rolling byte (start 2, multiplier 166) and inflated into a 79,872-byte DLL (SHA-256 `d4e672902909957c5d77a4944dedcc482540de31a2ba36b0d41ee14f1d26df9f`) that holds only resources.
3. **Proxy delegates.** 245 delegate fields resolve to real constructors and methods by XOR of tokens (keys `0x3F8A8F7B`, `0x31A0E88A`); 2,423 call sites were rewritten.
4. **Control flow.** 550 method bodies were unflattened with no failures; calls, field accesses and strings match the pre-unflattening form in all 946 compared method entries.

### Cryptography and configuration

| Purpose | Algorithm | Key material |
|---|---|---|
| Host identifier | AES-128-CBC then SHA-1, 10 hex characters | Key = IV = Base64 `bSMMwxDWhhkyLIU/Q4dWXg==` |
| Request protection | RSA-2048, PKCS#1 v1.5, Base64 in the URL path | Embedded public key below |
| File encryption | AES-128-CBC, PKCS#7 | Random per file; key = IV |
| File key wrapping | RSA, PKCS#1 v1.5, 344 Base64 characters appended | Public key from the server (`Keys\Public`) |
| Replies | Plain HTTP, not decrypted or verified | None |

```text
<RSAKeyValue><Modulus>3YUdEa5ACyZ/51u81ESh8P5NOyMF3OAam+Zm8BD9Qt4+ckyLgQfeUC/gGmtzXFA4ppKawxgD5uxnWmjrBvqGVIXCiWRxfH4idp6IHCn7gqEwRc9cQk6O7r125EhEaM0V1VzykwO3Gbpmv6B6dPsd6deQSnE8ZH0lbHkRRz55yBD+ZfN7/w+87uffbWVygeiwi4C01D2OgWMujbtaimuDUwTFylUSzVMS1CirAWBYj8kMNXE/GZNpNPiaJ9NfzlMO4afu6ciMiIXGFv5t8mC7xQl+2fwMSCjY9w7x60n90V+TYmPSAbnYRwa54Rw1dt41ca4hWhEsbjhz//vy6XVnqQ==</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>
```

Request plaintext: `MachineGuid` with a type character inserted at index 12, then a suffix.

| Type | Suffix | Expected reply | Function |
|---|---|---|---|
| `0` | none | `1` or `0` before encryption; `3` or `4` after payment steps | `0x00412358` |
| `1` | `:1:1` | RSA public key, XML | `0x00413308` |
| `2` | none | `<seconds>+<Bitcoin address>` | `0x00413900` |
| `3` | none | RSA private key, XML, or `503` | `0x00413510` |
| `4` | `:B:…`, `:M:…` or `:U:…` | Ignored | `0x004136a4` |
| `5` | none | Image bytes, up to 10 MiB | `0x004130cc` |

**Host identifier, computable from `MachineGuid`.** This allows the file and key names to be predicted for a given host:

```text
k  = base64decode("bSMMwxDWhhkyLIU/Q4dWXg==")          # 16 bytes
ct = AES-128-CBC-encrypt(key=k, iv=k, PKCS7(UTF8(MachineGuid)))
ID = UPPERHEX(SHA1(ct))[0:10]
```

**Constant decryptors.** All six compute `n = type token * a`, `x = C1*n`, `p = C2*x`, `q = C3*x`, `x = x*x`, then from the FNV offset basis `14695981039346656037`, while `x` is not zero: `h *= 0x100000001B3`, `h = (h ^ x) + (p ^ q)*K`, `p *= 2166136261`, `q *= 2731457202`, `x >>= 8`. `h ^ b` gives offset (high 32 bits) and length. Each pool byte is XORed with byte `(offset + i) % 4` of `method token ^ constant`. All arithmetic is modulo 2^64.

| Method token | Declaring type | C1 | C2 | C3 | K | XOR constant |
|---|---|---|---|---|---|---|
| `0x06000062` | `T_0200000C` | 1706890439857240725 | 922421070232253664 | 2412863187070446356 | 482896088 | `0x710A712F` |
| `0x06000063` | `T_0200000C` | 2392827596497663360 | 105071933741431710 | 3675884757248313740 | 2111972738 | `0x710A712E` |
| `0x06000064` | `T_0200000D` | 150743373599548932 | 3638814637003373790 | 15930970276331800 | 119337876 | `0x710A7129` |
| `0x06000065` | `T_0200000E` | 339074222960568186 | 1443753848111223536 | 1199465667236831080 | 1979692524 | `0x710A7128` |
| `0x06000066` | `T_0200000E` | 2370634725554887740 | 159603821047049808 | 1167105092716162860 | 311788666 | `0x710A712B` |
| `0x06000067` | `T_0200000E` | 955369769008714350 | 444877115630316535 | 1652073139538822715 | 1511819562 | `0x710A712A` |

**Decoded strings outside the designer methods** (199 of 785; the rest are control names and window texts in the four `InitializeComponent` methods. Strings are shown as C# literals, so a doubled backslash is one backslash):

| Function | Token | Decoded strings, in code order |
|---|---|---|
| Resources.ResourceManager | `0x06000006` | <code>"AutoUpdate.Properties.Resources"</code> |
| Form2_Load | `0x0600000E` | <code>"http://"</code> <code>"/"</code> |
| Form2_Pay_Click | `0x06000010` | <code>"Transaction ID must be 64 digits!"</code> <code>"BitCoin"</code> <code>"Voucher code must be between 12 and 16 digits!"</code> <code>"MoneyPak"</code> <code>"Voucher code must be 19 digits and country must be selected!"</code> <code>"Ukash"</code> |
| Form2_Link_BitcoinHome | `0x06000016` | <code>"http://bitcoin.org/en/"</code> |
| Form2_Link_BitcoinStart | `0x06000017` | <code>"http://bitcoin.org/en/getting-started"</code> |
| Form2_Link_HowToBuy | `0x06000018` | <code>"http://howtobuybitcoins.info/"</code> |
| Form2_Link_MoneyPak | `0x06000019` | <code>"http://www.moneypak.com"</code> |
| Form2_Link_MoneyPakStores | `0x0600001A` | <code>"https://www.moneypak.com/storelocator.aspx"</code> |
| Form2_Link_Ukash | `0x0600001B` | <code>"http://www.ukash.com"</code> |
| Form4_Load | `0x06000024` | <code>"http://"</code> <code>"/"</code> |
| Form4.DecryptWorker | `0x06000026` | <code>"Search and decryption of the found files completed. &#92;n&#92;nMake sure that all important files have been decrypted! If part of the files had not been decrypted - move them to the desktop and click &lt;&lt;Retry&gt;&gt; button. &#92;n&#92;nOtherwise, press &lt;&lt;Cancel&gt;&gt; button - this will delete the software from this computer. Please restart your computer to completely destroy this software!"</code> <code>"Attention!"</code> |
| Form3_Load | `0x06000031` | <code>"http://"</code> <code>"/"</code> |
| Form1_Load (main workflow) | `0x0600003B` | <code>"http://"</code> <code>"/"</code> <code>"CryptoLocker"</code> |
| Install | `0x06000048` | <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;"</code> <code>"&#92;&#92;Files"</code> <code>"/F /IM "</code> <code>"&#92;&#92;"</code> <code>".exe"</code> <code>"Software&#92;&#92;"</code> <code>"&#92;&#92;Files"</code> <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;"</code> <code>"&#92;&#92;Keys"</code> <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;Microsoft&#92;&#92;Windows&#92;&#92;CurrentVersion&#92;&#92;Run"</code> <code>"Software&#92;&#92;"</code> <code>"&#92;&#92;Keys"</code> <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;Microsoft&#92;&#92;Windows&#92;&#92;CurrentVersion&#92;&#92;RunOnce"</code> <code>"&#42;"</code> <code>"taskkill"</code> |
| Watchdog | `0x0600004A` | <code>".exe"</code> |
| SelectDomain | `0x0600004B` | <code>"icals.ru"</code> <code>"hips.su"</code> <code>"yot.su"</code> <code>"wrax.ru"</code> <code>"cabin.su"</code> |
| ListDrives | `0x0600004C` | <code>"Network"</code> <code>"Fixed"</code> <code>"Removable"</code> |
| IsExcludedDirectory | `0x0600004D` | <code>"c:&#92;&#92;&#92;&#92;users&#92;&#92;&#92;&#92;(.+)&#92;&#92;&#92;&#92;appdata&#92;&#92;&#92;&#92;(.+)?$"</code> <code>"c:&#92;&#92;&#92;&#92;windows(&#92;&#92;&#92;&#92;$)?(.+)?$"</code> <code>"c:&#92;&#92;&#92;&#92;program files(&#92;&#92;&#92;&#92;$)?(.+)?$"</code> <code>"c:&#92;&#92;&#92;&#92;users&#92;&#92;&#92;&#92;public&#92;&#92;&#92;&#92;pictures&#92;&#92;&#92;&#92;sample pictures"</code> <code>"c:&#92;&#92;&#92;&#92;program files &#92;&#92;(x64&#92;&#92;)(&#92;&#92;&#92;&#92;$)?(.+)?$"</code> <code>"c:&#92;&#92;&#92;&#92;&#92;&#92;$(.+)?$"</code> |
| DeriveHostId | `0x0600004E` | <code>"-"</code> |
| ApplyWallpaper | `0x06000051` | <code>"&#92;&#92;"</code> <code>".img"</code> <code>"&#92;&#92;"</code> <code>".bmp"</code> <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;"</code> <code>"&#92;&#92;Keys"</code> <code>"Wallpaper"</code> <code>"Can't receive wallpaper"</code> <code>"Control Panel&#92;&#92;Desktop"</code> <code>"WallpaperStyle"</code> |
| DownloadWallpaper | `0x06000052` | <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;"</code> <code>"&#92;&#92;Keys"</code> <code>"&#92;&#92;"</code> <code>".img"</code> <code>"Wallpaper"</code> |
| EnsurePublicKey | `0x06000053` | <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;"</code> <code>"&#92;&#92;Keys"</code> <code>"Public"</code> <code>"Public"</code> <code>"Public already exsits"</code> <code>":"</code> <code>":"</code> |
| FetchPrivateKey | `0x06000054` | <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;"</code> <code>"&#92;&#92;Keys"</code> <code>"503"</code> <code>"Private"</code> <code>"Private"</code> |
| SubmitPayment | `0x06000055` | <code>":U:"</code> <code>":M:"</code> <code>":"</code> <code>":"</code> <code>":"</code> <code>":"</code> <code>":B:"</code> |
| EncryptFile | `0x06000058` | <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;"</code> <code>"&#92;&#92;Keys"</code> <code>"&#92;&#92;Files"</code> <code>"Public"</code> <code>"No Public Key was found!"</code> <code>".tmp"</code> |
| DecryptFile | `0x06000059` | <code>"HKEY&#95;CURRENT&#95;USER&#92;&#92;Software&#92;&#92;"</code> <code>"&#92;&#92;Keys"</code> <code>".tmp"</code> <code>"Private"</code> <code>"No Private Key was found!"</code> <code>"&#92;&#92;Files"</code> |
| WalkAndEncrypt | `0x0600005A` | <code>"&#42;.&#42;"</code> |
| ListEncryptedFiles | `0x0600005B` | <code>"Software&#92;&#92;"</code> <code>"&#92;&#92;Files"</code> |
| DecryptListedFile | `0x0600005C` | <code>"Software&#92;&#92;"</code> <code>"&#92;&#92;Files"</code> |
| CountEncryptedFiles | `0x0600005D` | <code>"Software&#92;&#92;"</code> <code>"&#92;&#92;Files"</code> |
| DecryptDesktop | `0x0600005E` | <code>"&#42;.&#42;"</code> |
| Uninstall | `0x0600005F` | <code>"&#92;&#92;"</code> <code>".exe"</code> <code>"Software"</code> <code>"Software&#92;&#92;Microsoft&#92;&#92;Windows&#92;&#92;CurrentVersion&#92;&#92;Run"</code> <code>"Software&#92;&#92;Microsoft&#92;&#92;Windows&#92;&#92;CurrentVersion&#92;&#92;RunOnce"</code> <code>"&#42;"</code> <code>"&#92;&#92;"</code> <code>".bmp"</code> <code>"/F /IM "</code> <code>"taskkill"</code> |
| Core.ctor | `0x06000060` | <code>"HKEY&#95;LOCAL&#95;MACHINE&#92;&#92;Software&#92;&#92;Microsoft&#92;&#92;Cryptography"</code> <code>"MachineGuid"</code> <code>"bSMMwxDWhhkyLIU/Q4dWXg=="</code> <code>"&lt;RSAKeyValue&gt;&lt;Modulus&gt;3YUdEa5ACyZ/51u81ESh8P5NOyMF3OAam+Zm8BD9Qt4+ckyLgQfeUC/gGmtzXFA4ppKawxgD5uxnWmjrBvqGVIXCiWRxfH4idp6IHCn7gqEwRc9cQk6O7r125EhEaM0V1VzykwO3Gbpmv6B6dPsd6deQSnE8ZH0lbHkRRz55yBD+ZfN7/w+87uffbWVygeiwi4C01D2OgWMujbtaimuDUwTFylUSzVMS1CirAWBYj8kMNXE/GZNpNPiaJ9NfzlMO4afu6ciMiIXGFv5t8mC7xQl+2fwMSCjY9w7x60n90V+TYmPSAbnYRwa54Rw1dt41ca4hWhEsbjhz//vy6XVnqQ==&lt;/Modulus&gt;&lt;Exponent&gt;AQAB&lt;/Exponent&gt;&lt;/RSAKeyValue&gt;"</code> <code>".3fr"</code> <code>".accdb"</code> <code>".ai"</code> <code>".arw"</code> <code>".bay"</code> <code>".cdr"</code> <code>".cer"</code> <code>".cr2"</code> <code>".crt"</code> <code>".jpr"</code> <code>".pdf"</code> <code>".crw"</code> <code>".dbf"</code> <code>".dcr"</code> <code>".der"</code> <code>".dng"</code> <code>".doc"</code> <code>".docm"</code> <code>".docx"</code> <code>".dwg"</code> <code>".jpf"</code> <code>".png"</code> <code>".dxf"</code> <code>".dxg"</code> <code>".eps"</code> <code>".erf"</code> <code>".indd"</code> <code>".jpe"</code> <code>".jpg"</code> <code>".kdc"</code> <code>".mdb"</code> <code>".mdf"</code> <code>".mp4"</code> <code>".mef"</code> <code>".mrw"</code> <code>".nef"</code> <code>".nrw"</code> <code>".odb"</code> <code>".odm"</code> <code>".odp"</code> <code>".ods"</code> <code>".odt"</code> <code>".orf"</code> <code>".gif"</code> <code>".p12"</code> <code>".p7b"</code> <code>".p7c"</code> <code>".pdd"</code> <code>".pef"</code> <code>".pem"</code> <code>".pfx"</code> <code>".ppt"</code> <code>".pptm"</code> <code>".pptx"</code> <code>".frx"</code> <code>".psd"</code> <code>".pst"</code> <code>".ptx"</code> <code>".r3d"</code> <code>".raf"</code> <code>".raw"</code> <code>".rtf"</code> <code>".rw2"</code> <code>".rwl"</code> <code>".srf"</code> <code>".accdb"</code> <code>".srw"</code> <code>".wb2"</code> <code>".wpd"</code> <code>".wps"</code> <code>".xlk"</code> <code>".xls"</code> <code>".xlsb"</code> <code>".xlsm"</code> <code>".xlsx"</code> <code>".eml"</code> |

**Targeted extensions (76 entries, 75 distinct):** `.3fr .accdb .ai .arw .bay .cdr .cer .cr2 .crt .jpr .pdf .crw .dbf .dcr .der .dng .doc .docm .docx .dwg .jpf .png .dxf .dxg .eps .erf .indd .jpe .jpg .kdc .mdb .mdf .mp4 .mef .mrw .nef .nrw .odb .odm .odp .ods .odt .orf .gif .p12 .p7b .p7c .pdd .pef .pem .pfx .ppt .pptm .pptx .frx .psd .pst .ptx .r3d .raf .raw .rtf .rw2 .rwl .srf .accdb .srw .wb2 .wpd .wps .xlk .xls .xlsb .xlsm .xlsx .eml`

**Excluded directories** (regular expressions, drive `C:` only, applied to subdirectories): paths below a user's `AppData` (the `AppData` folder itself does not match, its subfolders do), paths beginning `c:\windows` or `c:\program files` (which also covers `Program Files (x86)`), `program files (x64)`, `Users\Public\Pictures\Sample Pictures`, and paths beginning `C:\$`. `C:\ProgramData` and folders on other drive letters are not excluded.

### Embedded resources

The hidden resource DLL holds the window images and the longer window texts. Images (SHA-256 of the extracted file; identical copies are used by several forms):

| Resource | Content | SHA-256 |
|---|---|---|
| `pictureBox1.Image` (all four forms), JPEG 256x256 | Shield graphic | `fc2683d05ef80368b8bae0ace0b95a87eba3b8c1a30a15027c901317174e046c` |
| `$this.Icon` (all four forms), ICO 32x32 | Key icon | `e1a148273dba7e602ecd79ae0dfe06a82a8506ae95cc92c8911717ea90214e02` |
| `Form2.pictureBox2.Image`, GIF 200x43 | Bitcoin logo | `8535cee170b37ca1114f0cf97880c5041032db5134356e331aa53e434682fd38` |
| `Form2.pictureBox3.Image`, GIF 150x56 | Ukash logo | `cafe11d609019b1e6da04af0e2d7a836568bd2b432ab30920db7cddd722a4cb1` |
| `Form2.pictureBox4.Image`, PNG 326x89 | MoneyPak logo | `4473beff1ed96deeb0a599f9e5d064ae2d88a85b34c0d0df111fa6ab522c0be2` |

All four windows: client size 721x573, maroon background, fixed 3D border, centred, no minimise or maximise box, not shown in the taskbar, title `CryptoLocker`.

Text resources, verbatim:

```text
[Final.Form1 label21.Text]
you can personally verify this.

Encryption was produced using a unique public RSA-2048 generated
for this computer. To decrypt files you need to obtain the private key.

The single copy of the private key wich will allow you to decrypt the
files is on a secret server on the internet; the server will destroy the key 
after a time specified in this window. After that, nobody and never will
be able to restore files...

To obtain the private key for this computer, which will automatically 
decrypt files, you need to pay

[Final.Form2 label15.Text]
Bitcoin is a cryptocurrency where the creation and trasfer of  bitoins is 
based on an open-source cryptographic protocol that is independent 
of any central authority. Bitcoin can be transferred through a computer 
or smartphone without an intermediate financial institution.

Pay to this wallet and specify Transaction ID.

[Final.Form2 label21.Text]
MoneyPak is an easy and convenient way to send money to where you need it. 
The MoneyPak works as a "cash top-up card". You have to purchase MoneyPak 
card, load it with $400 and enter the MoneyPak number on the next page.

[Final.Form2 label22.Text]
Ukash is electronic cash and e-commerce brand. Based on prepaid
system, Ukash allows users to purchase and the spend money online.

Money can be purchased from one of the reported 420,000 participating 
retail locations worldwide, or by using the company’s website. This
electronic money can then be used to pay online, or loaded on to a 
prepaid card or eWallet.

[Final.Form4 label2.Text]
This software will be deleted after files decryption, make sure that all important 
files are decrypted!

If software crashes during decryption process, don't panic it will auto restart
and your files will be decrypted without making addidional payment, just 
click Next>>. After all, software will auto remove itself from 
your computer!

```

### Behaviour relevant to response

- An encrypted file has a size of 8 modulo 16 and ends with 344 Base64 characters (`0x00413ad4`).
- Every program start, including the autostart at logon, repeats the drive walk if the server replies 1 or 0 (`0x0040ea58`).
- A private-key reply other than `503` is accepted without a check; list entries are deleted even when decryption fails (`0x00413510`, `0x004144e0`).
- The countdown is held in memory and restarts when a window is created; the code takes no action when it reaches zero.
- The file list records paths under `HKCU\Software\<ID>\Files`.
- An exception inside a directory stops processing of that directory and its subdirectories.
- A failed decryption still removes the file's registry value (`0x004144e0`).
- A path is written to `Files` before its original is deleted, so a listed file is not necessarily encrypted (`0x00413ad4`).
- A process that created the `Files` key itself holds a null handle and cannot encrypt a matching file; this applies to the first process if the self-copy does not take place (`0x004139c4`).
- Encryption requires a non-empty `Keys\Public`; a value that is not valid XML makes each encryption attempt raise.

### YARA-relevant features

Stable on disk: the `Confuser v1.9.0.0` attribute, the assembly GUID, the version strings and the P/Invoke names `MoveFileEx` and `SystemParametersInfo`. Server names, the identifier key and the RSA key are encrypted on disk and appear only in memory or in a deobfuscated copy. Rules are in Detection.

### Stage 1: module initializer, resource loader and constant decryption

The module static constructor runs before `Main`. It prepares the encrypted constant pool, registers the resource loader and starts the two protection routines. There is no TLS callback and no export; the native entry point at `0x0043fdde` is a single `JMP [0x00402000]` to `mscoree.dll!_CorExeMain`.

#### <Module>.cctor: `0x0040205c`

- **Address:** header `0x00402050`, first instruction `0x0040205c`, 826 bytes of CIL; token `0x06000001`
- **Ghidra name:** `.cctor`
- **Callers:** runtime (module initializer)
- **Callees in this binary:** ResolveHiddenResources (`0x06000004`) [as delegate]; AntiDump (`0x060003BD`); AntiDebugStart (`0x060003BA`)
- **Actions:**
  1. Subscribes `AppDomain.CurrentDomain.ResourceResolve` to `ResolveHiddenResources` (token 0x06000004).
  2. Creates a `Dictionary<uint,object>` cache for decrypted constants.
  3. Opens the manifest resource whose name is the UTF-8 decoding of `BitConverter.GetBytes(1850976196)` (bytes `C4 A7 53 6E`) and reads it fully.
  4. Calls `Module.ResolveSignature(0x17000000 ^ MetadataToken)` (token 0x11000001). The 32-byte signature blob `07007919095c55756e275702263702621e51205c0714176633115a117323080a` is the key.
  5. Applies an XOR stream: `n = u32(key[12..16]) * 1850976196`, `hi = (ushort)(n >> 16)`, `lo = (ushort)n`, `a = lo`, `b = hi`; for each byte `data[i] ^= (n*a + b) % 256`, then `a = (n*a + hi) % 65536`, `b = (n*b + lo) % 65536`.
  6. Decrypts the result with `RijndaelManaged` (AES-256-CBC), key = the 32 bytes, IV = `MD5(key)` = `142ce55113c44cf1596893c1410b3898`, and inflates it with `DeflateStream` in 4,096-byte reads.
  7. Keeps the 4,814-byte result (SHA-256 `3ee8530b87f2f09cc0e3a6108e47ff3415563edc311aa984f710b59f8ff96700`) as the constant pool.
  8. Calls `AntiDebugStart` (0x060003BA), then `AntiDump` (0x060003BD).

#### ResolveHiddenResources: `0x00402a84`

- **Address:** header `0x00402a78`, first instruction `0x00402a84`, 473 bytes of CIL; token `0x06000004`
- **Ghidra name:** `\u6d18\u5a33\ue5c1\u7504\u0965\u2e1b\uf175\u98b1`
- **Callers:** <Module>.cctor (`0x06000001`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Runs when the runtime fails to resolve a resource name.
  2. On first use, reads the one outer manifest resource (91,844 bytes at file offset `0x17f38`, SHA-256 `256110f3b1ed625eb8ecb63eef9ed06ba888aa956dad5f57ce843059e1fb34d0`; its name consists of non-ASCII characters).
  3. XORs each byte with `b`, where `b` starts at 2 and becomes `(byte)(b * 166 % 256)` after each byte.
  4. Inflates with `DeflateStream`; the first 4 bytes are the length (79,872) of a .NET DLL (SHA-256 `d4e672902909957c5d77a4944dedcc482540de31a2ba36b0d41ee14f1d26df9f`).
  5. Calls `Assembly.Load(byte[])` and overwrites the temporary buffer with zeros. The DLL is not written to disk.
  6. Returns the loaded assembly only if its manifest resource names contain the requested name. The DLL contains no methods; it holds `Final.Form1` to `Final.Form4` `.resources`, `AutoUpdate.Properties.Resources.resources` and the constant resource.

#### InitCtorProxy: `0x004023a4`

- **Address:** header `0x00402398`, first instruction `0x004023a4`, 713 bytes of CIL; token `0x06000002`
- **Ghidra name:** `\u769c\ua0ed\u7359\u2ecc\u0fa2\ufffd\u8027\u88d4`
- **Callers:** static constructors of the proxy delegate types (runtime-generated call proxies)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Takes a delegate field handle. Reads the field signature blob and builds a token: `(sig[-6] | sig[-5]<<8 | sig[-3]<<16 | sig[-2]<<24) ^ 0x3F8A8F7B`, OR `sig[-7] << 24`.
  2. Resolves the token to a constructor, emits a `DynamicMethod` (`ldarg` per parameter, `newobj`, `ret`) and stores the delegate in the field.

#### InitCallProxy: `0x0040267c`

- **Address:** header `0x00402670`, first instruction `0x0040267c`, 1017 bytes of CIL; token `0x06000003`
- **Ghidra name:** `\u3694\ud794\u3856\u2b6a\u25a8\u80eb\u7244\u0634`
- **Callers:** static constructors of the proxy delegate types (runtime-generated call proxies)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Same token derivation with XOR key `0x31A0E88A`, resolving to a method.
  2. Static targets are bound with `Delegate.CreateDelegate`. Instance targets get a `DynamicMethod` that casts argument 0 and uses `callvirt` when the first character of the field name is U+0014, otherwise `call`.
  3. Static deobfuscation resolved 245 proxy fields and replaced 2,423 call sites with direct calls.

#### DecryptConstant_A: `0x004153c8`

- **Address:** header `0x004153bc`, first instruction `0x004153c8`, 1037 bytes of CIL; token `0x06000062`
- **Ghidra name:** `\u6403\uecc7\u3041\u3c12\u9527\uff7f\u0984\ufcb4`
- **Callers:** generic instantiations in methods that use constants (replaced during deobfuscation)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Constant decryptor. Derives a 64-bit hash from `(declaring type token * a)`, XORs it with `b`, splits the result into offset (high 32 bits) and length (low 32 bits), and XORs the pool bytes with a 4-byte key taken from `methodToken ^ constant`. Results are cached.

#### DecryptConstant_B: `0x004157e4`

- **Address:** header `0x004157d8`, first instruction `0x004157e4`, 926 bytes of CIL; token `0x06000063`
- **Ghidra name:** `\u646e\u63da\ub126\u30d9\u4e18\ub9a9\u3f68\u5ccd`
- **Callers:** generic instantiations in methods that use constants (replaced during deobfuscation)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Variant of `DecryptConstant_A` with different multipliers and key constant.

#### DecryptConstant_C: `0x00415b90`

- **Address:** header `0x00415b84`, first instruction `0x00415b90`, 1224 bytes of CIL; token `0x06000064`
- **Ghidra name:** `\uc912\ud372\u7339\ufffd\u5ffd\u48ec\u9d50\u6b8b`
- **Callers:** generic instantiations in methods that use constants (replaced during deobfuscation)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Variant of `DecryptConstant_A` with different multipliers and key constant.

#### DecryptConstant_D: `0x00416064`

- **Address:** header `0x00416058`, first instruction `0x00416064`, 1106 bytes of CIL; token `0x06000065`
- **Ghidra name:** `\uc6f2\uf40d\uca07\ufffd\u2862\ue26a\ua7dd\u5e7a`
- **Callers:** generic instantiations in methods that use constants (replaced during deobfuscation)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Variant of `DecryptConstant_A` with different multipliers and key constant.

#### DecryptConstant_E: `0x004164c4`

- **Address:** header `0x004164b8`, first instruction `0x004164c4`, 1074 bytes of CIL; token `0x06000066`
- **Ghidra name:** `\u8a60\u7b46\u52f6\u250c\u6c98\ud252\u1cd5\ue747`
- **Callers:** generic instantiations in methods that use constants (replaced during deobfuscation)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Variant of `DecryptConstant_A` with different multipliers and key constant.

#### DecryptConstant_F: `0x00416904`

- **Address:** header `0x004168f8`, first instruction `0x00416904`, 1031 bytes of CIL; token `0x06000067`
- **Ghidra name:** `\ufffd\uc964\uca04\uf5f7\u5b34\u52cc\uf342\u83f3`
- **Callers:** generic instantiations in methods that use constants (replaced during deobfuscation)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Variant of `DecryptConstant_A` with different multipliers and key constant. In total, 785 constant uses were decrypted statically; all are strings.

### Stage 2: anti-debug and anti-dump

Both routines are added by the protector and are called from the module initializer.

#### AntiDebugStart: `0x00418744`

- **Address:** header `0x00418738`, first instruction `0x00418744`, 177 bytes of CIL; token `0x060003BA`
- **Ghidra name:** `\ufffd\u698d\u51dd\u6d08\u83b8\ueb43\u6275\u3e7c`
- **Callers:** <Module>.cctor (`0x06000001`)
- **Callees in this binary:** AntiDebugLoop (`0x060003BB`) [as delegate]
- **Actions:**
  1. If environment variable `COR_ENABLE_PROFILING` or `COR_PROFILER` exists, calls `Environment.FailFast("Profiler detected")`.
  2. Starts a background thread running `AntiDebugLoop` with a null argument.

#### AntiDebugLoop: `0x00418804`

- **Address:** header `0x004187f8`, first instruction `0x00418804`, 389 bytes of CIL; token `0x060003BB`
- **Ghidra name:** `\u8eac\u3e2f\u5f5e\u55fd\uf1f7\uf64e\ub938\u8405`
- **Callers:** AntiDebugStart (`0x060003BA`); AntiDebugLoop (`0x060003BB`)
- **Callees in this binary:** AntiDebugLoop (`0x060003BB`) [as delegate]
- **Actions:**
  1. When the argument is null, starts a second background thread on the same method, passing the current thread, and sleeps 500 ms.
  2. Loops every 1,000 ms: if `Debugger.IsAttached` or `Debugger.IsLogging()`, `FailFast("Debugger detected (Managed)")`; if the partner thread is not alive, `FailFast("Loop broken")`.

#### NtQueryInformationProcess (P/Invoke, ntdll.dll): token `0x060003B5`

- **Address:** none (P/Invoke declaration); token `0x060003B5`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Declared; no call site.

#### NtSetInformationProcess (P/Invoke, ntdll.dll): token `0x060003B6`

- **Address:** none (P/Invoke declaration); token `0x060003B6`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Declared; no call site.

#### CloseHandle (P/Invoke, kernel32.dll): token `0x060003B7`

- **Address:** none (P/Invoke declaration); token `0x060003B7`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Declared; no call site.

#### IsDebuggerPresent (P/Invoke, kernel32.dll): token `0x060003B8`

- **Address:** none (P/Invoke declaration); token `0x060003B8`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Declared; no call site.

#### OutputDebugString (P/Invoke, kernel32.dll): token `0x060003B9`

- **Address:** none (P/Invoke declaration); token `0x060003B9`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Declared; no call site.

#### VirtualProtect (P/Invoke, kernel32.dll): token `0x060003BC`

- **Address:** none (P/Invoke declaration); token `0x060003BC`
- **Callers:** AntiDump (`0x060003BD`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Used by `AntiDump` with protection `0x40` (PAGE_EXECUTE_READWRITE).

#### AntiDump: `0x00418998`

- **Address:** header `0x0041898c`, first instruction `0x00418998`, 5015 bytes of CIL; token `0x060003BD`
- **Ghidra name:** `\u7b19\ufae2\ub660\ufffd\uffdb\u5e5e\ub784\ua4b6`
- **Callers:** <Module>.cctor (`0x06000001`)
- **Callees in this binary:** VirtualProtect (P/Invoke, kernel32.dll) (`0x060003BC`)
- **Actions:**
  1. Gets the module base with `Marshal.GetHINSTANCE` and walks the PE headers in memory (`e_lfanew`, section count, optional header size).
  2. Branches on whether `Module.FullyQualifiedName` is `<Unknown>` (loaded from memory; offsets are then converted from RVA to raw).
  3. If an import directory is present, overwrites the first imported DLL name with `ntdll.dll` and the first imported function name with `NtContinue`.
  4. Zeroes the 8-byte name of every section header.
  5. Zeroes the first 16 bytes of the CLR header, the metadata signature, and each metadata stream header's offset, size and name.

### Stage 3: entry point and main workflow

`Main` shows `Final.Form1`; the whole infection sequence runs in that form's `Load` handler on the UI thread.

#### Main: `0x00415358`

- **Address:** header `0x0041534c`, first instruction `0x00415358`, 100 bytes of CIL; token `0x06000061`
- **Ghidra name:** `\u82c5\u4c32\u13dc\u803e\uc282\ub07d\ucea9\u9b19`
- **Callers:** runtime (managed entry point, token `0x06000061`)
- **Callees in this binary:** Form1.ctor (`0x06000037`)
- **Actions:**
  1. `[STAThread]`. `Application.EnableVisualStyles()`, `SetCompatibleTextRenderingDefault(false)`, `Application.Run(new Form1())`.

#### Form1.ctor: `0x0040e7c8`

- **Address:** header `0x0040e7bc`, first instruction `0x0040e7c8`, 75 bytes of CIL; token `0x06000037`
- **Ghidra name:** `.ctor`
- **Callers:** Form2_Back_Click (`0x0600001C`); Main (`0x06000061`)
- **Callees in this binary:** Core.ctor (`0x06000060`); Form1.InitializeComponent (`0x06000043`)
- **Actions:**
  1. Field initializers create a `Core` instance (0x06000060) and a `Timer`.
  2. Calls the designer method (0x06000043).

#### Core.ctor: `0x00414ba0`

- **Address:** header `0x00414b94`, first instruction `0x00414ba0`, 1961 bytes of CIL; token `0x06000060`
- **Ghidra name:** `.ctor`
- **Callers:** Form2.ctor (`0x0600000B`); Form4.ctor (`0x06000021`); Form3.ctor (`0x0600002B`); Form1.ctor (`0x06000037`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Reads `HKEY_LOCAL_MACHINE\Software\Microsoft\Cryptography`, value `MachineGuid` (default `""`).
  2. Sets constants: Base64 `bSMMwxDWhhkyLIU/Q4dWXg==` (host-ID AES key and IV); an RSA-2048 public key in XML form, exponent `AQAB`.
  3. Sets countdown = 7200 (seconds), an unused double 0.3, sleep interval = 1000 ms, two integers = 1 (sent with the public-key request), the Desktop path (set, not read elsewhere) and a 76-entry extension array.

#### Form1_Load (main workflow): `0x0040ea58`

- **Address:** header `0x0040ea4c`, first instruction `0x0040ea58`, 1025 bytes of CIL; token `0x0600003B`
- **Ghidra name:** `\ub624\u3556\u91c4\u888d\u505d\u6247\u3d2e\u4976`
- **Callers:** Form1.InitializeComponent (`0x06000043`)
- **Callees in this binary:** Install (`0x06000048`); SelectDomain (`0x0600004B`); EnsurePublicKey (`0x06000053`); Form1.WatchdogThunk (`0x06000044`) [as delegate]; CheckStatus (`0x06000049`); ListDrives (`0x0600004C`); WalkAndEncrypt (`0x0600005A`); FetchSettings (`0x06000056`); DownloadWallpaper (`0x06000052`); ApplyWallpaper (`0x06000051`); Form1_Tick (`0x0600003C`) [as delegate]
- **Actions:**
  1. In a `try` with an empty handler: calls `Install` (0x06000048), then builds the base URL `"http://" + SelectDomain() + "/"`.
  2. `Hide()`.
  3. Calls `EnsurePublicKey(url)` (0x06000053). If it returns true, starts a thread running `Watchdog` (0x0600004A).
  4. Creates an unnamed `Mutex` (A) and `new Mutex(false, "CryptoLocker")` (B). Mutex B is not tested for prior existence.
  5. Calls `EnsurePublicKey(url)` again; returns if false.
  6. In a `try` with an empty handler: `A.WaitOne()`; if `CheckStatus(url,1) || CheckStatus(url,0)`, runs `WalkAndEncrypt` (0x0600005A) for every root from `ListDrives`; calls `FetchSettings`; `A.ReleaseMutex()`.
  7. In a `try` catching `AbandonedMutexException`: `B.WaitOne()`, `A.WaitOne()`. A second instance blocks here while the first holds mutex B; mutex B is not released by this method.
  8. `Show()` the window.
  9. In a `try` with an empty handler: `DownloadWallpaper(url)`, then `ApplyWallpaper()`.
  10. Sets deadline = `DateTime.Now.AddSeconds(countdown)`, starts a 1,000 ms timer on `Form1_Tick`, and writes the deadline to a label.
  11. The first `EnsurePublicKey` call is outside any `try`. If `Install` raised before the URL was built, the URL is null and the exception from the request is not handled here.
  12. The handler belongs to the form, so it runs on every program start and again each time a new `Form1` is created (see `Form2_Back_Click`). Each run repeats the drive walk when the status reply is 1 or 0.

#### Form1.WatchdogThunk: `0x00411d84`

- **Address:** header `0x00411d78`, first instruction `0x00411d84`, 26 bytes of CIL; token `0x06000044`
- **Ghidra name:** `\ufdd0\u9fcd\ub154\u2646\ub8ce\ub478\u1cbc\u340f`
- **Callers:** Form1_Load (main workflow) (`0x0600003B`)
- **Callees in this binary:** Watchdog (`0x0600004A`)
- **Actions:**
  1. Compiler-generated thread body; calls `Watchdog` (0x0600004A).

### Stage 4: host identifier, installation, persistence and watchdog

#### DeriveHostId: `0x00412a3c`

- **Address:** header `0x00412a30`, first instruction `0x00412a3c`, 318 bytes of CIL; token `0x0600004E`
- **Ghidra name:** `\u19e9\u16a0\ufa50\u08e0\ufc97\u45ad\ua313\u32fd`
- **Callers:** Form4_Load (`0x06000024`); Install (`0x06000048`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Creates `SHA1CryptoServiceProvider` and `AesCryptoServiceProvider`; sets IV from the Base64 constant (hex `6d230cc310d68619322c853f4387565e`).
  2. `CreateEncryptor(key = IV, iv = IV)`: AES-128-CBC, PKCS#7.
  3. Writes the `MachineGuid` string through a `CryptoStream` with `StreamWriter` (UTF-8).
  4. ID = SHA-1 of the ciphertext as upper-case hex, first 10 characters.

#### Install: `0x00411ec4`

- **Address:** header `0x00411eb8`, first instruction `0x00411ec4`, 1130 bytes of CIL; token `0x06000048`
- **Ghidra name:** `\uae30\u4ae7\u4eec\uba34\u3bc7\ud2ef\u98e9\u2099`
- **Callers:** Form1_Load (main workflow) (`0x0600003B`)
- **Callees in this binary:** DeriveHostId (`0x0600004E`); MoveFileEx (P/Invoke, kernel32) (`0x06000045`)
- **Actions:**
  1. Calls `DeriveHostId`.
  2. Reads `%APPDATA%` (`SpecialFolder.ApplicationData`), the current main module path and module name; builds `taskkill` arguments `/F /IM <module name>` and the target path `%APPDATA%\<ID>.exe`.
  3. Opens `HKCU\Software\<ID>\Files` and `\Keys` read-only. For each that is absent, creates it with `Registry.SetValue(..., "", "", REG_SZ)`; the handle field stays null in that process.
  4. Sets `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, value `<ID>`, and `...\RunOnce`, value `*<ID>`, to the target path (REG_SZ).
  5. Sets the attributes of the running file to `Hidden` (other attributes are replaced).
  6. If `%APPDATA%` exists and the target does not: `Thread.Sleep(10000)`, `File.Copy(self, target)`, `Process.Start(target)`, `MoveFileEx(self, null, 4)` (delete on reboot), then `Process.Start` of `taskkill` with `UseShellExecute=false` and `CreateNoWindow=true`. Exceptions are swallowed.

#### MoveFileEx (P/Invoke, kernel32): token `0x06000045`

- **Address:** none (P/Invoke declaration); token `0x06000045`
- **Callers:** Install (`0x06000048`); ApplyWallpaper (`0x06000051`); Uninstall (`0x0600005F`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Called with `lpNewFileName = null` and flags 4 (`MOVEFILE_DELAY_UNTIL_REBOOT`).

#### Watchdog: `0x004123fc`

- **Address:** header `0x004123f0`, first instruction `0x004123fc`, 232 bytes of CIL; token `0x0600004A`
- **Ghidra name:** `\u3d21\u95ed\ufffd\u3ddb\u03c4\u0de1\ud7e6\u3ee3`
- **Callers:** Form1.WatchdogThunk (`0x06000044`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Builds a `ProcessStartInfo` for the current executable path; process name = module name with `.exe` removed.
  2. Infinite loop: if `Process.GetProcessesByName(name).Length < 2`, starts the executable; `Sleep(500)`.

### Stage 5: server selection, request format and requests

Every request is an HTTP GET to `http://<domain>/<token>`. The token is the Base64 form of an RSA-2048 PKCS#1 v1.5 block and is appended without URL escaping. The plaintext is the `MachineGuid` with one type character inserted at index 12, followed by an optional suffix.

#### SelectDomain: `0x004124f0`

- **Address:** header `0x004124e4`, first instruction `0x004124f0`, 572 bytes of CIL; token `0x0600004B`
- **Ghidra name:** `\u6cc5\u4dc3\u2906\u7cd1\u278d\ufc52\uf963\ua140`
- **Callers:** Form2_Load (`0x0600000E`); Form4_Load (`0x06000024`); Form3_Load (`0x06000031`); Form1_Load (main workflow) (`0x0600003B`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Calls `Dns.GetHostEntry` for `cabin.su`, then `wrax.ru`; returns the `HostName` of the first success.
  2. If both raise `SocketException`, tries `icals.ru`, `hips.su`, `yot.su` in order.
  3. If all fail, returns `cabin.su`.

#### BuildRequestToken: `0x00412d34`

- **Address:** header `0x00412d28`, first instruction `0x00412d34`, 402 bytes of CIL; token `0x06000050`
- **Ghidra name:** `\u67ea\u6a2c\uc4a8\u275c\uf926\u0bd1\u2e8b\uaebb`
- **Callers:** CheckStatus (`0x06000049`); DownloadWallpaper (`0x06000052`); EnsurePublicKey (`0x06000053`); FetchPrivateKey (`0x06000054`); SubmitPayment (`0x06000055`); FetchSettings (`0x06000056`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Loads the embedded RSA public key into `RSACryptoServiceProvider(2048)`.
  2. If `MachineGuid` is not empty, builds a new string with the type character inserted at index 12, appends the suffix, UTF-8 encodes it, encrypts with `Encrypt(..., fOAEP:false)` and returns Base64 (344 characters). Otherwise returns null.

#### HttpGet: `0x00412bb0`

- **Address:** header `0x00412ba4`, first instruction `0x00412bb0`, 359 bytes of CIL; token `0x0600004F`
- **Ghidra name:** `\u9d2a\uad77\u378e\u2baf\u1a18\ua892\ue713\ub789`
- **Callers:** CheckStatus (`0x06000049`); EnsurePublicKey (`0x06000053`); FetchPrivateKey (`0x06000054`); SubmitPayment (`0x06000055`); FetchSettings (`0x06000056`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Loop: `WebRequest.Create(url)` with `DefaultCredentials`, `GetResponse`, read the body as text.
  2. On `WebException`, repeats at once; there is no delay and no retry limit.
  3. On success, sleeps 1,000 ms and returns the body.
  4. No proxy is set, so the .NET default proxy configuration of the user applies.

#### CheckStatus: `0x00412358`

- **Address:** header `0x0041234c`, first instruction `0x00412358`, 152 bytes of CIL; token `0x06000049`
- **Ghidra name:** `\u8bee\u3d39\u4f67\uaa03\ufffd\u02ff\u2cfb\ua509`
- **Callers:** Form3.PollPayment (`0x06000030`); Form1_Load (main workflow) (`0x0600003B`); Form1_Next_Click (`0x0600003D`)
- **Callees in this binary:** BuildRequestToken (`0x06000050`); HttpGet (`0x0600004F`)
- **Actions:**
  1. Sends type `0`.
  2. If the body is not empty, returns `Convert.ToInt32(body) == code`. A non-numeric body raises `FormatException`, which this method does not catch.

#### EnsurePublicKey: `0x00413308`

- **Address:** header `0x004132fc`, first instruction `0x00413308`, 508 bytes of CIL; token `0x06000053`
- **Ghidra name:** `\ufffd\u3ab4\uecdd\uee78\u8788\u20c4\u1bf8\u5118`
- **Callers:** Form1_Load (main workflow) (`0x0600003B`)
- **Callees in this binary:** BuildRequestToken (`0x06000050`); HttpGet (`0x0600004F`)
- **Actions:**
  1. Reads `HKCU\Software\<ID>\Keys`, value `Public`.
  2. If empty: loops sending type `1` with suffix `:1:1` until a non-empty body is received, stores it as REG_SZ `Public`, returns true. The body is not validated.
  3. If present: writes `Public already exsits` to the console and returns true.

#### FetchSettings: `0x00413900`

- **Address:** header `0x004138f4`, first instruction `0x00413900`, 166 bytes of CIL; token `0x06000056`
- **Ghidra name:** `\u3955\ub5b0\uf668\uf625\u54fe\u6467\uca4d\uca04`
- **Callers:** Form2_Load (`0x0600000E`); Form3_Load (`0x06000031`); Form1_Load (main workflow) (`0x0600003B`)
- **Callees in this binary:** BuildRequestToken (`0x06000050`); HttpGet (`0x0600004F`)
- **Actions:**
  1. Sends type `2`.
  2. Splits the body at `+`: element 0 = countdown seconds, element 1 = Bitcoin address. Conversion errors are swallowed; the defaults then remain.

#### DownloadWallpaper: `0x004130cc`

- **Address:** header `0x004130c0`, first instruction `0x004130cc`, 505 bytes of CIL; token `0x06000052`
- **Ghidra name:** `\uc065\u3bc0\ucb12\u70de\u5ba4\uc75d\uad8b\u72e4`
- **Callers:** Form1_Load (main workflow) (`0x0600003B`)
- **Callees in this binary:** BuildRequestToken (`0x06000050`)
- **Actions:**
  1. Sends type `5`.
  2. Reads up to 10,485,760 bytes, writes `%APPDATA%\<ID>.img`, reads it back, stores it as REG_BINARY `Keys\Wallpaper`, deletes the file and sleeps 1,000 ms. Only `WebException` is caught.

#### SubmitPayment: `0x004136a4`

- **Address:** header `0x00413698`, first instruction `0x004136a4`, 590 bytes of CIL; token `0x06000055`
- **Ghidra name:** `\ufffd\u06c9\uab8d\ueca6\uedb4\u4615\ub59c\ucd97`
- **Callers:** Form2_Pay_Click (`0x06000010`)
- **Callees in this binary:** BuildRequestToken (`0x06000050`); HttpGet (`0x0600004F`)
- **Actions:**
  1. Builds the suffix from the payment structure: `:B:<transaction id>` (Bitcoin), `:M:<code>` (MoneyPak), or `:U:<currency1>:<voucher1>:<currency2>:<voucher2>:<country>` (Ukash).
  2. Sends type `4` with `HttpGet` and discards the response.

#### FetchPrivateKey: `0x00413510`

- **Address:** header `0x00413504`, first instruction `0x00413510`, 390 bytes of CIL; token `0x06000054`
- **Ghidra name:** `\uc371\u85f5\uaeea\u96ee\u7928\u8125\ue3b7\ub20c`
- **Callers:** Form4.DecryptWorker (`0x06000026`)
- **Callees in this binary:** BuildRequestToken (`0x06000050`); HttpGet (`0x0600004F`)
- **Actions:**
  1. If `Keys\Private` is non-empty, returns true.
  2. Otherwise sends type `3` every 1,000 ms or more until the body differs from the string `503`, and stores the body as `Keys\Private`.
  3. No other check is made: any other body, including an error page returned with status 200, is stored. `DecryptFile` errors are then swallowed while the list entries are still deleted.

### Stage 6: drive and file selection, file encryption

#### ListDrives: `0x00412754`

- **Address:** header `0x00412748`, first instruction `0x00412754`, 342 bytes of CIL; token `0x0600004C`
- **Ghidra name:** `\uf6b9\ub259\ua1ac\uc1f5\ua271\ua19c\u8a35\ua2f4`
- **Callers:** Form1_Load (main workflow) (`0x0600003B`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Returns `DriveInfo.Name` for each drive whose type is `Fixed`, `Removable` or `Network`.

#### IsExcludedDirectory: `0x004128b8`

- **Address:** header `0x004128ac`, first instruction `0x004128b8`, 373 bytes of CIL; token `0x0600004D`
- **Ghidra name:** `\u3189\u649b\u6c44\u747d\uace9\uf237\u4b75\u2218`
- **Callers:** WalkAndEncrypt (`0x0600005A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Lower-cases the path and tests six regular expressions (shown as C# literals): `c:\\users\\(.+)\\appdata\\(.+)?$`; `c:\\windows(\\$)?(.+)?$`; `c:\\program files(\\$)?(.+)?$`; `c:\\users\\public\\pictures\\sample pictures`; `c:\\program files \\(x64\\)(\\$)?(.+)?$`; `c:\\\\\\$(.+)?$`.
  2. Returns true on any match. All patterns are tied to drive `C:`.

#### WalkAndEncrypt: `0x00414250`

- **Address:** header `0x00414244`, first instruction `0x00414250`, 488 bytes of CIL; token `0x0600005A`
- **Ghidra name:** `\ua9bf\u3ae0\ufe33\u5af3\u9f94\u18da\uc18c\uc814`
- **Callers:** Form1_Load (main workflow) (`0x0600003B`); WalkAndEncrypt (`0x0600005A`)
- **Callees in this binary:** IsExcludedDirectory (`0x0600004D`); WalkAndEncrypt (`0x0600005A`); IsAlreadyEncrypted (`0x06000057`); EncryptFile (`0x06000058`)
- **Actions:**
  1. `Directory.GetFiles(dir, "*.*")`. For each file and each list entry equal to the lower-cased extension, if the path is not already a value name under `Files`, adds it to a list and calls `EncryptFile`.
  2. Recurses into each subdirectory for which `IsExcludedDirectory` is false. The exclusion test is applied to subdirectories, not to the starting root.
  3. One `try/catch` covers the whole directory: an exception writes the message to the console and abandons the rest of that directory and its subdirectories.

#### IsAlreadyEncrypted: `0x004139c4`

- **Address:** header `0x004139b8`, first instruction `0x004139c4`, 258 bytes of CIL; token `0x06000057`
- **Ghidra name:** `\u7572\uf5b2\u1d01\u76ff\ufffd\uc178\u179b\u34b6`
- **Callers:** WalkAndEncrypt (`0x0600005A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Returns true if the path is among the value names of the open `Files` key.
  2. The handle is the one opened by `Install` (0x06000048). In a process that had to create the key, the handle is null, so this call raises `NullReferenceException` at the first matching file; the `catch` in `WalkAndEncrypt` then abandons that directory. In the normal sequence the original creates the keys and the copy opens them.

#### EncryptFile: `0x00413ad4`

- **Address:** header `0x00413ac8`, first instruction `0x00413ad4`, 882 bytes of CIL; token `0x06000058`
- **Ghidra name:** `\u8c7d\uc47a\u1099\u0384\u613d\ub198\u94fd\uff8d`
- **Callers:** WalkAndEncrypt (`0x0600005A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Reads `Keys\Public` (default `No Public Key was found!`); returns if the value is empty.
  2. `FromXmlString(Public)` on a new `RSACryptoServiceProvider`.
  3. A new `AesCryptoServiceProvider` supplies a random 16-byte IV per file. The RSA public key encrypts those 16 bytes (PKCS#1 v1.5); the result is Base64 encoded (344 characters for RSA-2048).
  4. Creates `<file>.tmp`. A second AES provider uses the 16 bytes as **both key and IV** (`CreateEncryptor(iv, iv)`): AES-128-CBC with PKCS#7. The later `KeySize = 256` and `BlockSize = 128` assignments do not change the transform already created.
  5. Copies the original through the `CryptoStream` one byte at a time.
  6. Appends the Base64 text to the end of `<file>.tmp`.
  7. Result size for an original of n bytes: (floor(n/16)+1)*16 + 344. The size modulo 16 is therefore always 8. A zero-byte file becomes 360 bytes.
  8. Sets `HKCU\Software\<ID>\Files`, value name = full path, REG_DWORD = length of the Base64 text.
  9. Deletes the original and renames `<file>.tmp` to the original name. No extension is added.
  10. The `Files` value is written before the deletion. If the deletion fails, the listed path still holds the unencrypted content and `<file>.tmp` remains.

### Stage 7: wallpaper

#### ApplyWallpaper: `0x00412ed4`

- **Address:** header `0x00412ec8`, first instruction `0x00412ed4`, 489 bytes of CIL; token `0x06000051`
- **Ghidra name:** `\ua305\u480f\u780f\ucaa2\uc8bc\u3c72\uca51\u7e6f`
- **Callers:** Form1_Load (main workflow) (`0x0600003B`)
- **Callees in this binary:** SystemParametersInfo (P/Invoke, user32.dll) (`0x06000046`); MoveFileEx (P/Invoke, kernel32) (`0x06000045`)
- **Actions:**
  1. Builds `%APPDATA%\<ID>.img` and `<ID>.bmp`.
  2. Reads REG_BINARY `Keys\Wallpaper` (default is the string `Can't receive wallpaper`) and writes it to the `.img` file.
  3. `Image.FromFile(img)`, `Save(bmp)`.
  4. `SystemParametersInfo(20 /*SPI_SETDESKWALLPAPER*/, 0, bmp, 3)`; sets `HKCU\Control Panel\Desktop`, `WallpaperStyle` = 0.
  5. Sets Hidden on both files and `MoveFileEx(img, null, 4)`.
  6. No exception handling in the method: data that is not an image makes `Image.FromFile` raise, leaving the `.img` file in place.

#### SystemParametersInfo (P/Invoke, user32.dll): token `0x06000046`

- **Address:** none (P/Invoke declaration); token `0x06000046`
- **Callers:** ApplyWallpaper (`0x06000051`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Sets the desktop wallpaper.

### Stage 8: ransom window (Final.Form1)

Window title `CryptoLocker`. The window text states that files were encrypted with an RSA-2048 key generated for the computer, that the private key will be destroyed after the displayed time, and demands 300 USD / 300 EUR or a similar amount.

#### Form1_Tick: `0x0040eee4`

- **Address:** header `0x0040eed8`, first instruction `0x0040eee4`, 286 bytes of CIL; token `0x0600003C`
- **Ghidra name:** `\u642e\ua3f3\u18d3\uceb2\u5c46\u6c18\u2a62\u7bef`
- **Callers:** Form1_Load (main workflow) (`0x0600003B`); Form1.InitializeComponent (`0x06000043`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Decrements the countdown, converts it to a `TimeSpan` and updates day, hour, minute and second labels. Stops the timer below zero. No other action is taken at expiry.

#### Form1_Next_Click: `0x0040f010`

- **Address:** header `0x0040f004`, first instruction `0x0040f010`, 309 bytes of CIL; token `0x0600003D`
- **Ghidra name:** `\u90c1\u9713\uf46a\u2c23\ufffd\u677c\ufffd\u019b`
- **Callers:** Form1.InitializeComponent (`0x06000043`)
- **Callees in this binary:** Form2.ctor (`0x0600000B`); CheckStatus (`0x06000049`); Form4.ctor (`0x06000021`); Form3.ctor (`0x0600002B`)
- **Actions:**
  1. Disables the button.
  2. Neither `CheckStatus` call has an exception handler here; a non-numeric reply raises `FormatException` on the UI thread.
  3. `CheckStatus(url,4)` true: shows `Form4`. Otherwise `CheckStatus(url,3)` false: shows `Form2`; true: shows `Form3`.
  4. Hides `Form1`.

#### Form1_Here_Click: `0x0040f154`

- **Address:** header `0x0040f148`, first instruction `0x0040f154`, 43 bytes of CIL; token `0x0600003E`
- **Ghidra name:** `\u1be4\u6b2d\u9791\u86da\uf570\u6892\u28d9\ufffd`
- **Callers:** Form1.InitializeComponent (`0x06000043`)
- **Callees in this binary:** ShowFileList (`0x0600003A`)
- **Actions:**
  1. Click handler of the `HERE` label; calls `ShowFileList`.

#### ShowFileList: `0x0040e960`

- **Address:** header `0x0040e954`, first instruction `0x0040e960`, 234 bytes of CIL; token `0x0600003A`
- **Ghidra name:** `\ueb6a\u6938\u21ce\ub955\u8c41\u87b7\u38cb\u82a6`
- **Callers:** Form1_Here_Click (`0x0600003E`)
- **Callees in this binary:** ListEncryptedFiles (`0x0600005B`)
- **Actions:**
  1. Adds every value name from `ListEncryptedFiles` to a `ListView` and shows it.

#### Form1_FileList_Click: `0x0040f18c`

- **Address:** header `0x0040f180`, first instruction `0x0040f18c`, 27 bytes of CIL; token `0x0600003F`
- **Ghidra name:** `\u5b58\u115a\u921d\ua174\ubf6b\u0dcd\u36f0\u5383`
- **Callers:** Form1.InitializeComponent (`0x06000043`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Hides the list view.

#### Form1_Form_Click: `0x0040f1b4`

- **Address:** header `0x0040f1a8`, first instruction `0x0040f1b4`, 49 bytes of CIL; token `0x06000040`
- **Ghidra name:** `\uc003\u5b13\u499b\u903e\u3d89\u762c\u15de\u3502`
- **Callers:** Form1.InitializeComponent (`0x06000043`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Hides the list view.

#### Form1_FileList_MouseClick: `0x0040f1f4`

- **Address:** header `0x0040f1e8`, first instruction `0x0040f1f4`, 49 bytes of CIL; token `0x06000041`
- **Ghidra name:** `\ue664\ua2b7\ub1bb\uf8e8\u9d62\ube91\ued5b\ufffd`
- **Callers:** Form1.InitializeComponent (`0x06000043`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Hides the list view.

#### Form1.WndProc: `0x0040e820`

- **Address:** header `0x0040e814`, first instruction `0x0040e820`, 205 bytes of CIL; token `0x06000038`
- **Ghidra name:** `WndProc`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Discards `WM_SYSCOMMAND` (0x112) with `SC_MOVE` (0xF010) and `WM_NCLBUTTONDOWN` (0xA1) on `HTCAPTION` (2); passes other messages on.

#### Form1.CreateParams: `0x0040e8fc`

- **Address:** header `0x0040e8f0`, first instruction `0x0040e8fc`, 87 bytes of CIL; token `0x06000039`
- **Ghidra name:** `get_CreateParams`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Adds class style `0x200` (`CS_NOCLOSE`).

#### Form1.Dispose: `0x0040f234`

- **Address:** header `0x0040f228`, first instruction `0x0040f234`, 112 bytes of CIL; token `0x06000042`
- **Ghidra name:** `Dispose`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Standard designer disposal.

#### Form1.InitializeComponent: `0x0040f2b0`

- **Address:** header `0x0040f2a4`, first instruction `0x0040f2b0`, 10949 bytes of CIL; token `0x06000043`
- **Ghidra name:** `\u8c70\u13f3\u4433\u8ef2\u792c\u1103\ub55c\ue144`
- **Callers:** Form1.ctor (`0x06000037`)
- **Callees in this binary:** Form1_Tick (`0x0600003C`) [as delegate]; Form1_FileList_Click (`0x0600003F`) [as delegate]; Form1_Here_Click (`0x0600003E`) [as delegate]; Form1_Next_Click (`0x0600003D`) [as delegate]; Form1_FileList_MouseClick (`0x06000041`) [as delegate]; Form1_Form_Click (`0x06000040`) [as delegate]; Form1_Load (main workflow) (`0x0600003B`) [as delegate]
- **Actions:**
  1. Designer code: creates controls, sets texts and images, `ShowInTaskbar = false`, no minimise or maximise box, wires `Load`, `Click`, `MouseClick` and `Tick` handlers. The designer deadline placeholder is `12/13/2013 00:00:00 PM`.

### Stage 9: payment window (Final.Form2)

Offers `BitCoin (most cheap option)` (0.35 BTC), `MoneyPak (USA only)` (400 USD) and `Ukash` (two vouchers of 200 in EUR, GBP or USD).

#### Form2.ctor: `0x00409800`

- **Address:** header `0x004097f4`, first instruction `0x00409800`, 49 bytes of CIL; token `0x0600000B`
- **Ghidra name:** `.ctor`
- **Callers:** Form1_Next_Click (`0x0600003D`)
- **Callees in this binary:** Core.ctor (`0x06000060`); Form2.InitializeComponent (`0x0600000A`)
- **Actions:**
  1. Creates a new `Core` instance and a timer; calls the designer method.

#### Form2_Load: `0x00409980`

- **Address:** header `0x00409974`, first instruction `0x00409980`, 326 bytes of CIL; token `0x0600000E`
- **Ghidra name:** `\ubfed\uf8dc\u762e\u0de2\uc91c\ub46f\u417c\u9828`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** Form2.HidePanels (`0x06000011`); SelectDomain (`0x0600004B`); FetchSettings (`0x06000056`); Form2_Tick (`0x0600000F`) [as delegate]
- **Actions:**
  1. Hides the payment panels.
  2. Selects a domain, calls `FetchSettings`, starts a new countdown from the returned or default value (it is not carried over from `Form1`), selects payment option 0.
  3. The request runs on the UI thread; with no reachable server the retry loop in `HttpGet` blocks the window.

#### Form2_Tick: `0x00409ad4`

- **Address:** header `0x00409ac8`, first instruction `0x00409ad4`, 305 bytes of CIL; token `0x0600000F`
- **Ghidra name:** `\u642e\ua3f3\u18d3\uceb2\u5c46\u6c18\u2a62\u7bef`
- **Callers:** Form2.InitializeComponent (`0x0600000A`); Form2_Load (`0x0600000E`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Countdown label update; stops below zero.

#### Form2_Pay_Click: `0x00409c14`

- **Address:** header `0x00409c08`, first instruction `0x00409c14`, 1388 bytes of CIL; token `0x06000010`
- **Ghidra name:** `\u90c1\u9713\uf46a\u2c23\ufffd\u677c\ufffd\u019b`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** SubmitPayment (`0x06000055`); IsAllDigits (`0x06000047`); Form3.ctor (`0x0600002B`)
- **Actions:**
  1. Creates a `Form3` instance before validation.
  2. Bitcoin: transaction ID length must be 64 (message `Transaction ID must be 64 digits!`).
  3. MoneyPak: 12 to 16 characters, all digits (`Voucher code must be between 12 and 16 digits!`).
  4. Ukash: two 19-character vouchers and a selected country (`Voucher code must be 19 digits and country must be selected!`).
  5. If valid: disables the buttons, calls `SubmitPayment`, shows `Form3`, hides `Form2`.

#### IsAllDigits: `0x00411dac`

- **Address:** header `0x00411da0`, first instruction `0x00411dac`, 266 bytes of CIL; token `0x06000047`
- **Ghidra name:** `\u8449\u2b8f\u034a\u46b1\uc870\u246e\u177f\ue795`
- **Callers:** Form2_Pay_Click (`0x06000010`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Returns false if any character is outside `0`-`9`.

#### Form2.HidePanels: `0x0040a18c`

- **Address:** header `0x0040a180`, first instruction `0x0040a18c`, 92 bytes of CIL; token `0x06000011`
- **Ghidra name:** `\ufffd\uf11a\u072b\u9907\uaecc\ubb7d\u53b0\u164a`
- **Callers:** Form2_Load (`0x0600000E`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Hides the three payment panels.

#### Form2.ShowBitcoinPanel: `0x0040a1f4`

- **Address:** header `0x0040a1e8`, first instruction `0x0040a1f4`, 151 bytes of CIL; token `0x06000012`
- **Ghidra name:** `\u7e4d\u460d\ud0cd\ud2f7\u11f1\u6bd1\uf635\ucaf2`
- **Callers:** Form2_Option_Changed (`0x06000015`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Shows the Bitcoin panel and sets the address label to the server-supplied address. The designer default text is `18CJpdtdK1i5T6HvS2r6MrLZWkDW84NuKo`; it is replaced by this assignment.

#### Form2.ShowMoneyPakPanel: `0x0040a298`

- **Address:** header `0x0040a28c`, first instruction `0x0040a298`, 169 bytes of CIL; token `0x06000013`
- **Ghidra name:** `\u7028\u3a6a\u5d44\ud5f5\u88b4\u9fd7\u7960\u3a10`
- **Callers:** Form2_Option_Changed (`0x06000015`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Shows the MoneyPak panel.

#### Form2.ShowUkashPanel: `0x0040a350`

- **Address:** header `0x0040a344`, first instruction `0x0040a350`, 109 bytes of CIL; token `0x06000014`
- **Ghidra name:** `\u931d\ueeac\u08a6\u52cd\u2b0a\uba7e\u6d2d\u122f`
- **Callers:** Form2_Option_Changed (`0x06000015`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Shows the Ukash panel.

#### Form2_Option_Changed: `0x0040a3cc`

- **Address:** header `0x0040a3c0`, first instruction `0x0040a3cc`, 218 bytes of CIL; token `0x06000015`
- **Ghidra name:** `\u562d\uca55\ue939\ubda8\u05b4\u02c7\ucbe2\u09ca`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** Form2.ShowBitcoinPanel (`0x06000012`); Form2.ShowUkashPanel (`0x06000014`); Form2.ShowMoneyPakPanel (`0x06000013`)
- **Actions:**
  1. Shows the panel matching the combo-box index (0, 1, 2).

#### Form2_Link_BitcoinHome: `0x0040a4b4`

- **Address:** header `0x0040a4a8`, first instruction `0x0040a4b4`, 40 bytes of CIL; token `0x06000016`
- **Ghidra name:** `\u96e1\u35d0\u7209\u58e0\u22ef\u08c5\u470a\ud762`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. `Process.Start("http://bitcoin.org/en/")`.

#### Form2_Link_BitcoinStart: `0x0040a4e8`

- **Address:** header `0x0040a4dc`, first instruction `0x0040a4e8`, 40 bytes of CIL; token `0x06000017`
- **Ghidra name:** `\ufffd\ufffd\uff86\u28fd\u10d0\u84e1\ufd8c\u9da6`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. `Process.Start("http://bitcoin.org/en/getting-started")`.

#### Form2_Link_HowToBuy: `0x0040a51c`

- **Address:** header `0x0040a510`, first instruction `0x0040a51c`, 40 bytes of CIL; token `0x06000018`
- **Ghidra name:** `\u5552\u1721\ueee5\ucd4c\u01f9\u5c71\u7130\u1d9d`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. `Process.Start("http://howtobuybitcoins.info/")`.

#### Form2_Link_MoneyPak: `0x0040a550`

- **Address:** header `0x0040a544`, first instruction `0x0040a550`, 62 bytes of CIL; token `0x06000019`
- **Ghidra name:** `\u83cd\u68a8\ub189\u163d\u8616\ue023\u2cdb\uc38e`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. `Process.Start("http://www.moneypak.com")`.

#### Form2_Link_MoneyPakStores: `0x0040a59c`

- **Address:** header `0x0040a590`, first instruction `0x0040a59c`, 66 bytes of CIL; token `0x0600001A`
- **Ghidra name:** `\u096e\u6950\u7f32\u318f\ue044\u426c\ue9fb\uf42d`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. `Process.Start("https://www.moneypak.com/storelocator.aspx")`.

#### Form2_Link_Ukash: `0x0040a5ec`

- **Address:** header `0x0040a5e0`, first instruction `0x0040a5ec`, 40 bytes of CIL; token `0x0600001B`
- **Ghidra name:** `\u38fd\u91ce\u5d8c\u6994\u2104\u30e9\u6034\ufef1`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. `Process.Start("http://www.ukash.com")`.

#### Form2_Back_Click: `0x0040a620`

- **Address:** header `0x0040a614`, first instruction `0x0040a620`, 71 bytes of CIL; token `0x0600001C`
- **Ghidra name:** `\u7194\u4460\ucfd6\ucf5f\ufffd\ufffd\u253b\u65e3`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** Form1.ctor (`0x06000037`)
- **Actions:**
  1. Disables the buttons, creates and shows a new `Form1`, hides `Form2`.
  2. Showing the new form runs `Form1_Load` again: installation steps, server selection, another watchdog thread, the status request and, on reply 1 or 0, another drive walk that picks up files not yet listed.

#### Form2_Copy_Click: `0x0040a674`

- **Address:** header `0x0040a668`, first instruction `0x0040a674`, 57 bytes of CIL; token `0x0600001D`
- **Ghidra name:** `\u34be\uee74\u4d8d\u7a07\u8342\ue7ef\u571c\uceda`
- **Callers:** Form2.InitializeComponent (`0x0600000A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. `Clipboard.SetText` of the Bitcoin address label.

#### Form2.WndProc: `0x00409840`

- **Address:** header `0x00409834`, first instruction `0x00409840`, 218 bytes of CIL; token `0x0600000C`
- **Ghidra name:** `WndProc`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Same filtering as `Form1.WndProc`.

#### Form2.CreateParams: `0x00409928`

- **Address:** header `0x0040991c`, first instruction `0x00409928`, 73 bytes of CIL; token `0x0600000D`
- **Ghidra name:** `get_CreateParams`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Adds `CS_NOCLOSE`.

#### Form2.Dispose: `0x00402d7c`

- **Address:** header `0x00402d70`, first instruction `0x00402d7c`, 74 bytes of CIL; token `0x06000009`
- **Ghidra name:** `Dispose`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Standard designer disposal.

#### Form2.InitializeComponent: `0x00402dd4`

- **Address:** header `0x00402dc8`, first instruction `0x00402dd4`, 27166 bytes of CIL; token `0x0600000A`
- **Ghidra name:** `\u8c70\u13f3\u4433\u8ef2\u792c\u1103\ub55c\ue144`
- **Callers:** Form2.ctor (`0x0600000B`)
- **Callees in this binary:** Form2_Load (`0x0600000E`) [as delegate]; Form2_Link_BitcoinHome (`0x06000016`) [as delegate]; Form2_Pay_Click (`0x06000010`) [as delegate]; Form2_Tick (`0x0600000F`) [as delegate]; Form2_Link_BitcoinStart (`0x06000017`) [as delegate]; Form2_Link_Ukash (`0x0600001B`) [as delegate]; Form2_Link_MoneyPak (`0x06000019`) [as delegate]; Form2_Back_Click (`0x0600001C`) [as delegate]; Form2_Option_Changed (`0x06000015`) [as delegate]; Form2_Copy_Click (`0x0600001D`) [as delegate]; Form2_Link_HowToBuy (`0x06000018`) [as delegate]; Form2_Link_MoneyPakStores (`0x0600001A`) [as delegate]
- **Actions:**
  1. Designer code, including a 244-entry country list, payment instructions, links and event wiring.

### Stage 10: waiting window (Final.Form3)

Text includes `Waiting for payment activation`, `Please do not restart your computer!` and a statement that processing may take up to 48 hours.

#### Form3.ctor: `0x0040c0b0`

- **Address:** header `0x0040c0a4`, first instruction `0x0040c0b0`, 49 bytes of CIL; token `0x0600002B`
- **Ghidra name:** `.ctor`
- **Callers:** Form2_Pay_Click (`0x06000010`); Form4.UnwiredHandler (`0x06000025`); Form1_Next_Click (`0x0600003D`)
- **Callees in this binary:** Core.ctor (`0x06000060`); Form3.InitializeComponent (`0x06000035`)
- **Actions:**
  1. Creates a `Core` instance and a timer; calls the designer method.

#### Form3_Load: `0x0040c368`

- **Address:** header `0x0040c35c`, first instruction `0x0040c368`, 347 bytes of CIL; token `0x06000031`
- **Ghidra name:** `\uffc6\ud202\u2ac8\u7bbc\u20c7\u04e7\u86bd\uad10`
- **Callers:** Form3.InitializeComponent (`0x06000035`)
- **Callees in this binary:** SelectDomain (`0x0600004B`); Form3.PollThunk (`0x06000036`) [as delegate]; Form3.SetWaitingState (`0x0600002E`); FetchSettings (`0x06000056`); Form3_Tick (`0x06000032`) [as delegate]
- **Actions:**
  1. Selects a domain, calls `FetchSettings`, starts a countdown, starts the marquee, calls `SetWaitingState`, starts the polling thread.

#### Form3.SetWaitingState: `0x0040c204`

- **Address:** header `0x0040c1f8`, first instruction `0x0040c204`, 54 bytes of CIL; token `0x0600002E`
- **Ghidra name:** `\u793b\ufffd\u25ab\u4b97\u9d71\u2b1e\u2b68\ufa18`
- **Callers:** Form3_Load (`0x06000031`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Disables the Next button and hides the received-payment label.

#### Form3.PollThunk: `0x0040e7a4`

- **Address:** header `0x0040e798`, first instruction `0x0040e7a4`, 21 bytes of CIL; token `0x06000036`
- **Ghidra name:** `\u9321\ufffd\ua3bd\u9eab\uf0bb\u4083\u8398\u97f6`
- **Callers:** Form3_Load (`0x06000031`)
- **Callees in this binary:** Form3.PollPayment (`0x06000030`)
- **Actions:**
  1. Compiler-generated thread body; calls `PollPayment`.

#### Form3.PollPayment: `0x0040c2ac`

- **Address:** header `0x0040c2a0`, first instruction `0x0040c2ac`, 176 bytes of CIL; token `0x06000030`
- **Ghidra name:** `\ufd85\uaccb\u5a43\u4e10\ufe64\ub02c\u926f\u5820`
- **Callers:** Form3.PollThunk (`0x06000036`)
- **Callees in this binary:** CheckStatus (`0x06000049`); Form3.SetActivatedState (`0x0600002F`)
- **Actions:**
  1. Every 30,000 ms calls `CheckStatus(url,3)`; on true calls `SetActivatedState` and leaves the loop.
  2. Runs on a background thread with no exception handler. A non-numeric reply raises `FormatException`, which by .NET 2.0 default behaviour terminates the process; a second instance and the autostart values remain.

#### Form3.SetActivatedState: `0x0040c248`

- **Address:** header `0x0040c23c`, first instruction `0x0040c248`, 87 bytes of CIL; token `0x0600002F`
- **Ghidra name:** `\ue6e9\u0a3b\u30f4\u018f\uf519\ua989\u1b86\u2933`
- **Callers:** Form3.PollPayment (`0x06000030`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Hides the progress bar, enables Next and shows the received-payment label.

#### Form3_Tick: `0x0040c4d0`

- **Address:** header `0x0040c4c4`, first instruction `0x0040c4d0`, 300 bytes of CIL; token `0x06000032`
- **Ghidra name:** `\u642e\ua3f3\u18d3\uceb2\u5c46\u6c18\u2a62\u7bef`
- **Callers:** Form3_Load (`0x06000031`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Countdown label update.

#### Form3_Next_Click: `0x0040c608`

- **Address:** header `0x0040c5fc`, first instruction `0x0040c608`, 59 bytes of CIL; token `0x06000033`
- **Ghidra name:** `\u90c1\u9713\uf46a\u2c23\ufffd\u677c\ufffd\u019b`
- **Callers:** Form3.InitializeComponent (`0x06000035`)
- **Callees in this binary:** Form4.ctor (`0x06000021`)
- **Actions:**
  1. Shows `Form4`, hides `Form3`.

#### Form3.WndProc: `0x0040c0f0`

- **Address:** header `0x0040c0e4`, first instruction `0x0040c0f0`, 179 bytes of CIL; token `0x0600002C`
- **Ghidra name:** `WndProc`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Same filtering as `Form1.WndProc`.

#### Form3.CreateParams: `0x0040c1b0`

- **Address:** header `0x0040c1a4`, first instruction `0x0040c1b0`, 69 bytes of CIL; token `0x0600002D`
- **Ghidra name:** `get_CreateParams`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Adds `CS_NOCLOSE`.

#### Form3.Dispose: `0x0040c650`

- **Address:** header `0x0040c644`, first instruction `0x0040c650`, 44 bytes of CIL; token `0x06000034`
- **Ghidra name:** `Dispose`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Standard designer disposal.

#### Form3.InitializeComponent: `0x0040c688`

- **Address:** header `0x0040c67c`, first instruction `0x0040c688`, 8462 bytes of CIL; token `0x06000035`
- **Ghidra name:** `\u8c70\u13f3\u4433\u8ef2\u792c\u1103\ub55c\ue144`
- **Callers:** Form3.ctor (`0x0600002B`)
- **Callees in this binary:** Form3_Load (`0x06000031`) [as delegate]; Form3_Next_Click (`0x06000033`) [as delegate]
- **Actions:**
  1. Designer code: controls, texts, event wiring.

### Stage 11: decryption and removal (Final.Form4)

#### Form4.ctor: `0x0040a72c`

- **Address:** header `0x0040a720`, first instruction `0x0040a72c`, 63 bytes of CIL; token `0x06000021`
- **Ghidra name:** `.ctor`
- **Callers:** Form3_Next_Click (`0x06000033`); Form1_Next_Click (`0x0600003D`)
- **Callees in this binary:** Core.ctor (`0x06000060`); Form4.InitializeComponent (`0x06000028`)
- **Actions:**
  1. Creates a `Core` instance and a timer; calls the designer method.

#### Form4_Load: `0x0040a8b8`

- **Address:** header `0x0040a8ac`, first instruction `0x0040a8b8`, 241 bytes of CIL; token `0x06000024`
- **Ghidra name:** `\ufffd\u84e4\u7cac\u83ef\ub344\uea57\u9af7\ub1c0`
- **Callers:** Form4.InitializeComponent (`0x06000028`)
- **Callees in this binary:** Form4.DisplayClass.ctor (`0x06000029`); SelectDomain (`0x0600004B`); Form4.DecryptThunk (`0x0600002A`) [as delegate]; DeriveHostId (`0x0600004E`); ListEncryptedFiles (`0x0600005B`)
- **Actions:**
  1. `DeriveHostId`, `ListEncryptedFiles`, selects a domain and starts a thread running `DecryptWorker`.

#### Form4.DecryptThunk: `0x0040c074`

- **Address:** header `0x0040c068`, first instruction `0x0040c074`, 48 bytes of CIL; token `0x0600002A`
- **Ghidra name:** `\u966e\u3994\u9a50\ue6c4\ufffd\u7b3f\u6889\u2da1`
- **Callers:** Form4_Load (`0x06000024`)
- **Callees in this binary:** Form4.DecryptWorker (`0x06000026`)
- **Actions:**
  1. Compiler-generated closure; calls `DecryptWorker(url)`.

#### Form4.DecryptWorker: `0x0040aa10`

- **Address:** header `0x0040aa04`, first instruction `0x0040aa10`, 719 bytes of CIL; token `0x06000026`
- **Ghidra name:** `\u485f\uc802\u85ed;\ueac7\u5243\ubc6c\u7dd1`
- **Callers:** Form4.DecryptThunk (`0x0600002A`)
- **Callees in this binary:** DecryptDesktop (`0x0600005E`); Uninstall (`0x0600005F`); CountEncryptedFiles (`0x0600005D`); DecryptListedFile (`0x0600005C`); FetchPrivateKey (`0x06000054`)
- **Actions:**
  1. `Sleep(5000)`, then `FetchPrivateKey`.
  2. Sets the progress bar maximum to `CountEncryptedFiles` and calls `DecryptListedFile` for each non-empty value name.
  3. Shows a Retry/Cancel `MessageBox` titled `Attention!`: files that were not decrypted may be moved to the desktop before Retry; Cancel deletes the software.
  4. Retry: `DecryptDesktop`, then `Uninstall`. Cancel: `Uninstall`.
  5. `Application.Exit()`.

#### ListEncryptedFiles: `0x00414460`

- **Address:** header `0x00414454`, first instruction `0x00414460`, 115 bytes of CIL; token `0x0600005B`
- **Ghidra name:** `\u954a\u4dd6\u4dac\ued8f\ud52e\u097c\ufffd\ub7fe`
- **Callers:** Form4_Load (`0x06000024`); ShowFileList (`0x0600003A`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Opens `HKCU\Software\<ID>\Files` and returns its value names.

#### CountEncryptedFiles: `0x004145f0`

- **Address:** header `0x004145e4`, first instruction `0x004145f0`, 131 bytes of CIL; token `0x0600005D`
- **Ghidra name:** `\ub0b7\u56b2\u8ab4\u6244\uc14f\ubb7d\u72c9\uf2cb`
- **Callers:** Form4.DecryptWorker (`0x06000026`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Number of value names minus 1 (the default value).

#### DecryptListedFile: `0x004144e0`

- **Address:** header `0x004144d4`, first instruction `0x004144e0`, 244 bytes of CIL; token `0x0600005C`
- **Ghidra name:** `\u5f6f\u8f43\ue6cb\uaf49\u4b97\u30e9\u2f6b\ub723`
- **Callers:** Form4.DecryptWorker (`0x06000026`)
- **Callees in this binary:** DecryptFile (`0x06000059`)
- **Actions:**
  1. If the file exists, calls `DecryptFile` with errors swallowed. Deletes the registry value in every case, including after a failed decryption.

#### DecryptFile: `0x00413e88`

- **Address:** header `0x00413e7c`, first instruction `0x00413e88`, 901 bytes of CIL; token `0x06000059`
- **Ghidra name:** `\u98dd\uf9d0\u2724\uf4cf\u3464\ub7d0\ufffd\u09bc`
- **Callers:** DecryptListedFile (`0x0600005C`); DecryptDesktop (`0x0600005E`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Sets `RSACryptoServiceProvider.UseMachineKeyStore = true`; loads `Keys\Private` as XML.
  2. Reads the last 344 bytes, Base64 decodes and RSA decrypts them to the 16-byte value.
  3. Truncates the file by 344 bytes.
  4. Decrypts with `AesManaged` (key = IV = the 16 bytes) to `<file>.tmp`, deletes the encrypted file and renames.

#### DecryptDesktop: `0x00414680`

- **Address:** header `0x00414674`, first instruction `0x00414680`, 449 bytes of CIL; token `0x0600005E`
- **Ghidra name:** `\u330a\u02d6\u2f4d\uf57c\u6557\uc8da\u5a1f\u5910`
- **Callers:** Form4.DecryptWorker (`0x06000026`)
- **Callees in this binary:** DecryptFile (`0x06000059`)
- **Actions:**
  1. For each Desktop file whose extension equals a list entry (case-sensitive), calls `DecryptFile` with errors swallowed.

#### Uninstall: `0x00414860`

- **Address:** header `0x00414854`, first instruction `0x00414860`, 804 bytes of CIL; token `0x0600005F`
- **Ghidra name:** `\u5e96\u9c36\ubeec\u8d77\ud75e\u8070\u1af5\u32a3`
- **Callers:** Form4.DecryptWorker (`0x06000026`)
- **Callees in this binary:** MoveFileEx (P/Invoke, kernel32) (`0x06000045`)
- **Actions:**
  1. Deletes the `Run` value `<ID>` and the `RunOnce` value `*<ID>`.
  2. `DeleteSubKeyTree` of `HKCU\Software\<ID>`.
  3. If `%APPDATA%\<ID>.exe` exists: sets Hidden, `MoveFileEx(..., null, 4)`, deletes `<ID>.bmp`.
  4. Starts `taskkill /F /IM <own module>`.

#### Form4.UnwiredHandler: `0x0040a9b8`

- **Address:** header `0x0040a9ac`, first instruction `0x0040a9b8`, 75 bytes of CIL; token `0x06000025`
- **Ghidra name:** `\u90c1\u9713\uf46a\u2c23\ufffd\u677c\ufffd\u019b`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** Form3.ctor (`0x0600002B`)
- **Actions:**
  1. Hides the form and shows `Form3`. No reference to this method was found.

#### Form4.WndProc: `0x0040a778`

- **Address:** header `0x0040a76c`, first instruction `0x0040a778`, 208 bytes of CIL; token `0x06000022`
- **Ghidra name:** `WndProc`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Same filtering as `Form1.WndProc`.

#### Form4.CreateParams: `0x0040a854`

- **Address:** header `0x0040a848`, first instruction `0x0040a854`, 87 bytes of CIL; token `0x06000023`
- **Ghidra name:** `get_CreateParams`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Adds `CS_NOCLOSE`.

#### Form4.Dispose: `0x0040acec`

- **Address:** header `0x0040ace0`, first instruction `0x0040acec`, 108 bytes of CIL; token `0x06000027`
- **Ghidra name:** `Dispose`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Standard designer disposal.

#### Form4.InitializeComponent: `0x0040ad64`

- **Address:** header `0x0040ad58`, first instruction `0x0040ad64`, 4829 bytes of CIL; token `0x06000028`
- **Ghidra name:** `\u8c70\u13f3\u4433\u8ef2\u792c\u1103\ub55c\ue144`
- **Callers:** Form4.ctor (`0x06000021`)
- **Callees in this binary:** Form4_Load (`0x06000024`) [as delegate]
- **Actions:**
  1. Designer code: texts `Files decryption`, `Your payment information is activated!`, `Search and recovery of encrypted files!`.

#### Form4.DisplayClass.ctor: `0x0040c050`

- **Address:** header `0x0040c044`, first instruction `0x0040c050`, 21 bytes of CIL; token `0x06000029`
- **Ghidra name:** `.ctor`
- **Callers:** Form4_Load (`0x06000024`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Compiler-generated closure constructor.

### Compiler-generated and designer support code

These methods contain no behaviour specific to the sample.

#### Resources.ctor: `0x00402c7c`

- **Address:** header `0x00402c70`, first instruction `0x00402c7c`, 47 bytes of CIL; token `0x06000005`
- **Ghidra name:** `.ctor`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Empty constructor.

#### Resources.ResourceManager: `0x00402cb8`

- **Address:** header `0x00402cac`, first instruction `0x00402cb8`, 107 bytes of CIL; token `0x06000006`
- **Ghidra name:** `\u145e\u8c31\u609c\u52f1\ud31a\u5790\u6de4\u1d20`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Lazily creates `ResourceManager("AutoUpdate.Properties.Resources")`.

#### Resources.get_Culture: `0x00402d30`

- **Address:** header `0x00402d24`, first instruction `0x00402d30`, 13 bytes of CIL; token `0x06000007`
- **Ghidra name:** `\ufffd\u4b53\u5350\ucc4f\u9e95\u1ebe\u1d02\ub971`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Property getter.

#### Resources.set_Culture: `0x00402d4c`

- **Address:** header `0x00402d40`, first instruction `0x00402d4c`, 35 bytes of CIL; token `0x06000008`
- **Ghidra name:** `\u1c0b\u7718\ub56b\u7ff8\u6200\u7145\ua3b1\ubf98`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Property setter.

#### Settings.get_Default: `0x0040a6bc`

- **Address:** header `0x0040a6b0`, first instruction `0x0040a6bc`, 13 bytes of CIL; token `0x0600001E`
- **Ghidra name:** `\u4f50\u6f9b\u9e62\ueafc\u19f1\u648e\uec32\uca6a`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Property getter.

#### Settings.ctor: `0x0040a6d8`

- **Address:** header `0x0040a6cc`, first instruction `0x0040a6d8`, 21 bytes of CIL; token `0x0600001F`
- **Ghidra name:** `.ctor`
- **Callers:** Settings.cctor (`0x06000020`)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. `ApplicationSettingsBase` constructor.

#### Settings.cctor: `0x0040a6fc`

- **Address:** header `0x0040a6f0`, first instruction `0x0040a6fc`, 35 bytes of CIL; token `0x06000020`
- **Ghidra name:** `.cctor`
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** Settings.ctor (`0x0600001F`)
- **Actions:**
  1. Static constructor creating the synchronised default settings instance.

#### ConfusedByAttribute.ctor: `0x00419d31`

- **Address:** header `0x00419d30`, first instruction `0x00419d31`, 7 bytes of CIL; token `0x060003BE`
- **Ghidra name:** none
- **Callers:** no direct caller in the code (runtime, framework or override dispatch, or unused)
- **Callees in this binary:** framework APIs only, or none
- **Actions:**
  1. Protector marker attribute; value `Confuser v1.9.0.0`. Ghidra did not create a function at its code address `0x00419d31`.


### Not analysed, or analysed only in part

- The four `InitializeComponent` methods (51,406 bytes of IL): texts, window properties and event wiring only.
- 845 methods of the protector's proxy delegate types: replaced by their targets, not documented one by one.
- Images and icons in the resource DLL: extracted, no code.
- Ghidra's x86 interpretation of managed methods: not used.
- Server behaviour: no server was contacted.

## Detection

- **File:** `%APPDATA%\<10 upper-case hex characters>.exe`, `.img` and `.bmp` sharing one name; a PE with version description `Microsoft Windows Auto Update` outside Windows update locations. Encrypted files keep their name, end with 344 Base64 characters and have a size of 8 modulo 16.
- **Registry:** `Run` value `<10 hex>` together with `RunOnce` value `*<10 hex>` pointing into `%APPDATA%`; a key `HKCU\Software\<10 hex>` with subkeys `Keys` and `Files`.
- **Process:** a process in `%APPDATA%` started by an executable that is then terminated with `taskkill /F /IM <name>`; two instances of the same image, one a child of the other, with respawn after termination (the respawn is from the code). Response has to account for the watchdog: both instances and the autostart values need to be handled together.
- **Network:** DNS queries for `cabin.su`, `wrax.ru`, `icals.ru`, `hips.su`, `yot.su`; HTTP `GET` whose path matches `^/[A-Za-z0-9+/]{342}==$`, with a `Host` header, no `User-Agent`.

```yara
rule CryptoLocker_NET_Confuser_5291232b
{
    meta:
        description = "File on disk: Confuser-protected .NET sample with these version strings"
        sha256 = "5291232b297dfcb56f88b020ec7b896728f139b98cef7ab33d4f84c85a06d553"
    strings:
        $conf  = "Confuser v1.9.0.0" ascii
        $guid  = "cfefd6f2-f8aa-45fa-bab9-3522be66bf82" ascii
        $ver   = "Microsoft Windows Auto Update.exe" wide
        $api1  = "MoveFileEx" ascii
        $api2  = "SystemParametersInfo" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 600KB and $conf and
        ($guid or $ver) and all of ($api*)
}

rule CryptoLocker_NET_decoded_strings
{
    meta:
        description = "Process memory or deobfuscated module: decoded configuration strings"
    strings:
        $d1  = "cabin.su" wide
        $d2  = "wrax.ru" wide
        $d3  = "icals.ru" wide
        $d4  = "hips.su" wide
        $d5  = "yot.su" wide
        $iv  = "bSMMwxDWhhkyLIU/Q4dWXg==" wide
        $pub = "<RSAKeyValue><Modulus>3YUdEa5ACyZ/51u81ESh8P5NOyMF3OAam" wide
        $s1  = "Public already exsits" wide
    condition:
        $iv or $pub or (3 of ($d*) and $s1)
}
```

The first rule was matched against the sample file and the second against the deobfuscated module. Neither was tested against a clean-file corpus.

## MITRE ATT&CK

Entries marked * are this analysis's own mapping and are not in the Triage matrix.

| Tactic | Technique | Evidence |
|---|---|---|
| Persistence, Privilege Escalation | T1547.001 Registry Run Keys / Startup Folder | `Run` and `RunOnce\*` values (observed) |
| Defense Evasion | T1112 Modify Registry | `Software\<ID>` keys (observed) |
| Discovery | T1012 Query Registry | `MachineGuid` read (code; the derived name was observed) |
| Discovery | T1082 System Information Discovery | `MachineGuid` used as host identity (code) |
| Defense Evasion | T1027.002 Software Packing* | Confuser protection (static) |
| Defense Evasion | T1140 Deobfuscate/Decode Files or Information* | Runtime decryption of constants and resources (code) |
| Defense Evasion | T1622 Debugger Evasion* | Managed debugger and profiler checks (code) |
| Defense Evasion | T1036 Masquerading* | Version information naming a Windows update (static) |
| Defense Evasion | T1070.004 File Deletion* | Original scheduled for deletion (observed) |
| Defense Evasion | T1564.001 Hidden Files and Directories* | Hidden attribute set on executable and image files (code) |
| Discovery | T1083 File and Directory Discovery* | Drive walk (code) |
| Command and Control | T1071.001 Web Protocols* | HTTP requests (observed) |
| Command and Control | T1573.002 Asymmetric Cryptography* | RSA-encrypted request paths (observed paths; algorithm from code) |
| Command and Control | T1008 Fallback Channels* | Five server names (observed in Triage DNS) |
| Impact | T1486 Data Encrypted for Impact* | Encryption routine (code only) |
| Impact | T1491.001 Internal Defacement* | Wallpaper replacement (code only) |

Deliberately not tagged:

- **T1217 Browser Information Discovery** and **T1124 System Time Discovery** (in the Triage matrix): the entries are unattributed or attributed to Chrome, and the code reads no browser data.
- **T1016 System Network Configuration Discovery** (in the Triage matrix): the registry reads match framework name resolution; no code collects network configuration.
- **T1055 Process Injection:** no injection code.
- **T1490 Inhibit System Recovery:** no shadow-copy or backup command is present.
- **T1041 Exfiltration Over C2 Channel:** no file content is sent. Payment data is entered by the user.
- **T1134 Access Token Manipulation:** no explicit privilege code.

## Confidence and limits

**Observed.** Registry writes, self-copy, process creation and command lines, delete-on-reboot entry, four HTTP requests with simulated replies, `Keys\Public` and `Keys\Wallpaper` contents, the `.img` file, the ransom window, and DNS queries in all three captures.

**From the code only.** Unpacking in memory, anti-debug and anti-dump, drive enumeration, encryption, the wallpaper change, settings, payment, waiting, decryption, removal and the watchdog loop.

**Inferred.** Request types of the four HTTP requests; the reason encryption was not performed; the second instance waiting on the mutex; the attribution of Triage tags to framework behaviour.

**Not established.** Genuine server behaviour and replies; whether any server name was ever operated for this build; delivery method; behaviour after a reboot; the origin of the further sample process entry in Triage; the relation between the Procmon record and the packet capture.

Evidence not analysed or not available: Procmon events of processes other than the four sample processes beyond a search for relevant entries; Autoruns entries other than the two autostart values; TLS payloads in the local capture (server names there are Microsoft services); SMB traffic to a lab file share, beyond its file names; Triage memory dumps and machine-readable reports, which were not supplied; Triage browser traffic beyond DNS and HTTP host names; the registry snapshot files beyond the `MachineGuid` value.

*Sources: the sample file and the runtime records listed in Summary. All unpacking and decoding was static.*

## References

- MITRE ATT&CK, T1486 Data Encrypted for Impact: https://attack.mitre.org/techniques/T1486/
- MITRE ATT&CK, T1547.001 Registry Run Keys / Startup Folder: https://attack.mitre.org/techniques/T1547/001/
- Microsoft Learn, `MoveFileExW`: https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-movefileexw
- Microsoft Learn, `SystemParametersInfoW`: https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-systemparametersinfow
- Microsoft Learn, Run and RunOnce registry keys: https://learn.microsoft.com/windows/win32/setupapi/run-and-runonce-registry-keys
