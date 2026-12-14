---
title: "PWS:Win64/Unknown_GTAVI (zVA8hU59.exe)"
description: "`GTAVI.Launcher.setup.zip` is a 1,516,276-byte archive presented as the installer for a game launcher. Inside, the folder `GTAVI Launcher setup` holds an 804,688-byte `Setup.exe` carrying an intact Notepad++ Authenticode signature over WinGup 5.31, a 4,608-byte `gup.xml`, and an 11,945,320-byte `libcurl.dll` that no copy of WinGup ships with. Analysis dated 11 December 2026: three x64 binaries read statically, two Triage behavioural runs (sample `261129-rtsz6sdt3z`), one local Process Monitor capture and three packet captures."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-12-11
---

*Analysis dated 11 December 2026. All three binaries were read statically; no file in this set, and nothing extracted from them, was executed on an analysis host. Runtime statements below come from evidence supplied with the case: Triage sample `261129-rtsz6sdt3z` (behavioural runs `behavioral1` on `win10v2004-20260911-en` and `behavioral2` on `win11ltsc2024-20260911-en`, plus `static1`), a Process Monitor capture and a packet capture from a separate interactive Windows 10 lab run, and two packet captures from the Triage runs. No host, domain or URL found in the samples was contacted, and no external service was given any sample content.*

## Summary

`Setup.exe` is WinGup 5.31, the Notepad++ generic updater, renamed and left unmodified: the Authenticode digest stored in its signature matches the hash recomputed over this file. It imports `libcurl.dll` by name with no path, and the archive placed a substitute `libcurl.dll` in the same directory, so the application-directory lookup wins and the substitute is loaded into the signed process.

**That `libcurl.dll` is a façade: 54 exported `curl_*` names whose stubs all reach one routine that resolves its own API table from the PEB, starts a worker thread and blocks on it. The thread finds a section named `odcfpvac`, compacts it from 599,040 bytes to 7,680, XOR-decodes it, and executes the result as an AES-128-CTR + XOR stage that reassembles a 690,688-byte x64 executable from four chunks, writes it to `%TEMP%` under a random eight-character base62 name and starts it.** That executable, analysed here as `zVA8hU59.exe`, is the payload: a fully string-encrypted, control-flow-flattened, unsigned remote-access client with a VirtualBox/CPUID/sleep-based anti-analysis suite, an AMSI patch, Task Scheduler persistence, a `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` install path, a WebSocket channel to a `.duckdns.org` host on port 406, an HTTP channel to `moooooooooooops.cv:408` with fragments staged under `HKCU\Software\WinRAR\Libs`, and a native injector with a reflective-loading stub.

The three channels are separate claims, and the evidence separates them. In both behavioural runs and in the lab run the loader stage ran to completion: the dropped executable was written and started, two PowerShell `Add-MpPreference` command lines and one `cmd.exe /C gpupdate /force` executed, and `WriteProcessMemory` events are attributed to the `Setup.exe` process. **No C2 traffic was captured in any of the three environments: zero frames on port 406 or 408, and no DNS lookup of either attacker-named host.** Every command-and-control, persistence, injection and AMSI statement in this post therefore describes code that was read, not code that was seen to run, except where noted.

| | |
|---|---|
| Archive | `GTAVI.Launcher.setup.zip`, 1,516,276 bytes, SHA-256 `517c2c95f7dc0c8492d4e6d531b7d272674d0268910f8404adf181c4ae242d0e` |
| Signed host | `Setup.exe`, 804,688 bytes, SHA-256 `eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1`, WinGup 5.31, signer `O = "Notepad++", CN = "Notepad++"` |
| Loader | `libcurl.dll`, 11,945,320 bytes, SHA-256 `19723e9fd096998b1b99dde7e69033c12c83f4cf9ca47568e8b790b0d0026a1d`, unsigned, zero imports |
| Payload | `zVA8hU59.exe`, 690,688 bytes, SHA-256 `96e95d05c43b5ea43414deec8ab83d7d78931caadaeb647b462f05bd5398df49`, unsigned, x64 console-subsystem GUI flag |
| Naming | The case folder label is `complete.PWSWin32Unknown!exe_GTAVI`. All three binaries are PE32+ `0x8664` images, so the `!Win32` platform token in that label does not describe them; the title above uses `Win64`. No Microsoft detection for these hashes was checked, and none is claimed. |

## Concepts used in this sample

- **DLL search-order hijacking of a signed host.** An application launched by full path searches its own directory before the system directories. `Setup.exe` imports `libcurl.dll` by name only, and a substitute copy is delivered beside it. The host's signature stays valid because the host file is untouched.
- **Export façade instead of export forwarding.** All 54 `curl_*` exports are ordinary exported RVAs into the loader's own `.text`; there are no forwarder entries and no genuine libcurl code. The names satisfy the import table; the bodies ignore their arguments.
- **Import-free API resolution.** The DLL declares zero imports. Function addresses come from a PEB walk over `InMemoryOrderModuleList`, FNV-style name hashing (`h = 0x1505`, `h = h * 0x21 ^ byte`), and a hash lookup against a `0x9b907992` target that resolves to `LdrGetProcedureAddress`. Twenty-four API slots are filled this way.
- **Hidden section with stride compaction.** A 599,040-byte section named `odcfpvac` is located by an eight-byte name compare at run time, not by a fixed address. Two bytes are kept per 156-byte source stride (2 kept, 154 skipped), collapsing the section to 7,680 bytes, which are then XOR-decrypted with a 16-byte key and left executable via a `PAGE_READWRITE` → `PAGE_EXECUTE_READ` pair.
- **AES-128-CTR plus XOR stage decryptor.** A 7,680-byte stage at the section base dispatches on a mode argument. Mode 0 is AES-128-CTR with a 16-byte key and a 12-byte nonce; the keystream was reproduced offline and matched 172,592 ciphertext bytes byte-for-byte, and the four encrypted payload chunks reassemble to the file on disk exactly.
- **Fragment reassembly staged in the registry.** Four chunks of `0x2a230`, `0x2a2c2`, `0x2a297` and `0x2a277` bytes sum to `0xa8a00`, the written length. In the payload, the same pattern continues over the network: fragments are stored as `REG_BINARY` values under `HKCU\Software\WinRAR\Libs` with `%s_%s_tempchunk_%d` / `%s_%s_chunk_%d` names and reassembled into a heap buffer.
- **Thread-local-string arena.** The payload keeps 216 obfuscated strings in a per-thread arena reached through `ThreadLocalStoragePointer + _tls_index * 8`, populated by 54 length-hard-coded accessors and read back through 216 getters. 219 of the 426 functions reference the arena.
- **Per-index rotate-and-XOR string encoding.** `plain[i] = ROR8(cipher[i], (i % 7) + 1) ^ ((i * 13 - 0x58) mod 256)`, implemented once for bytes and once for wide characters, with the cipher length compiled into each accessor.
- **A second, non-contiguous cipher pool.** A 232-byte `.strenc` section holds a ciphertext pool plus key slots. Its reader uses the FIPS-197 AES *forward* S-box, GF(2⁸) doubling with the `0x1b` reduction polynomial, a 16-byte stride and a final 64-bit XOR; no inverse S-box, no T-tables and no Rcon exist anywhere in the image, so the transform is encryption-shaped and was not inverted.
- **Control-flow flattening and opaque predicates.** Eleven functions decompile as non-contiguous handlers dispatched through a register, with constants `0xfb`, `0x1fd`, `0x2b`, `0xe6a23dd` and `0x85a6f1b` used as opaque tests and one shared accumulator written by eight functions. Call *order* inside those bodies is not recoverable.
- **Anti-analysis suite.** A `Sleep(500)` followed by six probes — display-mode enumeration against a GPU-name list, `GetModuleHandleA` over 21 virtualisation driver names, three device-path opens including `\\.\VBoxMiniRdrDN`, CPUID vendor-string and brand-token compares, a Direct3D9 adapter-description compare against 13 names, and two CPU-name tests — with a hit leading to `ExitProcess`; a separate `NtQueryInformationProcess(ProcessDebugObjectHandle)` debugger check; a watchdog thread; a `RtlSetProcessIsCritical` wrapper.
- **AMSI patching.** Three bytes `48 31 C0` (`xor rax,rax`) written over `AmsiOpenSession`, so script-content scanning returns before inspecting anything.
- **Task Scheduler COM registration.** `CLSID {3E5FC7F9-9A51-4367-9063-A120244FBEC7}` (`Schedule.Service`) with four task paths styled after Microsoft namespaces.
- **Native injection and reflective loading.** `NtAllocateVirtualMemory`/`NtWriteVirtualMemory`/`NtCreateThreadEx` against a `cmd.exe` host, with a 32-bit parameter block describing a DLL image; the remote stub applies `DIR64` base relocations, fixes imports, executes any TLS callbacks and calls `DllMain(base, DLL_PROCESS_ATTACH, argString)`.
- **WebSocket command channel.** An HTTP/1.1 upgrade request on TCP 406 carrying the RFC 6455 example nonce `dGhlIHNhbXBsZSBub25jZQ==`, then a text protocol: hello `checkserver;<volume serial hex8>;<base62 id>`, verbs `ready;`, `;version;`, `ping`/`pong`, `getinfo`, `info;`, `task`.

## High-level overview

The chain has one process boundary. Everything before it happens inside a legitimately signed updater.

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">Execution chain</div><div class="fig-sub">Six stages from the archive to the code-only command channels; dashed boxes were not observed at runtime</div></div><div class="fig-draw"><svg viewBox="0 0 760 330" role="img" aria-label="Chain: the archive is unpacked and Setup.exe starts; the signed WinGup loads libcurl.dll from its own folder; the export façade starts a worker thread that decodes the odcfpvac section; the section stage reassembles a payload with AES-128-CTR, writes it to the Temp folder and starts it; the payload runs anti-VM gates, installs to ProgramData with a scheduled task and patches AMSI; the payload connects to a duckdns host on port 406 and an HTTP task path on port 408 and injects into cmd.exe. Only the first, third and fourth stages have runtime evidence." xmlns="http://www.w3.org/2000/svg" font-family="inherit" font-size="12">
<defs><marker id="gta" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="var(--ink-3)"/></marker></defs>
<g fill="var(--bg)" stroke="var(--ink-3)" stroke-width="1.2">
<rect x="10" y="20" width="220" height="74" rx="3"/>
<rect x="270" y="20" width="220" height="74" rx="3"/>
<rect x="530" y="20" width="220" height="74" rx="3" stroke-dasharray="4 3"/>
<rect x="530" y="130" width="220" height="74" rx="3" stroke="var(--accent)"/>
<rect x="270" y="130" width="220" height="74" rx="3" stroke-dasharray="4 3"/>
<rect x="10" y="130" width="220" height="74" rx="3" stroke-dasharray="4 3"/>
</g>
<g fill="var(--ink)">
<text x="20" y="42" font-weight="600">1. Archive and start</text><text x="20" y="60">Explorer / rundll32 unpacks</text><text x="20" y="75">"…\GTAVI Launcher setup\Setup.exe"</text><text x="20" y="89">observed: process list</text>
<text x="280" y="42" font-weight="600">2. Signed host loads the DLL</text><text x="280" y="60">WinGup 5.31, Notepad++ signer</text><text x="280" y="75">libcurl.dll from app directory</text><text x="280" y="89">observed: host tag + import table</text>
<text x="540" y="42" font-weight="600">3. Façade and stage</text><text x="540" y="60">54 stubs → thread 0x18000f500</text><text x="540" y="75">odcfpvac 599,040 → 7,680 B</text><text x="540" y="89">code only</text>
<text x="540" y="152" font-weight="600" fill="var(--accent)">4. Reassemble and run</text><text x="540" y="170">AES-128-CTR, 4 chunks → 0xa8a00</text><text x="540" y="185">%TEMP%\8×base62.exe, CreateProcessW</text><text x="540" y="199">observed: drop + start</text>
<text x="280" y="152" font-weight="600">5. Payload set-up</text><text x="280" y="170">VBox / CPUID / debug gates</text><text x="280" y="185">ProgramData copy, task, AMSI patch</text><text x="280" y="199">partly observed: VBox probe only</text>
<text x="20" y="152" font-weight="600">6. Channels and injection</text><text x="20" y="170">duckdns.org:406 websocket,</text><text x="20" y="185">GET /task/%s on :408, inject cmd.exe</text><text x="20" y="199">code only: no C2 frame captured</text>
</g>
<g stroke="var(--ink-3)" stroke-width="1.2" fill="none" marker-end="url(#gta)">
<path d="M230,57 L268,57"/><path d="M490,57 L528,57"/><path d="M640,94 L640,128"/><path d="M530,167 L492,167"/><path d="M270,167 L232,167"/>
</g>
<g fill="var(--ink-3)" font-size="11"><text x="10" y="238">Solid: runtime evidence from the two behavioural runs or the lab capture.</text><text x="10" y="254">Dashed: read from the files only; no runtime interaction recorded.</text><text x="10" y="282" font-weight="600" fill="var(--ink)">Observed in every environment</text><text x="10" y="299">Setup.exe → %TEMP%\{zVA8hU59,1bO5V2I2}.exe, identical SHA-256 · Add-MpPreference ×2 · cmd.exe /C gpupdate /force</text><text x="10" y="314">Not observed anywhere: TCP 406, TCP 408, duckdns lookup, moooooooooooops.cv lookup, scheduled-task detail row</text></g>
</svg></div><figcaption>Stages 1, 2 and 4 are recorded in both behavioural runs and in the lab capture. Stage 3 is reconstructed from the file and verified against the payload bytes it produces. Stage 5 has one observed element, the `VBoxMiniRdrDN` open. Stage 6 has no runtime evidence in any of the three environments.</figcaption></figure>

The two roles are worth keeping apart. The signed updater contributes nothing malicious: it has no `CreateProcess*` or `WinExec` import, and nothing in it references `RuntimeBroker`, `duckdns`, port 406, task XML or `Add-MpPreference`. Its contribution is a valid signature, a normal-looking installer window, and one import line that hands execution to a file chosen by the archive author.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Triage verdict and signature list</div><div class="fig-sub">Sample 261129-rtsz6sdt3z, score 8/10, "Likely malicious", tags execution and persistence</div></div><div class="fig-draw"><img src="/shared/img/PWSWin64Unknown!exe_gtavi/sandbox-verdict-and-tags.png" alt="Sandbox report page showing Sample ID 261129-rtsz6sdt3z, target GTAVI.Launcher.setup.zip, SHA256 517c2c95f7dc0c8492d4e6d531b7d272674d0268910f8404adf181c4ae242d0e, score 8 out of 10, malware analysis date 2026-11-29, threat level Likely malicious, tags execution and persistence, and the malicious activity summary listing Command and Scripting Interpreter: PowerShell, Executes dropped EXE, DLL Hijacking vulnerability, Checks for VirtualBox DLLs possible anti-VM trick, Unsigned PE, Executes a command shell one-liner, Uses Task Scheduler COM API, Suspicious behavior: EnumeratesProcesses, Suspicious use of AdjustPrivilegeToken, Suspicious use of SetWindowsHookEx and Suspicious use of WriteProcessMemory" width="1120" height="730" loading="lazy" /></div><figcaption>Every tag in this list is accounted for in the "Sandbox tags and heuristics reviewed" step below, including which process each detail row names.</figcaption></figure>

## Indicators of compromise

### Files

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\Users\Admin\AppData\Local\Temp\GTAVI.Launcher.setup.zip` | Downloaded | SHA-256 `517c2c95f7dc0c8492d4e6d531b7d272674d0268910f8404adf181c4ae242d0e`, 1,516,276 bytes | Submission archive. Origin URL not established; the file name presents it as a game-launcher installer. |
| `C:\Users\Admin\Documents\GTAVI.Launcher.setup\GTAVI Launcher setup\libcurl.dll` | Downloaded | SHA-256 `19723e9fd096998b1b99dde7e69033c12c83f4cf9ca47568e8b790b0d0026a1d`, MD5 `1f029139f028efdb06dcb240b84d0a3a`, 11,945,320 bytes | The loader. Arrived inside the archive, not fetched by the malware. Unsigned, zero imports, 54 façade exports, section `odcfpvac`. |
| `C:\Users\Admin\Documents\GTAVI.Launcher.setup\GTAVI Launcher setup\Setup.exe` | Downloaded | SHA-256 `eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1`, MD5 `bca6478b230b6920fe79b97a3066e835`, 804,688 bytes | Signed WinGup 5.31 used as the host. Unmodified relative to its signed state; the file itself carries no attacker code. |
| `C:\Users\Admin\Documents\GTAVI.Launcher.setup\GTAVI Launcher setup\gup.xml` | Downloaded | SHA-256 `92717951aae89e960b142cef3d273f104051896a3d527a78ca4a88c22b5216a5`, 4,608 bytes | Stock WinGup configuration (`<Version>4.6</Version>`, `<SoftwareName>Notepad++</SoftwareName>`, `<SilentMode>yes</SilentMode>`). Contains no attacker-chosen host. |
| `C:\Users\Admin\AppData\Local\Temp\zVA8hU59.exe` | Dropped | SHA-256 `96e95d05c43b5ea43414deec8ab83d7d78931caadaeb647b462f05bd5398df49`, MD5 `2f80fb1a3e8d27614c9c029b4b129d42`, SHA-1 `11343aff99b7ba73d11f0964b86efa2a960ae02c`, 690,688 bytes | Payload written by the loader inside `Setup.exe` in the Windows 10 run, then started. The file analysed in the payload sections of this post. |
| `C:\Users\Admin\AppData\Local\Temp\1bO5V2I2.exe` | Dropped | SHA-256 `96e95d05c43b5ea43414deec8ab83d7d78931caadaeb647b462f05bd5398df49` | Same content in the Windows 11 run; only the random name differs. |
| `C:\Users\w10analysis\AppData\Local\Temp\U9h55Px6.exe` | Dropped | Version block `Microsoft Windows` / `5.2.14952.897` / `Windows System Component` (hashes of this instance were not recorded in the capture) | Same generator, lab run. Recorded command line `"C:\Users\W10ANA~1\AppData\Local\Temp\U9h55Px6.exe"`. |
| `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` | Dropped | Not established | Payload's install target. Sequence `SetFileAttributesW(temp, FILE_ATTRIBUTE_HIDDEN)` → `DeleteFileW(temp)` → create parent directories → `CopyFileW` → `CreateProcessW` → `ExitProcess(0)`. Never observed in any environment. |
| `C:\Users\Admin\AppData\Local\Temp\__PSScriptPolicyTest_izmdetvb.mzw.ps1` | Dropped | SHA-256 `96ad1146eb96877eab5942ae0736b82d8b5e2039a80d3d6932665c1a4c87dcf7` | Created by `powershell.exe`, not by the sample. PowerShell's own script-policy probe. Listed because it appears in the run's file list. |
| `C:\Users\Admin\AppData\Local\Temp\__PSScriptPolicyTest_32ascw11.sar.psm1` | Dropped | SHA-256 `d28ef187840dcd1fe0a8a757ef9cd326023bec38b39ef1338f91d508d55dcf28` | Same, Windows 11 run. |
| `C:\Users\Admin\AppData\Local\Microsoft\Windows\PowerShell\StartupProfileData-NonInteractive` | Dropped | SHA-256 `e8f1393a9e1a21ef9c18231e6d1301624694e6036ec8ddf1234219eb96222a28` | PowerShell startup-profile cache. Host artifact of running PowerShell with `-NoProfile -WindowStyle Hidden`, not sample content. |
| `C:\Users\Admin\AppData\Local\Microsoft\CLR_v4.0\UsageLogs\powershell.exe.log` | Dropped | SHA-256 `84739c608a73509419748e4e20e6cc4e1846056c3fe1929a8300d5a1a488202f` | .NET usage log for the same child process. |
| `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Pre-existing | Ships with Windows | Launched twice with `Add-MpPreference` exclusions; also the target of `WriteProcessMemory` from the host process. |
| `C:\Windows\SYSTEM32\cmd.exe` | Pre-existing | Ships with Windows | Prefix for the group-policy command; also the image the payload's injector selects as host. |
| `C:\Windows\system32\gpupdate.exe` | Pre-existing | Ships with Windows | Child of `cmd.exe /C gpupdate /force`, recorded as `gpupdate  /force`. |
| `C:\Windows\system32\svchost.exe -k GPSvcGroup` | Pre-existing | Ships with Windows | Group Policy service process that appears in the Windows 11 run after the `gpupdate` command. Not attacker code. |

No file in the chain was overwritten, patched or encrypted on disk, so no `Modified` row applies. Bulk WinGup resources and the 11 MB of `.rdata` in the loader were not inventoried as indicators; only the files above participate in the chain.

### Registry

| Key | Value | Purpose | Evidence |
|---|---|---|---|
| `HKCU\Software\WinRAR\Libs` | `%s_%s_tempchunk_%d`, `%s_%s_chunk_%d` (`REG_BINARY`) | Staging slots for downloaded image fragments; the reassembly routine reads them back and returns a heap buffer, so the second stage never has to touch disk. | Code-derived; no `WinRAR` string appears in the lab capture and no registry snapshot contains the key |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | `ProductName` | Host detail collected for the report frame. | Code-derived |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers\C:\Windows\system32\gpupdate.exe` | — | Application-compatibility probe made by the operating system when `gpupdate.exe` started. | Observed in the lab capture; **not** sample activity |

Reads and writes are separated where the evidence allows: only the first row is written by the sample, and no autostart `Run` or `RunOnce` value was found in any of the three binaries.

### Mutexes

- `Global\RuntimeBrokerAds` — created by the payload at its entry point through `CreateMutexA(NULL, 0, name)`; the `ERROR_ALREADY_EXISTS` (0xb7) result selects between two dispatcher state values. **Code-derived:** the name is recovered from the payload's own string arena, and no mutex of this name, nor any other candidate name, was recorded in the evidence. The sandbox reports do not list mutex objects at all, so their absence there is not evidence.

### Command lines

Recorded executing in the behavioural runs and the lab capture. All three come from the loader stage inside the signed host; the strings exist only XOR-obfuscated inside `libcurl.dll` and are decrypted just before `CreateProcessA`.

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData','C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'"
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath $env:TEMP"
cmd.exe /C gpupdate /force
gpupdate  /force
"C:\Users\Admin\Documents\GTAVI.Launcher.setup\GTAVI Launcher setup\Setup.exe"
"C:\Users\Admin\AppData\Local\Temp\zVA8hU59.exe"
"C:\Users\Admin\AppData\Local\Temp\1bO5V2I2.exe"
C:\Windows\System32\rundll32.exe C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {9aa46009-3ce0-458a-a354-715610a075e6} -Embedding
C:\Windows\Explorer.exe /idlist,,C:\Users\Admin\AppData\Local\Temp\GTAVI.Launcher.setup.zip
```

Recovered from the loader's `.rdata` but not recorded as a process start: `cmd.exe /C ` is a 12-byte prefix slot used only for the third command, and the two `Add-MpPreference` bodies carry lengths 200 and `0x7b`.

Built from strings inside the payload, **never observed executing**:

```
powershell -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'" && gpupdate /force
```

This 143-byte template differs from the two command lines above: no `-NoProfile`, no `-ExecutionPolicy Bypass`, no `-WindowStyle Hidden`, and `gpupdate` chained inside the same `-Command` string instead of through a separate `cmd.exe /C`. The observed forms therefore belong to the loader, not to the payload.

### Network

| Indicator | Role |
|---|---|
| `*.duckdns.org` port `406`/tcp | WebSocket command channel. Only the suffix is in the payload; the subdomain is supplied at run time and appears in none of the three captures. Never resolved or contacted. |
| `moooooooooooops.cv` port `408`/tcp | HTTP fragment channel: `GET /task/%s HTTP/1.1`, `Host: %s`, `User-Agent: %s`, `Connection: close`. Never resolved or contacted. |
| `Upgrade: websocket`, `Sec-WebSocket-Version: 13`, `Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==` | Handshake template. The key is the RFC 6455 worked-example nonce, i.e. a fixed literal in the code rather than a per-connection random value. |
| `checkserver;<volume serial hex8>;<base62 id>` | First frame after the handshake; the registration identity. |
| `ready;`, `;version;`, `ping`, `pong`, `getinfo`, `info;`, `task`, `1.0.0` | Protocol verbs and version token. |
| `8063822655` | Identifier string used by the reporting path. |
| `https://notepad-plus-plus.org/downloads/`, `https://npp-user-manual.org/docs/upgrading/…`, `https://notepad-plus-plus.org/update/getDownloadUrl.php` | Vendor URLs inside the signed updater and its stock `gup.xml`. **Not attacker infrastructure**; listed so a reviewer does not mistake them for C2. |
| DigiCert OCSP/CRL/CPS URLs inside the leaf and intermediate certificates | Certificate-policy endpoints. Not contacted. |
| `8.8.8.8:53`, `c.pki.goog`, `www.microsoft.com`, `fd.api.iris.microsoft.com` | Sandbox and lab host traffic. **Lab infrastructure, not indicators.** |

### Packet correlation

Three captures accompany the case; none contains a frame belonging to either channel.

| Capture | Frames | Time span | Frames on 406 or 408 | Attacker indicators found |
|---|---|---|---|---|
| `output/gtavi.pcapng` (lab, Windows 10 build 19045) | 1,208 | 576.75 s | 0 | 0 string hits for `duckdns`, `moooooooooooops`, `websocket`, `GET /task` in ASCII or UTF-16 |
| Triage `behavioral1` pcap (`win10v2004-20260911-en`) | 1,415 | 410.5 s | 0 | DNS limited to `c.pki.goog` and `www.microsoft.com` |
| Triage `behavioral2` pcap (`win11ltsc2024-20260911-en`) | 644 | 474.1 s | 0 | DNS limited to `fd.api.iris.microsoft.com` and `c.pki.goog` |

The dropped executable is present in each environment for minutes, so the absence is a property of the sample's network stage not being reached, not of a short observation window. There is accordingly no frame range to correlate to steps 9 through 13 below, and no captured payload, tasking reply or exfiltration bundle to decode.

### Cross-run consistency

Identical across the two behavioural runs and the lab run:

- The process tree shape: `Explorer.exe /idlist,…` → `rundll32.exe shell32.dll,SHCreateLocalServerRunDll {9aa46009-…} -Embedding` → `Setup.exe` → two `powershell.exe`, one `cmd.exe`, one `gpupdate.exe`, plus the dropped executable as a sibling.
- Both `Add-MpPreference` command lines and `cmd.exe /C gpupdate /force` character for character.
- The dropped file's content: MD5, SHA-1 and SHA-256 match across runs while its name differs (`zVA8hU59`, `1bO5V2I2`, `U9h55Px6`), which is the expected result of the tick-seeded eight-character base62 generator.
- `WriteProcessMemory` events whose writer is the `Setup.exe` process in both runs, including a write into the dropped executable's process.
- The `\??\VBoxMiniRdrDN` file open attributed to the dropped executable in both runs.

Different between runs:

- Platform (`win10v2004-20260911-en` vs `win11ltsc2024-20260911-en`), kernel time 412 s vs 470 s, network time 377 s vs 428 s.
- `Suspicious use of AdjustPrivilegeToken` reports two `SeDebugPrivilege` rows in `behavioral1` and roughly forty rows spanning the full administrator privilege set plus LUIDs 33–36 in `behavioral2`.
- `Uses Task Scheduler COM API` appears in the `behavioral2` summary and not in `behavioral1`; neither run has a detail row, a process or a task name.
- Network destinations, none of them attacker-controlled.
- The lab environment is Windows build 19045, whereas the Process Monitor records from the lab run show PowerShell `10.0.19041.1865`; those two artifacts describe different machines and are not merged below.

### Other indicators

- Section named `odcfpvac` (8 characters, no dot, randomised, `INITIALIZED_DATA` characteristics `0x40000040`, virtual size 599,040).
- Section named `.strenc` (virtual address `0x1400c4000`, virtual size 0x128).
- Loader XOR key `ba 1c 5b dc d0 ba 80 24 bd e5 74 ac c9 2d d6 12` (file offset `0x22fb0`), shell-command XOR key `cd 44 e0 5b 4a 1f 10 81 50 dc a9 ce b3 4b 00 f2` (`0x23140`), AES-128 key `8c 5b b7 30 92 aa 61 c7 56 30 23 11 e7 37 fd 94` (`0x271000`) with nonce prefix `43 10 1e c5 76 60 9a 29 ce 38 05 06` immediately before it (`0x270ff0`).
- Payload: AES forward S-box at VA `0x1400a3e70` (file offset `0xa2c70`, verified byte-for-byte against the FIPS-197 table over all 256 entries); 304-entry call-thunk table in `.rdata` at VA `0x1400a3f70`–`0x1400a48e8` (file `0xa2d70`–`0xa36e8`), 38 records of 8 identical slots; TLS directory at RVA `0xa4d40` whose callback array is empty; load-configuration directory present with every field zero; `CheckSum` 0; `DllCharacteristics` `0x8160` with `GUARD_CF` clear; no certificate directory.
- Version resource of the payload: original filename `svchost.exe`, description `Windows System Component`, product `System Configuration Utility`, company `Microsoft Windows`, version `5.2.14952.897`.
- Task paths in the payload's templates: `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins`, `\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate`, `\Microsoft\Windows\EDP\ScheduledDef`, `\Microsoft\Location\MicrosoftUpdaterMachineCore`.
- Window class `winlogon` and window title `smartscreen`, used by a hidden-window path that was not reached from the entry point.
- Base62 name generator constants: seed `GetTickCount() ^ 0x3e29a02b`, LCG multipliers `0x20510e7` / increment `0x35ead2ae`.
- PEB name-hash constants `0x1505` / `0x21` and target hash `0x9b907992`.
- Local artifact: `\??\VBoxMiniRdrDN` opened read-only by the dropped executable in both behavioural runs.

## Execution flow

### 1. Delivery and start of the signed host

The archive is unpacked to `C:\Users\Admin\Documents\GTAVI.Launcher.setup\`, and `Setup.exe` is started with its path double-quoted. `Explorer.exe /idlist,,…zip` and the `rundll32.exe … SHCreateLocalServerRunDll {9aa46009-3ce0-458a-a354-715610a075e6} -Embedding` shell-extraction records are the sandbox's own opening of the archive. `Setup.exe` is WinGup 5.31: the version resource names `WinGup for Notepad++` with `OriginalFilename = gup.exe`, the embedded manifest is `name="gup"` with `requestedExecutionLevel level="asInvoker"`, and the help text at VA `0x1400a2cf0` is the WinGup command syntax. The PKCS#7 blob at file offset `0xc1e00` (10,576 bytes) carries a leaf `C = FR, ST = Ile-de-France, L = Saint Cloud, O = "Notepad++", CN = "Notepad++"`, serial `03AA6492DE9D96A90A4BCA97BEADB44A`, issued by *DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1*, RFC 3161 counter-signed by *DigiCert Trusted G4 RSA4096 SHA256 TimeStamping CA* at `250307194336Z` = 2025-03-07 19:43:36 UTC. The stored digest matched the recomputed hash. **Observed** as a process start; the signature was validated by recomputing the digest locally, not by an online revocation check.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">behavioural1 signatures and detail rows</div><div class="fig-sub">PowerShell, dropped-EXE, VirtualBox probe, one-liner, process enumeration and privilege rows with their attributed processes</div></div><div class="fig-draw"><img src="/shared/img/PWSWin64Unknown!exe_gtavi/sandbox-behavioural1-signatures.png" alt="Sandbox report Signatures section for the Windows 10 behavioural run listing Command and Scripting Interpreter PowerShell with four rows attributed to powershell.exe, Executes dropped EXE attributed to C Users Admin AppData Local Temp zVA8hU59.exe, Checks for VirtualBox DLLs possible anti-VM trick with file opened read-only indicator VBoxMiniRdrDN attributed to zVA8hU59.exe, Executes a command shell one-liner attributed to cmd.exe, Suspicious behavior EnumeratesProcesses attributed to powershell.exe, Suspicious use of AdjustPrivilegeToken with two Token SeDebugPrivilege rows attributed to powershell.exe, Suspicious use of SetWindowsHookEx attributed to Setup.exe and the start of the WriteProcessMemory table" width="1120" height="1040" loading="lazy" /></div><figcaption>The VirtualBox probe is attributed to the dropped executable, so it belongs to the payload's own gate. `SetWindowsHookEx` is attributed to `Setup.exe` and is WinGup's end-session hook. The privilege and process-enumeration rows are attributed to `powershell.exe`.</figcaption></figure>

### 2. The host resolves `curl_*` into the substitute DLL

`Setup.exe` imports `libcurl.dll` by name with no path and needs four `curl_easy_*` slots (IAT `0x1400964d8`–`0x1400964f0`). The application directory is searched first, so the 11,945,320-byte copy beside it is loaded. That copy is not libcurl: 54 exports with ordinals 1–54, all RVAs inside `.text`, none a forwarder, an export directory at the unaligned RVA `0xad22d1`, and zero import-directory entries. `DllMain` at `0x180002250` does no work of its own. **Observed** as a `DLL Hijacking vulnerability` tag in `static1` plus the file layout; the resolution itself is read from the two import and export tables.

### 3. Every façade export reaches one trigger

Each stub — `curl_easy_init` at `0x18000eb80`, `curl_easy_perform` at `0x18000ed10`, and the other 52 — ignores its arguments and calls `0x18000e960`. That routine walks a 24-slot API table through `0x180011250`, checks a once-flag with `0x180011220(&DAT_180ad3094)`, then calls `CreateThread(NULL, 0x4000000, 0x18000f500, …)` and waits with `WaitForSingleObject(handle, INFINITE)`. Because the trigger runs inside the *first* `curl_*` call the updater makes, the unpacking pipeline blocks the updater's own code rather than racing it, which is what the `Setup.exe`-as-writer process records are consistent with. `curl_version` returns a mis-indexed string: bytes `63 38 3d 36 37 21 26 38 7b 6c 7a 62 7a 66` at file offset `0x22f97` XOR `0x54` give `7libcurl/8.6.`, an off-by-one copy of a plausible version tag. The API table itself is filled without imports: a PEB walk over `InMemoryOrderModuleList`, name hashing with `h = 0x1505`, `h = h * 0x21 ^ byte`, and lookup of hash `0x9b907992` = `LdrGetProcedureAddress`. **Code-derived** in full; no runtime trace of the thread exists in the evidence.

### 4. The worker thread decodes the hidden section

`0x18000f500` calls `0x18000f540`, which locates the section by comparing each 40-byte header name against `odcfpvac` rather than addressing a fixed offset, calls `VirtualProtect(base + 0xad5000, 0x92400, PAGE_READWRITE, &old)`, compacts the bytes two-per-156-stride into 7,680 bytes, XORs them with the 16-byte key at `0x1800249b0`, and restores the range with `PAGE_EXECUTE_READ`. The section's remaining ~591 KB is filler. Ghidra's static view of `0x180ad5000` is `halt_baddata` because the bytes on disk are still compacted; the reconstructed 7,680-byte stage is what the rest of the loader calls. **Code-derived**, with the reconstruction verified by the fact that its output equals the payload file.

### 5. Stage dispatcher: AES-128-CTR over four chunks

The reconstructed stage at `0x180ad5000` takes a mode argument. Mode 0 is AES-128-CTR with key `8c5bb73092aa61c756302311e737fd94` and a 12-byte nonce prefix `43101ec576609a29ce380506`; the keystream was reimplemented offline and matched 172,592 bytes of the encrypted blobs byte-for-byte. Chunk lengths `0x2a230`, `0x2a2c2`, `0x2a297`, `0x2a277` sum to `0xa8a00`, the declared write length, and the reassembled result is the 690,688-byte payload on disk. Modes 1–3 have their own tables and constants; their keystreams were derived by known plaintext but were not reimplemented. **Code-derived and cryptographically verified against the output file**, which is the strongest check available without executing anything.

### 6. Write, name generation and the process boundary

`0x18000fb40` calls `GetTempPathW`, then builds a name of eight characters from the alphabet `a-z`, `A-Z`, `0-9` using `seed = GetTickCount() ^ 0x3e29a02b` with the CRT LCG `seed = seed * 0x20510e7 + 0x35ead2ae` and `name[i] = alpha[(seed >> 16) % 62]`, appending `.exe`. `0x180010420` writes the reassembled image, preceded by `Sleep(488)`. `0x180010990` builds a double-quoted command line from that path and calls `CreateProcessW` with `STARTUPINFO{cb = 0x68, dwFlags = STARTF_USESHOWWINDOW, wShowWindow = SW_HIDE}` and a four-element creation-flag ladder `0x09000208`, `0x80000000`, `0x00000000`, `0x08000208`; the first value is `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB | CREATE_NO_WINDOW`, and `0x80000000` is not a defined creation flag. **Observed at the process boundary:** `Executes dropped EXE` for `…\Temp\zVA8hU59.exe` and `…\Temp\1bO5V2I2.exe`, and a lab command line `"C:\Users\W10ANA~1\AppData\Local\Temp\U9h55Px6.exe"` in exactly the quoted 8.3 form the routine produces. Whether a given ladder element succeeded is **not established**; `CreateFileW` in the writer is coded with `OPEN_EXISTING`, which does not match a file being created, and that discrepancy was not resolved.

### 7. Payload start-up and its two structural questions

The payload's entry point is `0x140087d70`, a flattened body. Before it, two things do *not* happen. The TLS directory at RVA `0xa4d40` has `AddressOfCallBacks = 0x1400c3008`, which lies inside the file-backed `.CRT` section whose 512 bytes there are all zero, so the callback array is empty and **no TLS callback executes**. The `.CRT` initialisation and termination vectors are likewise empty and no CRT startup walker is present, so **no static constructor runs**. The observable consequence is that the string arena described next is filled lazily per function rather than at load time. **Code-derived from raw bytes.**

### 8. String arena, accessors and the anti-analysis gates

216 obfuscated blobs live in `.rdata`; 54 accessors with compiled-in lengths decrypt them with `plain[i] = ROR8(cipher[i], (i % 7) + 1) ^ ((i * 13 - 0x58) mod 256)` (cores `0x1400a08b0` for bytes, `0x1400a0740` for wide characters, where the wide blobs store only the low byte) into contiguous slots `+0x10`…`+0x124e` of a per-thread arena reached through `ThreadLocalStoragePointer + _tls_index * 8`. 219 of the 426 functions read the arena; there is no re-decryption guard, so the same blob can be decrypted more than once into the same slot. From the entry point: `CreateMutexA(NULL, 0, "Global\RuntimeBrokerAds")` and the `ERROR_ALREADY_EXISTS` test; then `0x1400046d0`, which sleeps 500 ms and runs six children: `0x140001500` enumerates display modes through `EnumDisplaySettingsW` against a GPU-name list, `0x140001660` tests 21 driver names with `GetModuleHandleA` (`VBoxMouse.sys`, `VBoxGuest.sys`, `VBoxSF.sys`, `VBoxVideo.sys`, `vmmouse.sys`, `vmhgfs.sys`, `vm3dmp.sys`, `vmci.sys`, `vmxnet.sys`, `qemupciserial.sys`, `qemupcivideo.sys`, `qemupci.sys`, `prl_boot.sys`, `prl_eth.sys`, `prl_fs.sys`, `prl_memdev.sys`, `prl_usb_mouse.sys`, `xen.sys`, `xenfilt.sys`, `xenvbd.sys`, `vboxdrv.sys`), `0x140001ee0` opens `\\.\VBoxMiniRdrDN`, `\\.\HGFS` and `\\.\prl_usb_mouse` with `OPEN_EXISTING`, `0x140003190` compares CPUID vendor strings (`KVMKVMKVM`, `VMwareVMware`, `XenVMMXenVMM`, `prl hyperv `, `VBoxVBoxVBox`) and CPU brand tokens (`QEMU`, `KVM`, `VMware`, `Xen`, `prl`, `VBox`, `Hyper`, `Broadwell`, `EPYC`), `0x140003a50` reads adapter descriptions through `Direct3DCreate9` against 13 names including `Microsoft Basic Render Driver`, `QXL`, `Virtio GPU` and `anyrun GPU`, and `0x140004510` tests the CPU name for `Broadwell` and `G6900`. A positive result in any of them leads to `ExitProcess`; `0x140010e90` separately issues `NtQueryInformationProcess(ProcessDebugObjectHandle = 30)`. Because of the flattening, the exact consequence of the already-exists branch, and which gate terminated a given run, are **not established**.

**Observed:** the file open of `\??\VBoxMiniRdrDN` by the dropped executable in both behavioural runs, tagged `Checks for VirtualBox DLLs, possible anti-VM trick`. Everything else in this step is **code-derived**. No network activity followed in any environment; whether a gate ended the process or the C2 host was simply unreachable is **not established**.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">behavioural1 injection rows and process list</div><div class="fig-sub">Every WriteProcessMemory writer is Setup.exe; the dropped executable appears as a target, and no child is attributed to it</div></div><div class="fig-draw"><img src="/shared/img/PWSWin64Unknown!exe_gtavi/sandbox-behavioural1-injection-and-processes.png" alt="Sandbox report rows: PID 4452 wrote to memory of 1120 and 3364, both powershell.exe; PID 4452 wrote to memory of 2592, cmd.exe; PID 2592 wrote to memory of 1208, gpupdate.exe; PID 4452 wrote to memory of 1844, C Users Admin AppData Local Temp zVA8hU59.exe, with the Setup.exe path as the process. Below, the Processes section lists Explorer, rundll32 with SHCreateLocalServerRunDll, Setup.exe double quoted, two powershell.exe Add-MpPreference command lines, cmd.exe /C gpupdate /force, gpupdate double spaced /force and the dropped zVA8hU59.exe quoted" width="1120" height="880" loading="lazy" /></div><figcaption>The injection APIs belong to the module loaded into `Setup.exe`'s address space, so the events are attributed to the signed host process; the payload is the *target* named in the last row, and its own write is into an unnamed process.</figcaption></figure>

### 9. Persistence and install path

`0x140099400` compares the running path against the target with `CompareStringOrdinal`; when they differ it hides the temporary copy, deletes it, creates the parent directories, copies itself to `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`, starts the copy with `CreateProcessW` and calls `ExitProcess(0)`. Three task-building functions (`0x140076110`, `0x140064150`, `0x14006d0d0`) hold XML templates with the four `Microsoft`-styled task paths; `0x14003bc50` registers through the Task Scheduler COM interface using `CLSID {3E5FC7F9-9A51-4367-9063-A120244FBEC7}`. A restart helper `0x140051360` → `0x1400432b0` is guarded by a `\explorer.exe` substring test. **Not observed:** no `RuntimeBroker.exe` write or copy appears in any environment, and no task name, XML or registry key was recorded. The only runtime element is the `Uses Task Scheduler COM API` tag in the Windows 11 run, which has no detail row and no process attribution, so it is consistent with this code but does not identify it.

### 10. Defence-evasion primitives

`0x140051500` locates `AmsiOpenSession` and writes `48 31 C0` (`xor rax,rax`) over its prologue, so a scan request returns success without inspecting content. `0x140016250` queries `ROOT\SecurityCenter2` `AntiVirusProduct` for installed products. `0x140016020` is the PowerShell launch primitive: `CreateProcessA` with `CREATE_NO_WINDOW`, `SW_HIDE` and an infinite wait. `0x14001e1d0` wraps `RtlSetProcessIsCritical`, and `0x14001e230` calls `AdjustTokenPrivileges` for `SeDebugPrivilege` (slots `+0xa00`, `+0xa30`, `+0xa70` of the arena). All four are **code-derived**; no AMSI patch, WMI query or privilege adjustment was attributed to this sample in the evidence, and the `SeDebugPrivilege` rows in the reports belong to `powershell.exe`. The `Add-MpPreference` exclusions that *were* observed come from the loader stage, step 6's parent process, and set exclusions for `C:\ProgramData`, `C:\ProgramData\Windows\Microsoft`, `C:\ProgramData\Microsoft\Windows` and `%TEMP%` — the first three being exactly the directories the payload's own install path sits in.

### 11. Command-and-control construction

Two channels are built from arena strings. The WebSocket client `0x140076b10` takes its host suffix and port from getter `0x1400870d0` and assembles an HTTP/1.1 upgrade request to a host ending `.duckdns.org` on port 406 with `Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==` and `Sec-WebSocket-Version: 13`, then frames RFC 6455 text messages, starting with `checkserver;<volume serial as 8 hex characters>;<16-character base62 identifier>` and exchanging `ready;`, `;version;`, `ping`/`pong`, `getinfo`, `info;`. The HTTP path — `0x14001e990` calling `0x14001cde0` — issues the template `GET /task/%s HTTP/1.1`, `Host: %s`, `User-Agent: %s`, `Connection: close` to `moooooooooooops.cv:408`, both taken from the config hub, and the reply is staged as `REG_BINARY` values under `HKCU\Software\WinRAR\Libs` written with `RegCreateKeyA`/`RegSetValueExA`, read back with `RegOpenKeyA`/`RegQueryValueExA`, enumerated with `RegEnumValueA` and cleaned with `RegDeleteValueA`, under the names `%s_%s_tempchunk_%d` and `%s_%s_chunk_%d`, from which the reassembly routine returns a heap buffer. **Not established:** the concrete subdomain (only the suffix is in the file), and any real transfer. **Not observed:** zero frames on either port in all three captures, and no `WinRAR` string anywhere in the lab capture or the hive snapshots.

### 12. Task layer grammar

`0x14001f3b0` branches on the command token. Branch A takes the argument after the marker as a file name, drives the HTTP path to fetch fragments, reassembles them, injects the result and reports, then calls `ExitProcess`. Branch B terminates a process whose name matches the supplied argument, walking a tracked-process list of up to 0x50 nodes (head `DAT_1400b7780`, guarded by a `CRITICAL_SECTION` at `DAT_1400b7758`). The grammar, the markers and the list structure are **code-derived**; no tasking reply was ever received, so no command was executed by either branch in any environment.

### 13. Injection and reflective loading

`0x14001c390` is the injector: it rejects inputs that are not DLL images, then `NtAllocateVirtualMemory` (`PAGE_EXECUTE_READWRITE`), `NtWriteVirtualMemory` for the image and a 0x38-byte parameter block, and `NtCreateThreadEx` pointing at the stub. `0x14001bef0` is the remote stub: it applies `DIR64` base relocations, resolves imports, executes any TLS callbacks the loaded image declares and finally calls `DllMain(base, DLL_PROCESS_ATTACH, argString)`. The selected host image is `C:\Windows\System32\cmd.exe`. **Attribution note:** in the Windows 10 run the `WriteProcessMemory` rows name PID 4452 = `Setup.exe` as the writer for the writes into PIDs 1120, 3364 (`powershell.exe`), 2592 (`cmd.exe`) and 1844 (`zVA8hU59.exe`), and PID 2592 as the writer into 1208 (`gpupdate.exe`); in the Windows 11 run PID 2664 = `Setup.exe` writes to 1208, 1704, 2636 and 5952, and 2636 writes to 4124. Because the loader runs inside `Setup.exe`, those rows attribute process memory writes to the signed host, not to the payload. The payload's own injection path has **no runtime observation**; its reflected image, its target process and its delivered DLL were never captured.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">behavioural2 WriteProcessMemory rows</div><div class="fig-sub">Windows 11 run: PID 2664 = Setup.exe writes to four processes, PID 2636 = cmd.exe writes to gpupdate.exe</div></div><div class="fig-draw"><img src="/shared/img/PWSWin64Unknown!exe_gtavi/sandbox-behavioural2-writeprocessmemory.png" alt="Sandbox report rows for the Windows 11 behavioural run: PID 2664 wrote to memory of 1208 and 1704, both powershell.exe; PID 2664 wrote to memory of 2636, cmd.exe; PID 2636 wrote to memory of 4124, gpupdate.exe; PID 2664 wrote to memory of 5952, C Users Admin AppData Local Temp 1bO5V2I2.exe, with the Setup.exe path as the writer process" width="1120" height="360" loading="lazy" /></div><figcaption>The Windows 11 run repeats the Windows 10 pattern with different identifiers: the writer named in every row except the `gpupdate` one is the signed host, and the dropped executable appears as a target.</figcaption></figure>

### Sandbox tags and heuristics reviewed

| Tag or artifact | Verdict |
|---|---|
| `DLL Hijacking vulnerability` (`static1`) | Generic heuristic with no process attribution. In this sample it is real: `Setup.exe` imports `libcurl.dll` by name and the archive supplies the directory copy. |
| `Unsigned PE` (`static1`) | Correct but unattributed. `libcurl.dll` and the payload are unsigned; `Setup.exe` is signed and valid. Do not read this tag as applying to the submitted archive's signer. |
| `Suspicious use of SetWindowsHookEx` | Attributed to `Setup.exe`. It is WinGup's own thread-local `WH_GETMESSAGE` hook for `WM_QUERYENDSESSION` at `0x1400011b0`/`0x140009d60` — host behaviour, not loader behaviour, and not an input-capture hook. |
| `Suspicious use of AdjustPrivilegeToken`, `Suspicious behavior: EnumeratesProcesses` | Attributed to `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`. The large `behavioral2` list, including LUIDs 33–36, is PowerShell's own token handling after being started with `-ExecutionPolicy Bypass`. The payload's `SeDebugPrivilege` adjustment is separate and was **not** observed. |
| `Executes a command shell one-liner` | Real: `cmd.exe /C gpupdate /force`. Attributed to the loader inside `Setup.exe`, consistent with `Setup.exe` having no `CreateProcess*` or `WinExec` import of its own. |
| `Command and Scripting Interpreter: PowerShell` | Real: the two `Add-MpPreference` exclusions. Same attribution. The payload's own, different PowerShell template was never observed executing. |
| `Checks for VirtualBox DLLs, possible anti-VM trick` | Real and payload-attributed (`\??\VBoxMiniRdrDN` opened by the dropped executable). It is one probe inside a six-child suite, not a DLL-load check despite the tag wording. |
| `Uses Task Scheduler COM API` | Appears only in the `behavioral2` summary, with no detail row, process or task name. Treated as **unconfirmed** support for the payload's COM registration. |
| `Executes dropped EXE` | Real, and the strongest runtime anchor for the whole chain. |
| `Suspicious use of WriteProcessMemory` | Real but attributed to `Setup.exe` as writer in every row; see step 13 before assigning any of it to the payload. |
| MITRE matrix `T1059`, `T1059.001`, `T1059.003`, `T1012`, `T1082` | The sandbox matrix lists only these. It does not reflect the injection, obfuscation, anti-VM, persistence or C2 code, so it should not be read as coverage. |
| `Microsoft Basic Render Driver`, `d3d9.dll`, `amsi.dll` hits in the Process Monitor log | Environment and other-process artifacts. `Microsoft Basic Render Driver` is also one of the 13 adapter names the payload compares, so a capture hit on it is ambiguous and was not treated as sample activity. |
| The `PWS` token in the case label | Not corroborated. No browser-store, credential-file, keylogger or screen-capture routine was identified in the payload; the collection code that was found reads host identity (volume serial, product name, machine and session identifiers) for the report frames. |
| `gup.xml`, the Notepad++ vendor URLs, the DigiCert certificate URLs | Legitimate content of the abused host and of its certificate chain. Not attacker infrastructure. |
| `\??\VBoxMiniRdrDN`, `Global\RuntimeBrokerAds`, `.duckdns.org`, `moooooooooooops.cv` | Attacker-chosen literals; none of them was contacted. |

## Reverse engineering notes

### Host integrity and why the substitution is invisible to the signature

Authenticode covers file content, not the contents of a directory. The digest in the PKCS#7 blob matched the recomputed hash of `Setup.exe`, so the host is byte-identical to the signed build, and the manifest's `asInvoker` requirement means no elevation prompt stands between a double-click and code execution in a signed process. The counter-signature timestamp (2025-03-07 19:43:36 UTC) is later than the file header timestamp `0x671b3a1a` = 2024-10-25 06:26:34 UTC, which is normal for a counter-signature and not an anomaly. A byte-for-byte comparison against a vendor-issued WinGup 5.31 copy was not performed: obtaining the reference file would require downloading from a URL that also appears inside the sample, excluded by the no-network constraint. The evidence therefore establishes that the file *presents as* WinGup 5.31 with a matching signature, not that it equals a vendor distribution.

### Façade shape

| Property | Value |
|---|---|
| Exports | 54, ordinals 1–54, all RVAs in `.text`, none a forwarder |
| Export directory RVA | `0xad22d1` (unaligned) |
| Imports | none — the data directory is absent |
| `DYNAMIC_BASE` | clear (fixed base, hence no `.reloc` and no load-time movement) |
| `SizeOfCode` vs `.text` | header value larger than the section's raw size |
| `.text` loader region | `0x180001000`–`0x18000e78e`, ~52 KB |
| Real work | `0x18000e960` trigger, `0x18000f500` thread, `0x18000f540` section decode, `0x180010180` shell stage, `0x180ad5000` reconstructed stage |

Nine decoy functions (`0x180001110` → `0x180001b50` → `0x1800027b0` → `0x180004290` → `0x180006400` → `0x180008310` → `0x180009600` → `0x18000a200` → `0x18000b510`) run on every load through `0x18000e790`. They reference no slot in the loader's `0x180ad3cb0`–`0x180ad3d68` API range and write only the accumulator `DAT_180ad3074`; their `call` targets are nonsense addresses such as `0x1e8254a4f`. The chain is arithmetic noise whose effect on the pipeline is nil, established by cross-referencing every slot. Combined with fixed base, flattening and an 11 MB `.rdata`, the module defeats string-level triage: `strings` output is dominated by ciphertext.

### Shell-command decryptor

`0x180011080` computes `out[i] = ((src[i] ^ 0xff) & 0xfe | src[i] & 1) ^ ((k ^ 0xff) & 0xfe | k & 1)` with `k = key[i % 16]`. The transform preserves bit 0 and complements bits 1–7; applied to both operands the complementation cancels, so the routine nets to `src[i] ^ key[i % 16]` with the initial byte `0xcd` chosen as `key[0]`. Three commands are decrypted into staging buffers, concatenated with an optional `cmd.exe /C ` prefix, passed to `CreateProcessA` with `CREATE_NO_WINDOW` (`0x8000000`), waited on for 20000/20000/30000 ms and wiped. The static prediction that only `gpupdate /force` receives the prefix matches the recorded command line exactly, including the double space in the child's `gpupdate  /force`.

### Payload structure

| Property | Value |
|---|---|
| Machine / entry | `0x8664`, `0x140087d70` |
| ImageBase / SizeOfImage | `0x140000000` / `0xc9000` |
| Sections | `.text` `.rdata` `.data` `.pdata` `.00cfg` `.CRT` `.strenc` `.tls` `.rsrc` `.reloc` |
| Imports | one `KERNEL32` descriptor, 64 named thunks; IAT at RVA `0xa5078`, size `0x208` |
| Absent directories | exports, debug, bound imports, delay imports, CLR header, certificate table |
| TLS directory | RVA `0xa4d40`; `AddressOfCallBacks = 0x1400c3008` inside file-backed `.CRT`, array all zeros |
| Load config | RVA `0xa4c00`, every field zero |
| `CheckSum` / `DllCharacteristics` | 0 / `0x8160` with `GUARD_CF` clear |

A single `KERNEL32` descriptor with 64 names cannot supply the observed capability set, and the missing certificate and debug directories remove the two artifacts MSVC normally leaves. The gap is filled at run time by the resolver set in the next table, which is why the payload needs no import table beyond `LoadLibraryA`/`GetProcAddress` scaffolding.

| Module resolved | Arena slot range |
|---|---|
| `kernel32.dll` | low range, process, memory and handle routines |
| `ntdll.dll` | `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`, `NtQueryInformationProcess`, `RtlSetProcessIsCritical`, `RtlAddFunctionTable` |
| `urlwin.dll`-class networking | WebSocket request/response builders on port 406 |
| `winhttp`-class HTTP | `GET /task/%s` path on port 408 |
| `ole32`/`oleaut32` | COM activation of the Task Scheduler service |
| `wbemprox`/WMI | `ROOT\SecurityCenter2` queries |

### The `.rdata` call-thunk table

304 qwords at VA `0x1400a3f70`–`0x1400a48e8` form 38 records of 8 identical slots; 266 entries point at 16-byte `e9 rel32` thunks in `0x14009f0e0`–`0x1400a0140`, and no `call rel32` in the image targets them. The shape matches MSVC incremental-link call thunking; the duplication was not explained further, and no capability claim rests on it. The list of targets spans string accessors, resolvers, the AES helper, the anti-debug probe, both C2 drivers, the persistence builders, the mutex getter and the COM registration routine, which is itself a useful map of the sample's own capability set.

### The second cipher pool

`.strenc` (VA `0x1400c4000`, virtual size 0x128) splits into a ciphertext pool at `+0x000`–`+0x09d` and key slots at `+0x0a0`–`+0x127`. Its reader, `0x14009e570`, is spread over three non-contiguous fragments totalling roughly 2.8 KB and is called from 17 sites inside 7 functions. The routine uses the AES forward S-box at VA `0x1400a3e70` — verified byte-for-byte against the FIPS-197 table for all 256 entries — together with GF(2⁸) doubling under the `0x1b` reduction polynomial, a 16-byte stride and a final 64-bit XOR `0xe1d4cf7c7e3d60fb`. Searching the whole file produced no inverse S-box, no T-table and no Rcon sequence, so the primitive is encryption-shaped and inverting it would mean reimplementing the key schedule rather than running a known decryption. The transform was read but not reimplemented; consequently 15 short plaintexts reached only through this path remain unrecovered, as do six short names used by `0x140004710`.

### Function-level coverage

426 functions were decompiled in the payload (none returned an empty body), partitioned as 216 string getters, 54 string accessors and 156 remaining functions, of which 60 reachable from the entry point or referenced by the `.rdata` table carry a behaviour record. 91 functions were found by `rizin afl` in the loader and 96 bodies retained; 1,260 were found in `Setup.exe`. Flattened interiors (`0x140087d70`, `0x1400048d0`, `0x140010f30`, `0x140020490`, `0x1400432b0`, `0x140051500`, `0x140064150`, `0x14006d0d0`, `0x140076b10`, `0x14003bc50`, `0x140016250`) decompile with "Could not recover jumptable. Treating indirect jump as call", so those bodies are characterised by callee sets, constants and API use rather than by a flow graph. In `Setup.exe`, WinGup's own feature code (XML model, dialog procedures, unzip/clean helpers, SHA-256 core, CRT glue) was not recorded function by function; the reason is stated under Detection.

## Detection

- **File pair.** A directory containing a valid Notepad++-signed `Setup.exe` (original name `gup.exe`, version `5.31`) next to a 11,945,320-byte `libcurl.dll` with **zero imports** and 54 exports. No WinGup distribution ships `libcurl.dll`; the legitimate combination is `gup.exe` plus `gup.xml`.
- **PE structure.** `libcurl.dll`: section named `odcfpvac`, `DYNAMIC_BASE` clear with no `.reloc`, export directory at unaligned RVA `0xad22d1`, 360-byte `WIN_CERTIFICATE` whose content does not start with `0x30`, resources claiming `CompanyName = Alpine Ski House` / `ProductName = Power Policy Client` / `OriginalFilename = icohlp.dll` / version `2.7.18148.822`. Payload: section named `.strenc`, empty TLS callback array, all-zero load config, `CheckSum` 0, single `KERNEL32` import descriptor with 64 names, no certificate directory, version metadata `svchost.exe` / `5.2.14952.897`.
- **Process.** A signed updater that creates a child in `%TEMP%` with an eight-alphanumeric name and no console window; the same updater as the writer in `WriteProcessMemory` events; a `%TEMP%` executable that opens `\??\VBoxMiniRdrDN`; a copy appearing under `C:\ProgramData\Windows\Microsoft\` with the name `RuntimeBroker.exe` (the real one lives in `System32` and takes `-Embedding`).
- **Registry.** Any creation of `HKCU\Software\WinRAR\Libs` by a process whose image path is under a user `Temp` folder; `REG_BINARY` values matching `*_chunk_*` or `*_tempchunk_*`.
- **Command line.** `powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath …"` from a non-administrative GUI process; exclusion paths pointing at `C:\ProgramData\Windows\Microsoft`.
- **Network.** Outbound TCP to ports 406 and 408 from a host process named `Setup.exe`/`RuntimeBroker.exe`; a WebSocket handshake whose `Sec-WebSocket-Key` is the literal `dGhlIHNhbXBsZSBub25jZQ==`; a first text frame beginning `checkserver;`; `GET /task/` on a non-standard port; any DNS answer in the `.duckdns.org` zone from a workstation process. Absence of these in a capture does not clear a host — none of them was present in the three captures used here, and the sample still executed its drop.
- **YARA.** The two rules below use only byte sequences verified in the files at the offsets listed.

```yara
rule GTAVI_libcurl_façade_loader
{
    meta:
        description = "libcurl.dll façade: hidden odcfpvac stage, stage/command XOR keys and AES-128-CTR key material"
        author = "Y2GX64"
        date = "2026-12-11"
        sample_sha256 = "19723e9fd096998b1b99dde7e69033c12c83f4cf9ca47568e8b790b0d0026a1d"
    strings:
        $sec  = "odcfpvac"
        $k1   = { BA 1C 5B DC D0 BA 80 24 BD E5 74 AC C9 2D D6 12 }   // stage XOR key, file 0x22fb0
        $k2   = { CD 44 E0 5B 4A 1F 10 81 50 DC A9 CE B3 4B 00 F2 }   // shell-command XOR key, file 0x23140
        $k3   = { 8C 5B B7 30 92 AA 61 C7 56 30 23 11 E7 37 FD 94 }   // AES-128 key, file 0x271000
        $n1   = { 43 10 1E C5 76 60 9A 29 CE 38 05 06 }               // CTR nonce prefix, file 0x270ff0
        $ver  = { 63 38 3D 36 37 21 26 38 7B 6C 7A 62 7A 66 }         // curl_version ciphertext, file 0x22f97
    condition:
        uint16(0) == 0x5A4D and uint16(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 0x18) == 0x20B and filesize > 8000000 and
        #sec == 2 and 3 of ($k*) and $n1 and $ver
}

rule GTAVI_gtavi_payload_strrenc
{
    meta:
        description = "zVA8hU59.exe payload: .strenc pool, AES forward S-box, no certificate directory"
        author = "Y2GX64"
        date = "2026-12-11"
        sample_sha256 = "96e95d05c43b5ea43414deec8ab83d7d78931caadaeb647b462f05bd5398df49"
    strings:
        $sec   = ".strenc"
        $sbox  = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }   // VA 0x1400a3e70, file 0xa2c70
    condition:
        uint16(0) == 0x5A4D and uint16(uint32(0x3C)) == 0x4550 and
        uint16(uint32(0x3C) + 0x18) == 0x20B and filesize == 690688 and
        pe.number_of_sections == 10 and pe.number_of_signatures == 0 and
        $sec at 0x270 and $sbox
}
```

The second rule relies on YARA's `pe` module. Without it, the equivalent structural test is `filesize == 690688` plus `$sec at 0x270`, which pins the section-name table rather than the section itself.

## MITRE ATT&CK

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1204.002 User Execution: Malicious File | `"…\GTAVI Launcher setup\Setup.exe"` started from the unpacked folder (observed) |
| Execution | T1059.001 PowerShell | Two `Add-MpPreference -ExclusionPath` command lines (observed; loader stage) |
| Execution | T1059.003 Windows Command Shell | `cmd.exe /C gpupdate /force`; `cmd.exe` as the injector's chosen host (observed / code-derived) |
| Execution | T1106 Native API | Loader resolves 24 APIs from the PEB; payload uses `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`, `NtQueryInformationProcess` (code-derived) |
| Persistence / Privilege Escalation / Defense Evasion | T1574.002 DLL Side-Loading | `libcurl.dll` imported by name and resolved from the application directory (observed as `DLL Hijacking vulnerability`; mechanism code-derived) |
| Persistence | T1053.005 Scheduled Task/Job: Scheduled Task | Task Scheduler COM `CLSID {3E5FC7F9-9A51-4367-9063-A120244FBEC7}` plus four task templates (code-derived; `Uses Task Scheduler COM API` tag unattributed) |
| Defense Evasion | T1036.005 Match Legitimate Name or Location | Signed host renamed `Setup.exe`; install target `RuntimeBroker.exe` under `C:\ProgramData\Windows\Microsoft\`; payload version resource naming `svchost.exe` (observed / code-derived) |
| Defense Evasion | T1112 Modify Registry | `REG_BINARY` fragment values written under `HKCU\Software\WinRAR\Libs` with `%s_%s_tempchunk_%d` / `%s_%s_chunk_%d` names, under a legitimate application's key (code-derived) |
| Defense Evasion | T1027 Obfuscated Files or Information | Hidden section, 216 obfuscated blobs, `.strenc` pool, obfuscated command lines (code-derived) |
| Defense Evasion | T1027.004 Compile-Time Code Obfuscation | Eleven flattened functions, opaque predicates, shared accumulator, decoy arithmetic chain (code-derived) |
| Defense Evasion | T1140 Deobfuscate/Decode Files or Information | Stride compaction, XOR, AES-128-CTR reassembly, per-index string decode (code-derived; outputs verified byte-exact) |
| Defense Evasion | T1562.001 Disable or Modify Tools | `Add-MpPreference -ExclusionPath` (observed); three-byte `xor rax,rax` over `AmsiOpenSession` (code-derived, not observed) |
| Defense Evasion | T1620 Reflective Code Loading | Remote stub applies `DIR64` relocations, fixes imports, runs TLS callbacks, calls `DllMain` (code-derived) |
| Defense Evasion | T1622 Debugger Evasion | `NtQueryInformationProcess(ProcessDebugObjectHandle = 30)`; `RtlSetProcessIsCritical` wrapper (code-derived) |
| Defense Evasion | T1480 Execution Guardrails | `ERROR_ALREADY_EXISTS` on `Global\RuntimeBrokerAds` selects a dispatcher state; `\explorer.exe` substring guard (code-derived) |
| Discovery | T1497.001 Virtualization/Sandbox Evasion: System Checks | 21 virtualisation driver names, three device-path opens including `\\.\VBoxMiniRdrDN`, CPUID vendor and brand compares, 13 Direct3D9 adapter names, two CPU-name tests (observed for the device-path open only) |
| Discovery | T1497.003 Time Based Evasion | `Sleep(500)` before the probe suite; `Sleep(488)` inside the loader pipeline (code-derived) |
| Discovery | T1012 Query Registry | `ProductName` read under `CurrentVersion` (code-derived; the sandbox's T1012 row is not attributed to a process in the report) |
| Discovery | T1082 System Information Discovery | Volume serial, machine identifier, session identifier, product name, version token `1.0.0` (code-derived) |
| Discovery | T1518.001 Security Software Discovery | WMI `ROOT\SecurityCenter2` `AntiVirusProduct` query (code-derived) |
| Command and Control | T1071.001 Web Protocols | `GET /task/%s HTTP/1.1` to port 408; HTTP upgrade handshake on port 406 (code-derived; some analysts map the WebSocket session to T1095 instead) |
| Command and Control | T1105 Ingress Tool Transfer | Second-stage image fetched and reassembled from fragments (code-derived; no transfer observed) |
| Command and Control | T1102 Web Service | Free dynamic-DNS zone (`.duckdns.org`) used as the rendezvous host (code-derived) |
| Command and Control | T1568 Dynamic Resolution | Subdomain supplied at run time rather than stored in the file (code-derived) |
| Collection | T1005 Data from Local System | Host-detail fields assembled for the report frames (code-derived; no collected output captured) |
| Exfiltration | T1041 Exfiltration Over C2 Channel | `getinfo` / `info;` reporting frames on the same session (code-derived; no upload observed) |

The sandbox matrix for this sample lists only T1059, T1059.001, T1059.003, T1012 and T1082, and its rows carry no process attribution. Every other row above is a mapping made by this analysis; the evidence column states whether each one is observed or read from the code.

Techniques deliberately not tagged:

- **T1555 Credentials from Password Stores, T1555.003 Credentials from Web Browsers, T1056.001 Keyboard Recording, T1113 Screen Capture.** The case label says `PWS`, but no browser-profile path, credential store, keyhook or capture routine exists in the payload's 426 functions. The collected data is host identity.
- **T1547.001 Registry Run Keys / Startup Folder, T1543.003 Windows Service.** No `Run`/`RunOnce` value, startup-folder write or service creation is present in the code or the evidence.
- **Further T1112 claims.** Only the fragment-staging key is explicit in the code; the hive snapshots were compared by substring count rather than parsed, so no other registry change is claimed.
- **T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery.** No file encryption, shadow-copy deletion or recovery suppression exists in any of the three binaries.
- **T1027.005 Indirect Command Execution, T1218 System Binary Proxy Execution.** The `rundll32.exe` and `explorer.exe` command lines belong to the sandbox's own archive handling.
- **T1548.002 Bypass User Account Control.** An elevation-verb wrapper is present, but the target and outcome were not established; the host manifest requests `asInvoker` and no elevation prompt or token change was attributed to the sample. The `CMSTPLUA` reading considered during analysis was disproved and is not claimed.
- **T1090 Proxy / T1572 Protocol Tunneling.** The WebSocket session carries commands, not forwarded traffic; no proxy configuration change was found.
- **T1048 Exfiltration Over Alternative Protocol.** Both channels are TCP to attacker-named hosts; no DNS or mail exfiltration appears.

## Confidence and limits

**Observed.** The archive, its extracted layout and the `Setup.exe` command line in both behavioural runs; `Setup.exe` as the writer in every `WriteProcessMemory` row, including into PID 1844 = `zVA8hU59.exe` and PID 5952 = `1bO5V2I2.exe`; the dropped and started executables in `%TEMP%` with identical MD5/SHA-1/SHA-256 across runs; the two `Add-MpPreference` command lines and `cmd.exe /C gpupdate /force` with the child `gpupdate  /force`; the `\??\VBoxMiniRdrDN` open by the dropped executable; the `DLL Hijacking vulnerability`, `Unsigned PE`, `Executes dropped EXE`, `Suspicious use of SetWindowsHookEx` and (Windows 11 only) `Uses Task Scheduler COM API` tags; the network listings of both runs; all DNS and frames in the three captures; the quoted 8.3-form command line of the lab run; the intact Authenticode digest match; the `__PSScriptPolicyTest_*`, `StartupProfileData-NonInteractive` and `CLR_v4.0\UsageLogs` files.

**From the code only.** The 54 façade stubs and the trigger chain; the PEB hash resolver and its 24 slots; the `odcfpvac` lookup, compaction, XOR and `PAGE_EXECUTE_READ` restoration; the AES-128-CTR stage and the four-chunk arithmetic; the name generator and its constants; the creation-flag ladder; all 216 arena strings and their decode formula; the empty TLS callback array and empty `.CRT` vectors; the `.strenc` split, the S-box match and the negative checks for an inverse S-box, T-tables and Rcon; the anti-VM probe set, the debugger check, the watchdog, `RtlSetProcessIsCritical` and the privilege adjustment; the `RuntimeBroker.exe` migration sequence, the task templates and the COM registration; the AMSI patch and the WMI query; both C2 channel constructions; the command grammar of both branches; the injector and the reflective stub; the mutex name. Cryptographic claims are the strongest of these: the CTR keystream reproduced 172,592 bytes exactly and the reassembled chunks equal the payload file byte for byte.

**Inferred.** That the `WriteProcessMemory` events attributed to `Setup.exe` are performed by the loaded loader rather than by WinGup code, because the host imports no process-creation or injection API and the loader owns the pipeline; that the two observed `Add-MpPreference` forms and the `gpupdate` command come from the loader's decrypted `.rdata` templates rather than from the payload, because the payload's own template differs in flags and chaining; that the dropped executable's memory writes are the payload's injector path, though the target is unnamed in the report; that the absence of C2 traffic means the network stage was never reached rather than that traffic went unrecorded, because the drop and start are recorded in the same captures.

**Not established.** How the archive reached the user, and who started `Setup.exe` outside the sandbox; whether the file is identical to a vendor WinGup 5.31 build; which creation-flag element succeeded; why `CreateFileW` in the writer uses `OPEN_EXISTING`; the keystreams of stage modes 1–3 (derived by known plaintext, not reimplemented); the 15 `.strenc` plaintexts and six short names gated behind `0x14009e570`; the call order inside the eleven flattened bodies; the consequence of the mutex's already-exists state and which gate, if any, terminated the process; the concrete `.duckdns.org` subdomain; the origin of the second-stage DLL and its URL formatting against real data; whether any scheduled task, registry key, mutex or AMSI patch was ever created; the target, injected image and outcome of the payload's injector; whether any command was received or executed; the purpose of the ~591 KB of discarded section filler; the cause of the 304-entry thunk table's 8-slot duplication; the purpose of the slots cleared by `0x18000f840` and of the decoy accumulator `DAT_180ad3074`.

Evidence not analysed, with reasons: `Logfile.PML` was searched at byte level (ASCII and UTF-16LE) without a record parser, so no PID, parent or timestamp attribution was extracted from it — the main limit of the runtime cross-check; `beforeGTAVI.hivu` and `afterGTAVI.hivu` were compared by substring counts rather than parsed as registry hives; `~res-x64.txt` was searched but not reconciled per key; WinGup's own ~1,200 feature functions were not recorded individually because the file's integrity is established by the digest match and none of them contains the capability under analysis; the certificate's OCSP/CRL endpoints were not contacted; the memory dumps referenced by both behavioural runs (`1120-5-…`, `3364-20-…`, `1208-2-…`) were not part of the material supplied for this post.

## Glossary

- **Façade DLL** — a library that exports the names another binary imports, so loading succeeds, while its bodies do something unrelated to the documented API.
- **Stride compaction** — copying every *n*-th run of bytes to shrink a section: here 2 bytes kept per 156 source bytes, so 599,040 bytes become 7,680.
- **AES-128-CTR** — AES in counter mode: a keystream from successive counter blocks, XORed with the data. Decryption and encryption are the same operation, so a verified keystream proves the key without inverting anything.
- **FIPS-197 S-box** — the 256-byte substitution table at the core of AES. Only the forward direction appears in this sample.
- **Control-flow flattening** — replacing a function's structure with a dispatcher loop over indirect jumps; the original order of calls is not recoverable from the binary.
- **Opaque predicate** — an arithmetic test whose result is fixed but whose constancy is hard to prove statically.
- **TLS arena** — per-thread storage allocated through `ThreadLocalStoragePointer`, used here to hold decrypted strings instead of thread state.
- **Reflective loading** — mapping and fixing up an image in a remote process by hand, including relocations, imports and TLS callbacks, without `LoadLibrary`.
- **AMSI** — the Antimalware Scan Interface; patching `AmsiOpenSession` makes scanning calls succeed without inspecting content.
- **DIR64 relocation** — the x64 base-relocation type that patches a 64-bit address, applied by the payload's remote stub.
- **`ERROR_ALREADY_EXISTS` (0xb7)** — `GetLastError` result after `CreateMutexA` when the named mutex already exists, used as a first-instance test.

## References

- Microsoft malware naming convention (`Type:Platform/Family.Variant!suffix`), for the `!suffix` used in the title and the `Win32`/`Win64` platform token.
- MITRE ATT&CK for Enterprise, matrix version used by the sandbox report.
- Microsoft Learn: `CreateProcessW` creation flags, `VirtualProtect`, `GetTempPathW`, `CreateMutexA` and `ERROR_ALREADY_EXISTS`, `NtQueryInformationProcess` with `ProcessDebugObjectHandle`, `RtlSetProcessIsCritical`, `AdjustTokenPrivileges`, `SetWindowsHookEx` with `WH_GETMESSAGE`, Task Scheduler COM `ISchedule` and its CLSID, `AmsiInitialize`/`AmsiOpenSession`, `NtAllocateVirtualMemory`/`NtWriteVirtualMemory`/`NtCreateThreadEx`, Authenticode signature and `IMAGE_NT_HEADERS`/section layout, PE base-relocation types.
- RFC 6455, *The WebSocket Protocol* — handshake fields, and the `dGhlIHNhbXBsZSBub25jZQ==` example key.
- RFC 2616, HTTP/1.1 request line and header syntax (`GET /task/%s`, `User-Agent`, `Connection: close`).
- FIPS-197, *Advanced Encryption Standard* — forward S-box, GF(2⁸) arithmetic and the `0x1b` reduction polynomial; NIST SP 800-38A for counter mode.
- RFC 2315 / PKCS#7 `SignedData` and RFC 3161 `TSTInfo` for the counter-signature; OID `1.3.6.1.4.1.311.2.1.4`.
- Microsoft WMI: `ROOT\SecurityCenter2` `AntiVirusProduct`.
- Intel 64 and IA-32 Optimization Reference, CPUID leaves used by the anti-VM probes.
- Notepad++ WinGup project documentation, for the expected file set of a legitimate updater directory.
