---
title: "PWS:Win32/Unknown!exe (GTAVI Launcher setup.zip)"
description: "A 1.4 MB archive (GTAVI.Launcher.setup.zip) holding Setup.exe (804,688 B, x64, header timestamp 25 October 2024), libcurl.dll (11,945,320 B, x64, header timestamp 29 November 2026) and gup.xml. Setup.exe identifies itself as WinGup for Notepad++ 5.31, libcurl.dll as icohlp.dll, and an executable embedded in the DLL (690,688 B, x64, header timestamp 29 November 2026) as svchost.exe. Header timestamps can be altered. No earlier build or related family is named in the evidence."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-11-30
---

*Analysis date: 30 November 2026. This post re-checks the analyst's draft report against the Triage report of 29 November 2026, two sandbox packet captures, a local packet capture, a ProcMon log, a Regshot comparison and static analysis in Ghidra, so some details differ. The differences are listed at the end. Network indicators are defanged. No file was executed during this re-analysis.*

## Summary

The archive is associated by the analyst's report with a GitHub repository that advertises a PC build of GTA VI. `Setup.exe` is the signed Notepad++ updater. It loads `libcurl.dll` from its own folder. The DLL adds Microsoft Defender exclusions, rebuilds an executable from data stored inside itself, writes it to `%TEMP%` under a random name and starts it. In all three runs that executable ended without any recorded network or persistence activity.

**Static analysis of the dropped executable shows a remote access client with environment checks, scheduled-task persistence and a plugin loader; none of those later stages was observed running.** The code does not itself read browser, wallet or credential data. Plugins are downloaded from the server at run time and were not obtained, so what they do is not established.

| | |
|---|---|
| Sample | `GTAVI.Launcher.setup.zip`, containing `Setup.exe`, `libcurl.dll`, `gup.xml` |
| SHA-256 | Archive: `517c2c95f7dc0c8492d4e6d531b7d272674d0268910f8404adf181c4ae242d0e` (Triage report, confirmed by local hashing). `libcurl.dll`: `19723e9fd096998b1b99dde7e69033c12c83f4cf9ca47568e8b790b0d0026a1d`. Payload: `96e95d05c43b5ea43414deec8ab83d7d78931caadaeb647b462f05bd5398df49` (analyst's report, confirmed) |
| Detection-style name | Converted from the case label in the analyst's report (`StealerWin32Unknown!exe_Setup.exe`). Not checked against a Microsoft detection. Both malicious binaries are x64 although the name reads `Win32`. Password or data theft was not established, so the `PWS` type reflects the case label and is not a finding |
| Header timestamp | `Setup.exe` 2024-10-25 01:21:22; payload 2026-11-29 07:44:22; `libcurl.dll` 2026-11-29 07:44:36 UTC (all can be altered) |
| Environment | Triage 261129-rtsz6sdt3z, `win10v2004-20260911-en` and `win11ltsc2024-20260911-en`, score 8/10. Local Windows 10 VM, user `w10analysis` |
| Evidence | Triage PDF (12 pages), `triage_win10.pcapng` (1,415 frames), `triage_win11.pcapng` (644 frames), `gtavi.pcapng` (1,208 frames, local), `Logfile.PML`, Regshot comparison, 4 repository screenshots, the three binaries |

A standalone execution-chain report accompanies this post. The execution workflow of the three binaries is under Reverse engineering notes.

## Concepts used in this sample

- **DLL side-loading.** Windows searches the program's own folder for a DLL first. Placing a replacement DLL beside a legitimate program makes that program load it.
- **Dynamic API resolution.** The code finds Windows functions while running, so they do not appear in the file's import table.
- **Control-flow flattening.** A function is cut into blocks that a dispatcher selects by a state number, which hides the order of operations.
- **Defender exclusion.** A path that Microsoft Defender Antivirus is configured not to scan.
- **UAC elevation moniker.** A COM name (`Elevation:Administrator!new:`) that creates certain system objects with administrator rights without a prompt.
- **WebSocket.** A message protocol that starts as an HTTP request and then keeps one connection open in both directions.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">Execution chain at a glance</div><div class="fig-sub">In order. A dashed marker means the stage was not observed</div></div><div class="fig-draw" role="img" aria-label="Step 1: Archive obtained from a repository. Not present in any capture. Step 2: Setup.exe loads libcurl.dll from its folder. Step 3: Defender exclusions are added and group policy is refreshed. Step 4: An executable is rebuilt from the DLL, written to the Temp folder and started. Step 5: The executable runs environment checks and ends. Step 6: Installation, scheduled tasks, command server and plugins. Present in code only. Steps 1 and 6 are drawn dashed because they were not observed."><svg viewBox="0 0 600 372" width="600" height="372" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg" style="font-family:var(--sans);max-width:100%;height:auto"><path d="M11 26 L11 316" fill="none" stroke-width="1" style="stroke:var(--line)"/><circle cx="11" cy="26" r="7" style="fill:var(--bg);stroke:var(--ink-3);stroke-dasharray:3 3" stroke-width="1.2"/><text x="34" y="24" font-size="15" style="fill:var(--ink-3)">Archive obtained from a repository</text><text x="34" y="42" font-size="13" style="fill:var(--ink-3)">Download not present in any capture</text><circle cx="11" cy="84" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="84" r="3" style="fill:var(--accent)"/><text x="34" y="82" font-size="15" style="fill:var(--ink)">Setup.exe loads libcurl.dll from its folder</text><text x="34" y="100" font-size="13" style="fill:var(--ink-3)">The first curl call starts the DLL's worker thread</text><circle cx="11" cy="142" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="142" r="3" style="fill:var(--accent)"/><text x="34" y="140" font-size="15" style="fill:var(--ink)">Defender exclusions, then group policy refresh</text><text x="34" y="158" font-size="13" style="fill:var(--ink-3)">powershell.exe twice, then gpupdate /force</text><circle cx="11" cy="200" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="200" r="3" style="fill:var(--accent)"/><text x="34" y="198" font-size="15" style="fill:var(--ink)">Executable rebuilt, written to Temp and started</text><text x="34" y="216" font-size="13" style="fill:var(--ink-3)">690,688 bytes, 8-character random name</text><circle cx="11" cy="258" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="258" r="3" style="fill:var(--accent)"/><text x="34" y="256" font-size="15" style="fill:var(--ink)">Executable runs environment checks and ends</text><text x="34" y="274" font-size="13" style="fill:var(--ink-3)">Exit status 0 after about 0.6 s in the local run</text><circle cx="11" cy="316" r="7" style="fill:var(--bg);stroke:var(--ink-3);stroke-dasharray:3 3" stroke-width="1.2"/><text x="34" y="314" font-size="15" style="fill:var(--ink-3)">Installation, tasks, command server, plugins</text><text x="34" y="332" font-size="13" style="fill:var(--ink-3)">Present in code; not observed in any run</text></svg></div></figure>

## Indicators of compromise

### Files

No file was downloaded during any run, and no exfiltration bundle was observed. Windows, .NET and PowerShell library files that were opened or loaded are not listed. Triage memory dumps are listed under Other indicators.

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\Users\w10analysis\AppData\Local\Temp\U9h55Px6.exe` | Dropped | Not recorded; size 690,688 B equals the payload | Payload, local run |
| `C:\Users\Admin\AppData\Local\Temp\zVA8hU59.exe` | Dropped | SHA-256 `96e95d05c43b5ea43414deec8ab83d7d78931caadaeb647b462f05bd5398df49` | Payload, Triage Windows 10 |
| `C:\Users\Admin\AppData\Local\Temp\1bO5V2I2.exe` | Dropped | SHA-256 `96e95d05c43b5ea43414deec8ab83d7d78931caadaeb647b462f05bd5398df49` | Payload, Triage Windows 11 |
| `C:\Users\w10analysis\AppData\Local\Temp\__PSScriptPolicyTest_2txo3h3w.5n2.ps1` | Dropped | Not recorded | PowerShell start-up policy test, deleted by PowerShell |
| `C:\Users\w10analysis\AppData\Local\Temp\__PSScriptPolicyTest_wekd4cxx.rfb.psm1` | Dropped | Not recorded | Same |
| `C:\Users\w10analysis\AppData\Local\Temp\__PSScriptPolicyTest_nl550s10.sba.ps1` | Dropped | Not recorded | Same |
| `C:\Users\w10analysis\AppData\Local\Temp\__PSScriptPolicyTest_4urz44p3.lbe.psm1` | Dropped | Not recorded | Same |
| `C:\Users\Admin\AppData\Local\Temp\__PSScriptPolicyTest_izmdetvb.mzw.ps1` | Dropped | SHA-256 as printed in the report `96ad1146eb96877eab5942ae0736b82d8b5e2039a80d3d6932665c1a4c87dcf7` | Same, Triage Windows 10 |
| `C:\Users\Admin\AppData\Local\Temp\__PSScriptPolicyTest_32ascw11.sar.psm1` | Dropped | SHA-256 as printed in the report `96ad1146eb96877eab5942ae0736b82d8b5e2039a80d3d6932665c1a4c87dcf7` | Same, Triage Windows 11 |
| `C:\Users\Admin\AppData\Local\Microsoft\CLR_v4.0\UsageLogs\powershell.exe.log` | Dropped | SHA-256 as printed `84739c608a73509419748e4e20e6cc4e1846056c3fe1929a8300d5a1a488202f` | .NET usage log written for PowerShell |
| `C:\Users\Admin\AppData\Local\Microsoft\Windows\PowerShell\StartupProfileData-NonInteractive` | Modified | As printed: `e8f1393a9e1a21ef9c18231e6d1301624694e6036ec8ddf1234219eb96222a28` (Windows 10), `d28ef187840dcd1fe0a8a757ef9cd326023bec38b39ef1338f91d508d55dcf28` (Windows 11) | PowerShell profile data. Existence before the run was not established |
| `C:\Users\w10analysis\AppData\Local\Microsoft\Windows\PowerShell\StartupProfileData-NonInteractive` | Modified | Not recorded | Same, local run |
| `C:\Users\w10analysis\Desktop\GTAVI.Launcher.setup\GTAVI Launcher setup\Setup.exe` | Pre-existing | SHA-256 `eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1` | Signed WinGup updater, unpacked by the user from the archive |
| `C:\Users\w10analysis\Desktop\GTAVI.Launcher.setup\GTAVI Launcher setup\libcurl.dll` | Pre-existing | SHA-256 `19723e9fd096998b1b99dde7e69033c12c83f4cf9ca47568e8b790b0d0026a1d` | Side-loaded dropper, unpacked from the archive |
| `C:\Users\w10analysis\Desktop\GTAVI.Launcher.setup\GTAVI Launcher setup\gup.xml` | Pre-existing | SHA-256 `92717951aae89e960b142cef3d273f104051896a3d527a78ca4a88c22b5216a5` | Stock WinGup configuration |
| `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Pre-existing | Not recorded | Ships with Windows; used to add exclusions |
| `C:\Windows\SYSTEM32\cmd.exe` | Pre-existing | Not recorded | Ships with Windows; used to run `gpupdate`. The payload code also names it as an injection target |
| `C:\Windows\system32\gpupdate.exe` | Pre-existing | Not recorded | Ships with Windows |

In the sandbox runs the three archive files were at `C:\Users\Admin\Documents\GTAVI.Launcher.setup\GTAVI Launcher setup\`.

### Registry

| Key | Value | Purpose |
|---|---|---|
| `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` | `C:\ProgramData` = `0x00000000` | Defender exclusion (local run) |
| `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` | `C:\ProgramData\Windows\Microsoft` = `0x00000000` | Defender exclusion |
| `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` | `C:\ProgramData\Microsoft\Windows` = `0x00000000` | Defender exclusion |
| `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` | `C:\Users\W10ANA~1\AppData\Local\Temp` = `0x00000000` | Defender exclusion |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Notifications\Data\418A073AA3BC1C75` | `REG_BINARY`, 910 bytes | Recorded by ProcMon in the context of `U9h55Px6.exe`. Windows notification state; treated as an operating system side effect, not persistence |

No autostart entry was observed. The Triage PDF lists no registry events. The Regshot comparison (6 keys deleted, 15 added, 3 values deleted, 768 added, 120 modified) also contains certificate store, service description cache, activity timestamp and analysis tool entries that were not attributed to the sample. Keys named only in the code are listed under Other indicators.

### Mutexes

`Global\RuntimeBrokerAds`, from the code only. It was not observed at run time; the tools used do not record mutex creation.

### Command lines

```text
# Local run (ProcMon), in order
"C:\Users\w10analysis\Desktop\GTAVI.Launcher.setup\GTAVI Launcher setup\Setup.exe" 
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData','C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'"
\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath $env:TEMP"
\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1
cmd.exe /C gpupdate /force
\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1
gpupdate  /force
"C:\Users\W10ANA~1\AppData\Local\Temp\U9h55Px6.exe"

# Triage Windows 10, report order
C:\Windows\Explorer.exe /idlist,,C:\Users\Admin\AppData\Local\Temp\GTAVI.Launcher.setup.zip
C:\Windows\System32\rundll32.exe C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {9aa46009-3ce0-458a-a354-715610a075e6} -Embedding
"C:\Users\Admin\Documents\GTAVI.Launcher.setup\GTAVI Launcher setup\Setup.exe"
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData','C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'"
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath $env:TEMP"
cmd.exe /C gpupdate /force
gpupdate   /force
"C:\Users\Admin\AppData\Local\Temp\zVA8hU59.exe"

# Triage Windows 11, report order
C:\Windows\Explorer.exe /idlist,,C:\Users\Admin\AppData\Local\Temp\GTAVI.Launcher.setup.zip
C:\Windows\System32\rundll32.exe C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {9aa46009-3ce0-458a-a354-715610a075e6} -Embedding
"C:\Users\Admin\Documents\GTAVI.Launcher.setup\GTAVI Launcher setup\Setup.exe"
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData','C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'"
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Add-MpPreference -ExclusionPath $env:TEMP"
cmd.exe /C gpupdate /force
gpupdate   /force
C:\Windows\system32\svchost.exe -k GPSvcGroup
"C:\Users\Admin\AppData\Local\Temp\1bO5V2I2.exe"

# In the payload code only
cmd.exe /C powershell -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'" && gpupdate /force
```

### Network

| Indicator | Role |
|---|---|
| `hxxps[://]github[.]com/Sean19824/GTA6-GTAVI-GTA6-GTAVI-GTA6-GTAVI-GTA6-GTAVI-GTA6-GTAVI-GTA6-GTAVI-GTA6-GTAVI-GTA6-GTAVI` | Repository named in the analyst's report. Not present in any capture |
| `moooooooooooops[.]cv`, TCP 406 | Command server in the payload code. Not contacted in any capture |
| `moooooooooooops[.]cv`, TCP 408 | Module download in the payload code. Not contacted |
| `^(lav\|ini){6}\.duckdns\.org$` | Fallback server names generated by the code. Not queried |
| `172.67.75.39:443` | Local capture, connection close only (frames 389 to 391). No handshake or name lookup captured; **not attributed** |
| `74.151.238.133:443` | Local capture, repeated resets that begin before execution; **not attributed** |
| Microsoft, DigiCert, Google, VeriSign, Symantec, Intel, Certum and Comodo certificate, update and telemetry hosts; `192.168.122.10:445`; multicast discovery | Background and lab traffic. Not indicators |

### Packet correlation

No capture contains a connection that can be attributed to the sample. The Triage PDF gives no process times, so its frames cannot be mapped to execution steps. Its network tables list `c.pki.goog` and `www[.]microsoft[.]com` (Windows 10) and `fd.api.iris.microsoft.com` and `c.pki.goog` (Windows 11).

| Frames | Endpoint | Bytes | Step |
|---|---|---|---|
| Local 374 to 392 | Resets to `74.151.238.133:443`, SMB keep-alive, spanning-tree and ARP frames, close of `172.67.75.39:443` | `172.67.75.39`: 3 frames, 168 B | Window of steps 2 to 5 (13:13:58.3 to 13:14:16.9), assuming guest and capture clocks agree |
| Local 389 to 391 | `172.67.75.39:443` | 168 B | Close occurs within 40 ms of the payload start; not attributed |
| Windows 10, 1017 to 1314 | `142.251.30.94:80` (`c.pki.goog`) | 117 kB | Background certificate revocation lists |
| Windows 10, 1270 to 1318 | `23.37.198.101:80` (`www[.]microsoft[.]com`) | 2.4 kB | Background |
| Windows 11, 384 to 551 | `20.76.64.74:443` (`fd.api.iris.microsoft.com`) | 13 kB | Windows content service |
| Windows 11, 519 to 545 | `142.251.30.94:80` | 2.5 kB | Background |

### Cross-run consistency

| Item | Local | Triage Windows 10 | Triage Windows 11 |
|---|---|---|---|
| Payload name | `U9h55Px6.exe` | `zVA8hU59.exe` | `1bO5V2I2.exe` |
| Payload SHA-256 | Not recorded (size matches) | `96e95d05…8df49` | `96e95d05…8df49` |
| Three DLL command lines | Identical | Identical | Identical |
| Process order | Same | Same | Same, plus `svchost.exe -k GPSvcGroup` |
| Command server contact | None | None | None |

The random file name matches the name generator in the DLL. The identical hash and command lines indicate fixed behaviour of the sample and not of one sandbox.

### Other indicators

- Triage memory dumps: `memory/1120-5-0x00000135FACA0000-0x00000135FACC2000-memory.dmp`, `memory/3364-20-0x000002E079380000-0x000002E0793C8000-memory.dmp`, `memory/1208-2-0x000002A45FEC0000-0x000002A45FEE2000-memory.dmp`, `memory/1208-5-0x000002A460000000-0x000002A46001E000-memory.dmp`, `memory/1208-6-0x000002A460020000-0x000002A4600D2000-memory.dmp`, `memory/1208-7-0x000002A45FFE0000-0x000002A45FFEA000-memory.dmp`.
- From the code only: install path `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`.
- From the code only: `HKCU\Software\WinRAR\Libs` (cached modules) and `HKCU\Software\Microsoft\EventSystem`, value `System` (cached server name).
- From the code only: scheduled tasks `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins`, `\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate`, `\Microsoft\Windows\EDP\ScheduledDef`, `\Microsoft\Location\MicrosoftUpdaterMachineCore`.
- Strings: DLL section name `odcfpvac`; repeated filler `bthcbqm tgmhhk ittm qcik`; DLL version name `icohlp.dll`.

## Execution flow

### 1. Delivery

The analyst's report names a GitHub repository whose page advertises a build of GTA VI for PC and offers a release. The download was not captured. Network activity from the sample: none recorded.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Repository name</div><div class="fig-sub">As displayed on GitHub</div></div><div class="fig-draw"><img src="/shared/img/gtavi-launcher-wingup-sideload/repository-name.png" alt="GitHub repository title consisting of the terms GTA6 and GTAVI repeated several times, marked Public" width="852" height="68" loading="lazy" /></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Release entry</div><div class="fig-sub">The release name is spelled Official-realice</div></div><div class="fig-draw"><img src="/shared/img/gtavi-launcher-wingup-sideload/release-entry.png" alt="GitHub Releases panel showing one release named Official-realice, marked Latest, 18 hours old" width="314" height="107" loading="lazy" /></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Page header and download button</div><div class="fig-sub">As displayed by the repository page</div></div><div class="fig-draw"><img src="/shared/img/gtavi-launcher-wingup-sideload/readme-header-and-button.png" alt="Repository description headed GTA6-KytyPS5-GTA-6 with a Download for Windows button" width="741" height="229" loading="lazy" /></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Performance claim</div><div class="fig-sub">The claim was not tested</div></div><div class="fig-draw"><img src="/shared/img/gtavi-launcher-wingup-sideload/readme-frame-rate-claim.png" alt="Text stating that the fork runs Grand Theft Auto VI on PC at 147 or more frames per second" width="758" height="122" loading="lazy" /></div></figure>

### 2. Side-loading

`Setup.exe` started at 13:13:58.325 and loaded `libcurl.dll` from its folder at 13:13:58.539, then read `gup.xml`. Its update check (`0x14000daf0`) calls `curl_easy_init`, which in this DLL creates a thread (`0x18000f500`) and waits for it. Network activity: none.

### 3. Defender exclusions and policy refresh

The DLL ran two PowerShell commands and `cmd.exe /C gpupdate /force`, each waited on (13:13:58.8 to 13:14:15.6). The three strings are decrypted at run time from `0x1800249d0`, `0x180024aa0` and `0x180024b20`. Regshot shows four new exclusion values. Network activity: none attributable.

### 4. Payload reconstruction and start

The DLL collects four pieces of ciphertext from between filler text, decrypts each with a different cipher, writes 690,688 bytes to `%TEMP%\<8 characters>.exe` and starts it. In the local run the write began at 13:14:15.783 and the process started at 13:14:16.283. `Setup.exe` then ended with status `0xFFFFFFFF`. Network activity: none attributable.

### 5. Environment checks and exit

The payload first waits 500 ms and then checks the display refresh rate, virtual machine drivers and devices, CPU identification strings and the graphics adapter name. A match ends the process with status 0. In the local run it loaded `d3d9.dll` and `d3d10warp.dll` and ended after about 0.6 s, which is consistent with a match at the graphics adapter or CPU name check. Triage recorded an open of `\??\VBoxMiniRdrDN`. No later activity by the payload was recorded in any run. Network activity: none attributable.

### 6. Installation and persistence (code only)

If no check matches, the code creates the mutex, patches AMSI in its own process, copies itself to `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` with hidden and system attributes, starts the copy and exits. The copy requests elevation through the CMSTPLUA COM object when it is not an administrator. As an administrator it registers four scheduled tasks (three at boot, one repeating) and adds exclusions. Network activity: not applicable; not observed.

### 7. Command server and modules (code only)

The client selects a server (configured name, cached name, or generated `duckdns.org` names), opens a WebSocket without TLS, registers with a machine identifier and answers `ping` and `getinfo`. A `createtask` message loads a DLL, taken from the registry cache or downloaded, into a new suspended `cmd.exe` process. `closetask` ends it. Network activity: not observed.

### Sandbox tags and heuristics reviewed

| Tag or signature | Process | Assessment |
|---|---|---|
| `execution` / PowerShell | `powershell.exe` | Supported: both commands add Defender exclusions |
| `persistence` / Uses Task Scheduler COM API | Not named in the report (Windows 11 only) | Not supported as payload behaviour: the payload recorded no further activity. The code does contain task registration |
| Executes dropped EXE | `zVA8hU59.exe`, `1bO5V2I2.exe` | Supported |
| DLL Hijacking vulnerability (static) | None | Supported by the load recorded in the local run |
| Unsigned PE (static) | None | The DLL and payload carry no valid signature; `Setup.exe` is signed |
| Checks for VirtualBox DLLs | Payload | The indicator is a device name, not a DLL. Consistent with the device check in the code |
| Executes a command shell one-liner | `cmd.exe` | Supported: `gpupdate /force` |
| EnumeratesProcesses | `powershell.exe` | Expected from PowerShell; no attacker action shown |
| AdjustPrivilegeToken | `powershell.exe` | Privileges enabled by PowerShell and the Defender cmdlet; no attacker action shown |
| SetWindowsHookEx | `Setup.exe` | A normal WinGup import. Not evidence of key logging |
| WriteProcessMemory | `Setup.exe`, `cmd.exe` | Writes into processes they had just created, as part of process creation. Not evidence of injection |

## Reverse engineering notes

The execution workflow recovered by static analysis, in order. Addresses use image base `0x140000000` for `Setup.exe` and the payload, and `0x180000000` for `libcurl.dll`. No routine was executed or emulated.

### Setup.exe

| Step | Address | Action |
|---|---|---|
| 1 | loader | `libcurl.dll` is mapped from the application folder |
| 2 | `0x14003fd40` | Entry point and C runtime start-up |
| 3 | `0x14000efd0` | `WinMain`: parses the command line, loads `nativeLang.xml`, reads `gup.xml` and `gupOptions.xml` |
| 4 | `0x14000daf0` | Update check calls `curl_easy_init`; the DLL chain runs during this call |

### libcurl.dll

| Step | Address | Action |
|---|---|---|
| 1 | `0x18000f4c0` | DLL entry stores the module base; APIs are resolved at run time (`0x180011250`) |
| 2 | `0x18000e960` | The first curl call starts a worker thread once and waits for it |
| 3 | `0x18000f500` | Worker thread waits 257 ms |
| 4 | `0x18000f540` | Unpacks hidden code from section `odcfpvac` |
| 5 | `0x18000e790` | Computation with no external calls (inferred filler) |
| 6 | `0x18000fb40` | Builds the path `%TEMP%\<8 characters>.exe` |
| 7 | `0x180010180` | Runs the two Defender exclusion commands, then `gpupdate /force` |
| 8 | `0x180010240` | Rebuilds the payload from four encrypted pieces |
| 9 | `0x180010420` | Writes 690,688 bytes to the path |
| 10 | `0x180010990` | Starts the written file |

### Payload

Steps after step 1 are from the code only. At run time the process ended without reaching them.

| Step | Address | Action |
|---|---|---|
| 1 | `0x1400046d0` | Environment checks; any match ends the process |
| 2 | `0x140087d70` | Creates mutex `Global\RuntimeBrokerAds`; exits if it already exists |
| 3 | `0x140001000` | Loads configuration (install path, server name, ports 406 and 408) |
| 4 | `0x140051500` | AMSI patch in its own process (inferred) |
| 5 | `0x140099400` | If not running from the install path: copies itself to `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`, starts the copy and exits |
| 6 | `0x1400048d0`, `0x140010f30` | Starts two anti-debugging threads |
| 7 | `0x14006cbb0` | Tests for administrator membership |
| 8a | `0x140051360` | Not an administrator: requests elevation and exits (branch direction inferred) |
| 8b | `0x140076110` | Administrator: registers four scheduled tasks |
| 9 | `0x140016230` | Adds Defender exclusions |
| 10 | `0x140076b10` | Selects a reachable server: configured, cached or generated name (internal order not verified) |
| 11 | `0x140020490` | WebSocket client: registers, answers `ping` and `getinfo` |
| 12 | `0x14001ff80` | On a task: loads a module from the registry cache or downloads it, then injects it into a suspended `cmd.exe` |

## Detection

- **File:** a `libcurl.dll` with `curl_*` exports, no imports and a section named `odcfpvac` beside a signed `gup.exe`; `%TEMP%\<8 alphanumeric characters>.exe` written by that process.
- **Registry:** new values under `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` for `C:\ProgramData` or the Temp folder. From the code: `HKCU\Software\WinRAR\Libs`.
- **Process:** `powershell.exe ... Add-MpPreference -ExclusionPath` and `cmd.exe /C gpupdate /force` with an updater as parent. From the code: `cmd.exe` started suspended by `RuntimeBroker.exe` outside `C:\Windows\System32`.
- **Network (code only):** `moooooooooooops[.]cv` on TCP 406 or 408; WebSocket requests with `Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==`; names matching the `duckdns.org` pattern.

Both rules below matched only their intended file among the three binaries.

```yara
import "pe"

rule GTAVI_Launcher_libcurl_dropper
{
    strings:
        $filler = "bthcbqm tgmhhk ittm qcik icccemdy bykthyhb"
        $sect   = "odcfpvac"
    condition:
        pe.is_pe and pe.exports("curl_easy_init") and pe.number_of_imports == 0
        and #filler > 50 and $sect
}

rule GTAVI_Launcher_payload
{
    strings:
        $aes_rk1 = { 8a 94 2b 9f 17 75 28 0e ba 5f 39 73 46 59 93 13 }
        $moniker = "Elevation:Administrator!new:" wide
        $clsid   = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" wide
    condition:
        pe.is_pe and all of them
        and for any s in pe.sections : ( s.name == ".strenc" )
}
```

## MITRE ATT&CK

Techniques marked † are the analyst's mapping and are not in the sandbox matrix. "Code" means the technique was not observed at run time.

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1059.001 PowerShell | Two commands from the DLL |
| Execution | T1059.003 Windows Command Shell | `cmd.exe /C gpupdate /force` |
| Execution | T1204.002 Malicious File † | `Setup.exe` started from the unpacked folder |
| Execution | T1106 Native API † | Run-time API resolution and process creation |
| Persistence / Privilege escalation | T1053.005 Scheduled Task † | Code |
| Privilege escalation | T1548.002 Bypass User Account Control † | Code |
| Privilege escalation / Defense evasion | T1574.002 DLL Side-Loading † | `libcurl.dll` loaded by `Setup.exe` |
| Privilege escalation / Defense evasion | T1055 Process Injection † | Code: DLL into suspended `cmd.exe` |
| Defense evasion | T1562.001 Disable or Modify Tools † | Defender exclusions (observed); AMSI patch (code) |
| Defense evasion | T1027 Obfuscated Files or Information, T1027.009 Embedded Payloads † | Encrypted payload inside the DLL |
| Defense evasion | T1140 Deobfuscate/Decode Files or Information † | Four-cipher reconstruction |
| Defense evasion | T1497.001 System Checks † | Checks in the payload; exit observed |
| Defense evasion | T1622 Debugger Evasion † | Code |
| Defense evasion | T1036.005 Match Legitimate Name or Location † | Code: `RuntimeBroker.exe`; version resource `svchost.exe` |
| Defense evasion | T1564.001 Hidden Files and Directories † | Code |
| Defense evasion | T1112 Modify Registry, T1027.011 Fileless Storage † | Code: module cache |
| Discovery | T1012 Query Registry | Sandbox matrix; product name query in code |
| Discovery | T1082 System Information Discovery | Sandbox matrix; `getinfo` in code |
| Discovery | T1033 System Owner/User Discovery † | Code |
| Discovery | T1518.001 Security Software Discovery † | Code: WMI antivirus query |
| Command and control | T1071.001 Web Protocols † | Code: WebSocket |
| Command and control | T1568 Dynamic Resolution † | Code: generated names |
| Command and control | T1105 Ingress Tool Transfer † | Code: module download |

Deliberately not tagged:

- **Credential access and collection (T1555, T1539, T1056 and related):** no such code is in the analysed files, and no module was obtained. The `SetWindowsHookEx` signature belongs to the updater.
- **Exfiltration:** only the system report in `getinfo` was found; no file collection or upload routine.
- **T1547.001 Run keys:** no autostart value observed or found in code.
- **T1486 and other impact techniques:** the stop-error routine has no resolved caller.

## Confidence and limits

**Observed.** The side-load, the three command lines, four Defender exclusion values, the write and start of the payload in all runs, the exit of the payload after about 0.6 s in the local run, and a device-name open in Triage. The byte-for-byte reconstruction of the payload from the DLL is a static result.

**From the code only.** Installation path, mutex, AMSI patch, elevation, scheduled tasks, server names and ports, protocol, module loader and registry cache.

**Inferred.** That the payload ended because of an environment check, and which check. That the AMSI routine patches `AmsiOpenSession` and the elevation routine rewrites the process's own image path. The branch that chooses between elevation and task registration. The delivery through the named repository, which rests on the analyst's report.

**Not established.** What the downloaded modules do. The meaning of the identifier `8063822655`. The server's replies. The internal order of three functions that did not decompile. Whether the unreferenced routines are ever called. The certificate chain of `Setup.exe` (only the image digest was compared). That the local run used byte-identical files (ProcMon records no hashes; the local VM clock reads 31 October 2026, earlier than the DLL header timestamp). Not analysed: `beforeGTAVI.hivu` and `afterGTAVI.hivu` directly (their Regshot text comparison was used), the Triage memory dumps (not available), and the 1,900 or so `Setup.exe` functions outside the path to the DLL.

### Corrections to earlier reports

| Earlier report | What the data shows |
|---|---|
| The `zVA8hU59.exe` row lists MD5 `1f029139f028efdb06dcb240b84d0a3a` and SHA-256 `19723e9f…a1d` | Those are the hashes of `libcurl.dll`. The payload is MD5 `2f80fb1a3e8d27614c9c029b4b129d42`, SHA-256 `96e95d05…8df49` |
| The origin of the dropped file is noted as unknown | It is not downloaded. It is rebuilt from data inside `libcurl.dll` and written by `Setup.exe` |
| The dropped file is listed as `zVA8hU59.exe` at `...\Temp\U9h55Px6.exe` | These are two names from two runs; the name is random on each run |
| `Notifications\Data\418A073AA3BC1C75` is listed as a registry artifact of the sample | Written in the payload's context but is Windows notification state, not persistence. The four Defender exclusion values are the attributable changes |
| Case label `StealerWin32Unknown` | The binaries are x64, and theft of data was not established |

## References

- Triage report: `https://tria.ge/261129-rtsz6sdt3z`
- Analyst's draft report: `malware_analysis_template.odt`
