---
title: "Ransomware:Win32/BadRabbit!exe(BadRabbit.exe)"
description: "A 441,899-byte 32-bit Windows PE executable named BadRabbit.exe, with a PE header timestamp of 22 October 2017 (a mutable field). A zlib-compressed overlay and five embedded resources are present; the locker resource names itself Microsoft Display Class Installer, FileVersion 1.1.846.118, ProductName GrayWorm, and the driver resource names itself DiskCryptor driver 1.1.846.118. No earlier build of this sample is present in the evidence."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-11-15
---

*Analysis date: 9 December 2026. Static work used Ghidra 12.1.2 on the files and decoding of the embedded streams. Runtime facts come from a Procmon capture, a Regshot diff and a 3,678-frame packet capture made on 10 August 2026. No sample was run for this post.*

## Summary

`BadRabbit.exe` reads its own overlay, inflates a 410,760-byte DLL, writes it to `C:\Windows\infpub.dat` and starts it through `rundll32.exe` with export ordinal 1. The DLL writes a boot-start DiskCryptor-derived driver (`C:\Windows\cscc.dat`) and a locker (`C:\Windows\dispci.exe`), creates the `rhaegal` boot task and the `drogon` one-shot reboot task, adds the driver to three filter lists and registers the `cscc` kernel service. It then writes a 64-bit helper to `C:\Windows\4788.tmp`, starts it against a named pipe, and triggers it to read the mapped `lsasrv.dll` image.

**The installer encrypted 625 files under `C:\Users\w10analysis\` between 07:04:25.269 and 07:04:30.239, while its SMB propagation attempts failed and no C2 connection was made.** The encrypted set covers `.msg`, `.png`, `.h`, `.xml`, `.pmf`, `.jpg`, `.zip` and `.7z` files, plus `C:\Recovery\OEM\ResetConfig.xml` and eight `.zip` files in the Recycle Bin. The ransom note was not written during the capture: its thread waits 15 minutes from the forwarded `rundll32` argument, and the capture ended at 07:17:48, before the note was due at about 07:19:25.

The helper read pages of the `lsasrv.dll` image but no credential output, pipe traffic or `NtReadVirtualMemory` call was recorded. Procmon records TCP connection attempts to ports 139 and 445 for addresses in `192.168.122.0` through `192.168.122.199`; the two `ADMIN$` writes that were attempted returned `0xC0000022` (access denied). The packet capture contains 56 post-execution SYNs, zero SYN-ACKs and zero established TCP conversations. No reboot, driver load, boot-time volume encryption, `dispci.exe` execution or ransom screen occurred before the capture ended.

| | |
|---|---|
| Sample | `BadRabbit.exe`, 441,899 bytes, PE32 i386 console executable. Embedded DLL `infpub.dat` 410,760 bytes; driver `cscc.dat` 210,632 bytes; locker `dispci.exe` 142,848 bytes; helpers 53,624 and 62,328 bytes |
| SHA-256 | `BadRabbit.exe`: `630325cac09ac3fab908f903e3b00d0dadd5fdaa0875ed8496fcbb97a558d0da` (computed from the file). `infpub.dat`: `579fd8a0385482fb4c789561a30b09f25671e86422f40ef5cca2036b28f99648`. `cscc.dat`: `0b2f863f4119dc88a22cc97c0a136c88a0127cb026751303b045f7322a8972f6`. `dispci.exe`: `8ebc97e05c8e1073bda2efb6f4d00ad7e789260afa2c276f0c72740b838a0a93`. 64-bit helper: `301b905eb98d8d6bb559c04bbda26628a942b2c4107c07a02e8f753bdcfe347c` (all computed from the files) |
| Detection-style name | `Ransomware:Win32/BadRabbit!exe`, as stated in the case folder name `Gcomplete.RansomwareWin32BadRabbit!exe_BadRabbit`. The files are 32-bit and 64-bit Windows PE images, so the `Win32` platform matches the observed binaries |
| Header timestamp | `BadRabbit.exe`: 2017-10-22 02:33:58 UTC. `infpub.dat`: 2017-10-22 02:33:41 UTC. `dispci.exe`: 2017-10-22 02:33:09 UTC. `cscc.dat`: 2014-07-09 05:33:45 UTC. 64-bit helper: 2017-10-22 02:31:55 UTC. These are mutable PE fields |
| Environment | Windows 10 x64 VM `DESKTOP-EMBRA04`, 2 vCPU, 192.168.122.205; analysis host `REMNUX` 192.168.122.10. Capture on 10 August 2026, 07:03:25 to 07:17:48 UTC |
| Evidence | Ghidra 12.1.2 exports and call graphs for seven PE files; Procmon PML (events 07:04:21.483 to 07:17:48.031); Regshot diff; `wireshark_badrabbit.pcapng` (3,678 frames, 07:03:25.994 to 07:14:04.339 UTC); locally computed SHA-256 values. No sandbox report or screenshot was supplied |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **PE overlay.** The data after the last section of `BadRabbit.exe` is not mapped as code. The dropper reads the file, finds the overlay through the section table and the security directory, and inflates it with a statically linked zlib 1.2.8.
- **DLL export through `rundll32.exe`.** `rundll32.exe <dll>,<ordinal> <argument>` loads a DLL and calls an exported function. Here `infpub.dat` is a DLL with a `.dat` extension and export ordinal 1 is the installer entry point.
- **Minifilter and boot-start driver.** `cscc.dat` is a kernel driver that registers with the filter manager (`FltRegisterFilter`) and also creates `\Device\dcrypt`. Its service starts at boot (`Start=0`), so the driver loads before the user logs on.
- **DiskCryptor.** The driver and locker carry DiskCryptor 1.1.846.118 version metadata. The driver exposes the DiskCryptor IOCTL interface for setting a volume password, starting encryption and querying progress; the locker is the user-mode client for that interface.
- **Scheduled task persistence.** The installer creates a task that runs at boot (`/SC ONSTART`) and a one-shot task that reboots the host (`/SC once ... shutdown.exe /r /t 0 /f`). The first task is the boot-time encryption path; the second forces the reboot that reaches it.
- **NTLMv2 over SMB.** The installer contains a raw SMB client that negotiates a dialect, parses the `NTLMSSP` challenge and builds an NTLMv2 response from `MD4(UTF-16LE(uppercase(password)))` and `HMAC-MD5`. Its purpose is propagation to remote `ADMIN$` shares.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">BadRabbit installer chain at a glance</div><div class="fig-sub">Observed order in the 10 August 2026 capture. Step 6 was not reached; the delayed note write is described in step 4</div></div><div class="fig-draw" role="img" aria-label="Six steps. One: BadRabbit.exe reads its overlay, writes C Windows infpub.dat and starts rundll32 with export 1. Two: the installer writes cscc.dat and dispci.exe, creates the rhaegal and drogon tasks, the cscc service and filter values. Three: a 64-bit helper 4788.tmp starts against a named pipe and reads the lsasrv.dll image. Four: 625 user files are encrypted and a Readme.txt write is scheduled 15 minutes later. Five: the installer attempts SMB and NetBIOS connections to addresses in 192.168.122.0 through 192.168.122.199; all attempts fail. Six, dashed because it was not observed: the rhaegal task loads the driver at boot, dispci sets a volume password and starts volume encryption, and the ransom note and DECRYPT shortcut are displayed."><svg viewBox="0 0 600 372" width="600" height="372" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg" style="font-family:var(--sans);max-width:100%;height:auto"><path d="M11 26 L11 340" fill="none" stroke-width="1" style="stroke:var(--line)"/><circle cx="11" cy="26" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="26" r="3" style="fill:var(--accent)"/><text x="34" y="24" font-size="15" style="fill:var(--ink)">Dropper writes infpub.dat, starts rundll32</text><text x="34" y="42" font-size="13" style="fill:var(--ink-3)">07:04:21; overlay inflates to 410,760 bytes; export 1</text><circle cx="11" cy="84" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="84" r="3" style="fill:var(--accent)"/><text x="34" y="82" font-size="15" style="fill:var(--ink)">Installer writes driver and locker, creates persistence</text><text x="34" y="100" font-size="13" style="fill:var(--ink-3)">cscc.dat, dispci.exe, rhaegal, drogon, cscc service, filter values</text><circle cx="11" cy="142" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="142" r="3" style="fill:var(--accent)"/><text x="34" y="140" font-size="15" style="fill:var(--ink)">Helper reads the LSASS image</text><text x="34" y="158" font-size="13" style="fill:var(--ink-3)">4788.tmp, 62,328 bytes; lsasrv.dll pages; no output recorded</text><circle cx="11" cy="200" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="200" r="3" style="fill:var(--accent)"/><text x="34" y="198" font-size="15" style="fill:var(--ink)">Encrypts 625 files; note delayed 15 minutes</text><text x="34" y="216" font-size="13" style="fill:var(--ink-3)">07:04:25 to 07:04:30; Windows and Program Files skipped</text><circle cx="11" cy="258" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="258" r="3" style="fill:var(--accent)"/><text x="34" y="256" font-size="15" style="fill:var(--ink)">SMB and NetBIOS attempts to the local /24</text><text x="34" y="274" font-size="13" style="fill:var(--ink-3)">192.168.122.0-199, ports 139/445; no completed session</text><circle cx="11" cy="316" r="7" style="fill:var(--bg);stroke:var(--ink-3);stroke-dasharray:3 3" stroke-width="1.2"/><text x="34" y="314" font-size="15" style="fill:var(--ink-3)">Boot: driver load, dispci volume encryption, ransom screen</text><text x="34" y="332" font-size="13" style="fill:var(--ink-3)">Not observed; the capture ended before the reboot</text></svg></div></figure>

## Indicators of compromise

### Files

Full paths. Hashes were computed from the files or from the carved dump that is byte-identical to the embedded resource.

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\Windows\infpub.dat` | Dropped | SHA-256 `579fd8a0385482fb4c789561a30b09f25671e86422f40ef5cca2036b28f99648` | Inflated from the dropper overlay and written at 07:04:21.830. The installer then mapped the file and produced a 413,696-byte paging write at 07:04:22.062, trimmed it at 07:04:22.067 and wrote 410,760 bytes at 07:04:22.156 |
| `C:\Windows\cscc.dat` | Dropped | SHA-256 `0b2f863f4119dc88a22cc97c0a136c88a0127cb026751303b045f7322a8972f6` | 64-bit DiskCryptor-derived kernel driver, resource 8, written at 07:04:22.183 |
| `C:\Windows\dispci.exe` | Dropped | SHA-256 `8ebc97e05c8e1073bda2efb6f4d00ad7e789260afa2c276f0c72740b838a0a93` | Boot locker, resource 9, written at 07:04:22.190. Not executed in the capture |
| `C:\Windows\4788.tmp` | Dropped | SHA-256 `301b905eb98d8d6bb559c04bbda26628a942b2c4107c07a02e8f753bdcfe347c` | 64-bit credential helper, 62,328 bytes, written at 07:04:24.313457. The file was then opened with execute access, received a 65,536-byte paging write, was trimmed to 62,328 bytes at 07:04:24.318686 and got a `PAGE_EXECUTE` section at 07:04:24.318767. It started at 07:04:24.320 and exited 0 at 07:04:24.614. No delete operation was recorded in the targeted extract; the system recorded `SetEndOfFileInformationFile` at 07:04:35.991536 |
| 625 files under `C:\Users\w10analysis\` | Modified | Not recorded (files not in the corpus) | Rewritten with ciphertext and a 0x22-byte footer between 07:04:25.269 and 07:04:30.239. The full list is omitted because of its length; the extension counts are 286 `.msg`, 230 `.png`, 61 `.h`, 31 `.xml`, 11 `.pmf`, 4 `.jpg`, 1 `.zip` and 1 `.7z`, and the largest file was 31,526,833 bytes. Examples: `C:\Users\w10analysis\Desktop\Tools\Debugger\x64dbg\snapshot_2026-05-27_12-11\pluginsdk\bridgegraph.h`, `C:\Users\w10analysis\Desktop\Tools\Utilities\procdot_1_22_57_windows\win32\plugins\pcap_tools\tcl\msgs\af.msg`, `C:\Users\w10analysis\Downloads\Regshot-1.9.0.7z` |
| `C:\Recovery\OEM\ResetConfig.xml` | Modified | Not recorded (file not in the corpus) | Encrypted at 07:04:25 or later, outside the two excluded directories |
| Eight `.zip` files in `C:\$Recycle.Bin\S-1-5-21-3777368691-943496736-2945925315-1001\` | Modified | Not recorded (files not in the corpus) | Encrypted because `.zip` is in the allowlist and the Recycle Bin path is not excluded |
| `C:\Windows\System32\rundll32.exe` | Pre-existing | Not recorded (Windows file, not in the corpus) | Hosts the installer DLL through export ordinal 1; the dropper starts it at 07:04:21.840 |
| `C:\Windows\System32\cmd.exe` | Pre-existing | Not recorded (Windows file, not in the corpus) | Runs the `schtasks` commands and the boot-task command line |
| `C:\Windows\System32\schtasks.exe` | Pre-existing | Not recorded (Windows file, not in the corpus) | Creates the `rhaegal` and `drogon` tasks |

No file was downloaded from the network. No exfiltration bundle was observed. `C:\Readme.txt` was not written during the capture; the note thread was waiting on its 15-minute delay. The full path is taken from the `PathCombineW` call in `FUN_100060f9`; the drive root is the current fixed drive.

### Registry

| Key | Value | Purpose |
|---|---|---|
| `HKLM\SYSTEM\CurrentControlSet\Services\cscc` | `Type=1`, `Start=0`, `ErrorControl=3`, `ImagePath=cscc.dat` (REG_EXPAND_SZ), `DisplayName=Windows Client Side Caching DDriver`, `Group=Filter`, `DependOnService=FltMgr` | Registers the kernel driver as a boot-start filter that depends on the filter manager |
| `HKLM\SYSTEM\CurrentControlSet\Control\Class\{71A27CDD-812A-11D0-BEC7-08002BE2092F}\LowerFilters` | Multi-SZ: `cscc`, `fvevol`, `iorate`, `rdyboost` | Loads `cscc` below the volume class filters |
| `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4D36E965-E325-11CE-BFC1-08002BE10318}\UpperFilters` | Multi-SZ: `cscc` | Loads `cscc` above the CD-ROM class filter |
| `HKLM\SYSTEM\CurrentControlSet\Control\CrashControl\DumpFilters` | Multi-SZ: `cscc`, `dumpfve.sys` | Places `cscc` in the crash-dump filter stack |
| `HKLM\SYSTEM\CurrentControlSet\Services\Schedule\TaskCache\Tree\rhaegal` | Task entry created at 07:04:24.879 | Boot task that runs `dispci.exe -id 3051760386` |
| `HKLM\SYSTEM\CurrentControlSet\Services\Schedule\TaskCache\Tasks\{6E1F04AA-10D4-40DA-875E-AB650022AC49}` | Task data | `rhaegal` task definition |
| `HKLM\SYSTEM\CurrentControlSet\Services\Schedule\TaskCache\Boot\{6E1F04AA-10D4-40DA-875E-AB650022AC49}` | Boot-task index | Marks `rhaegal` as an ONSTART task |
| `HKLM\SYSTEM\CurrentControlSet\Services\Schedule\TaskCache\Tree\drogon` | Task entry created at 07:04:24.825 | One-shot reboot task |
| `HKLM\SYSTEM\CurrentControlSet\Services\Schedule\TaskCache\Tasks\{D4EA1666-D611-430C-8EB6-75B8358EA5F2}` | Task data | `drogon` task definition |

`HKLM\SYSTEM\CurrentControlSet\services\cdfs` was not modified. The installer contains a conditional path that sets `cdfs` to boot start only when its existing `Start` value is `4` (disabled); the observed value did not satisfy that condition.

### Mutexes

The installer creates a mutex at `0x10007F04` with a name formatted as `%08X%08X` from a hash of the computer name and a hash of the full module path. No literal mutex name exists in the binary. The resulting name was not recorded in the evidence used for this post; Procmon does not record mutex names.

### Command lines

The trailing space after the dropper path is present in the recorded command line. The `schtasks.exe` child command lines contain two spaces after `schtasks`; the `cmd.exe` wrappers contain one.

```
"C:\binaries\BadRabbit.exe" 
C:\Windows\system32\rundll32.exe C:\Windows\infpub.dat,#1 15
/c schtasks /Delete /F /TN rhaegal
/c schtasks /Create /RU SYSTEM /SC ONSTART /TN rhaegal /TR "C:\Windows\system32\cmd.exe /C Start \"\" \"C:\Windows\dispci.exe\" -id 3051760386 && exit"
/c schtasks /Create /SC once /TN drogon /RU SYSTEM /TR "C:\Windows\system32\shutdown.exe /r /t 0 /f" /ST 00:22:00
"C:\Windows\4788.tmp" \\.\pipe\{347F5509-AC03-4904-96A3-991922D50A23}
```

### Network

| Indicator | Role |
|---|---|
| `192.168.122.0` through `192.168.122.199`, TCP 139 and 445 | Procmon records `Reconnect`/`Disconnect` events from PID 7192 to these addresses from 07:04:25.459 to 07:17:46.354. No session completed. The range is the local lab /24 and is not an external C2 indicator |
| `192.168.122.10:80, 139, 445` | Analysis host `REMNUX`. The packet capture contains SYNs and RSTs, no handshake. Lab infrastructure, not an indicator |
| `192.168.122.1:80, 139, 445` | Lab gateway. The packet capture contains SYNs and RSTs, no handshake. Lab infrastructure, not an indicator |
| `192.168.122.205` | Infected guest. Not an external indicator |
| `caforssztxqzf2nm.onion` | Ransom-payment address in the embedded `Readme.txt` text. It was not contacted and no DNS query for it appears in the capture |
| No C2 endpoint | No DNS query or TCP connection to a malware-controlled external host was observed |

### Packet correlation

`wireshark_badrabbit.pcapng` contains 3,678 frames from 07:03:25.994 to 07:14:04.339 UTC. The VM is 192.168.122.205; the only remote endpoints in the capture are 192.168.122.10 and 192.168.122.1.

| Frames | Time | Endpoint | Content | Mapping |
|---|---|---|---|---|
| 34–90 | 07:04:03.095 to 07:04:10.479 | 192.168.122.10:80 and :445 | 25 SYNs, no SYN-ACK | Before `BadRabbit.exe` started at 07:04:21.483; no process attribution |
| 105–2060 | 07:04:24.754 to 07:09:28.768 | 192.168.122.1 and .10, ports 80, 139 and 445 | 56 SYNs, no SYN-ACK | After `rundll32.exe` PID 7192 started; consistent with the installer's discovery and SMB attempts |
| 112–3659 | 07:03:26 to 07:13:59 | DNS resolver | 900 queries, mostly reverse lookups for 192.168.122.x, plus `ecs.office.com`, `dns.msftncsi.com`, `fs.microsoft.com` and `ctldl.windowsupdate.com` | Windows telemetry and name resolution; not malware traffic |
| 35–2060 | 07:04:03 to 07:09:28 | .10 and .1 | RST or RST-ACK responses | No TCP handshake and no established conversation |

Every SYN in the capture is unanswered. The capture shows only .1 and .10 because the other addresses in the /24 did not answer ARP; Procmon still records the higher-layer connection attempts. The packet capture ends at 07:14:04, before the Procmon capture and before the note delay expired.

### Cross-run consistency

A single runtime capture is available. The four extracted components match their embedded resources by SHA-256, and the observed file sizes match the resource sizes (410,760, 210,632, 142,848 and 62,328 bytes). No second run exists to compare command lines, timestamps or encrypted-file counts.

### Other indicators

- Installation ID `3051760386`, printed in the `rhaegal` task and used as the first dword of the 240-byte RSA metadata block.
- Task names `rhaegal`, `drogon` and, in the boot locker, `viserion_%u`.
- Service display name `Windows Client Side Caching DDriver` and service name `cscc`.
- The ransom note begins `Oops! Your files have been encrypted.` and contains the double space in `We  guarantee`.
- Encrypted files end with the UTF-16 marker `encrypted` after a 4-byte value and a 16-byte MD5 digest.
- The installation key is base64 of `0x66` (installer) or `0x64` (locker), a 4-byte ID, a 240-byte RSA-2048 ciphertext and a 4-byte CRC32.

## Execution flow

### 1. Dropper execution

`BadRabbit.exe` starts at 07:04:21.483 from `C:\binaries\` and exits 0 at 07:04:21.857. `DropperEntry` at `0x4012C0` reads the current module with `ReadWholeFileToHeap` (`0x401000`), finds the overlay through the section table and the security directory, applies the one-byte XOR at overlay offset 0, and inflates the zlib stream with `0x401690`. `WriteInfpubDat` (`0x401260`) creates `C:\Windows\infpub.dat` with `GENERIC_WRITE` and `CREATE_ALWAYS` and writes 410,760 bytes at 07:04:21.830. The entry point builds `C:\Windows\system32\rundll32.exe C:\Windows\infpub.dat,#1 15`, calls `CreateProcessW` with `0x08000000` (`CREATE_NO_WINDOW`) at 07:04:21.840 and exits without waiting.

Network: none in this step. The dropper imports no networking APIs: its imports are KERNEL32 file, process and heap functions, `wsprintfW` from USER32, `CommandLineToArgvW` from SHELL32, and C runtime string and memory routines.

Observed: the file write, the child process and the parent exit. From the code only: the overlay boundary calculation and the XOR detail.

### 2. Installer start and persistence

`rundll32.exe` PID 7192 loads `infpub.dat` and calls export ordinal 1 at `0x100079D7`. `InstallerMain` initializes privileges (`SeShutdownPrivilege`, `SeDebugPrivilege`, `SeTcbPrivilege`), generates the installation ID from `CryptGenRandom`, and creates the per-host mutex. It then writes `cscc.dat` at 07:04:22.183 and `dispci.exe` at 07:04:22.190, deletes and recreates the `rhaegal` task, registers the `cscc` service, appends `cscc` to the three filter values, and creates the `drogon` task for 00:22 local time. The `cdfs` branch is not taken.

Network: no traffic is attributable in the 07:04:21.8 to 07:04:24.7 window. `WSAStartup(0x202)` runs, but no connection is recorded before the helper starts.

Observed: every registry value, service value, task command line and file write listed above. From the code only: the `cdfs` condition, the mutex derivation and the `CreateServiceW` arguments. Inferred: `cscc` will load at the next boot because `Start=0`; no driver load occurred in the capture.

### 3. Credential helper and LSASS read

At 07:04:24.306 the installer creates `C:\Windows\4788.tmp`, writes the 64-bit helper (62,328 bytes) and starts it at 07:04:24.320 as `"C:\Windows\4788.tmp" \\.\pipe\{347F5509-AC03-4904-96A3-991922D50A23}`. From the code, the pipe client builds a NULL DACL; at runtime the helper raises `SeDebugPrivilege`, locates `lsasrv.dll`, and reads 64 paging-I/O extents from `C:\Windows\System32\lsasrv.dll` between 07:04:24.569721 and 07:04:24.601702, with offsets from 300,032 to 1,655,808 and lengths up to 45,056 bytes. It exits 0 at 07:04:24.614 after 294 ms.

Procmon does not record the pipe connection, `OpenProcess` or `NtReadVirtualMemory` for this process. The helper's pipe-output routine at `0x140003B74` and the LSASS source at `0x14000326C` are documented in the code notes. The credential content and any use of it are not established.

Observed: the file, the process, its command line, the `lsasrv.dll` reads and the exit. From the code only: the wdigest record parsing and 3DES decryption. Not established: whether any credential was returned to the installer.

### 4. File encryption and delayed note

`InstallerMain` calls `FUN_1000636B` with a 32-byte random password mapped through `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz`. For each fixed drive, `FUN_1000636B` allocates a 0x50-byte context and starts `FUN_10006299`. That thread imports the RSA public key, derives an AES-128 key with HMAC-MD5 (`0x10006246`, `0x10006085`), starts the note thread `0x100060F9`, and calls `EncryptTree` `0x10005E9F`.

The tree walk skips paths containing `\Windows` or `\Program Files`, skips names without an allowed extension, skips files whose tail contains `encrypted`, and recurses to depth 0x11. `EncryptFile` `0x10005D0A` opens the file with `GENERIC_READ|GENERIC_WRITE`, calls `GetFileSizeEx`, maps `data_length + 0x22`, encrypts with AES-128-CBC and PKCS#5 padding, and writes the 0x22-byte footer `[4-byte value][16-byte MD5][L"encrypted"]`.

Observed: 625 files were rewritten between 07:04:25.269 and 07:04:30.239. `bridgegraph.h` grew from 6,219 bytes to a page-aligned 8,192-byte write plus a second 4,096-byte write. The largest encrypted file was 31,526,833 bytes, which is larger than the 16 MB threshold and therefore follows the partial-encryption branch in `0x10005D0A`.

The note thread waits `FUN_10006477() * 60000` ms. `FUN_1000652F` stores the forwarded `15` as the delay; 15 minutes after 07:04:25 is about 07:19:25. The Procmon capture ends at 07:17:48, so no `Readme.txt` write is present. The absence is consistent with the delay.

Network: none in this step.

### 5. Discovery and SMB propagation

`StartDiscovery` `0x100077D1` starts threads for the TCP table (`0x1000733C`), the ARP table (`0x1000742C`) and `NetServerEnum` (`0x1000751B`), and `SmbSpreadHost` `0x10005337` connects to port 445, builds an SMB2 NEGOTIATE, parses the `NTLMSSP` challenge and builds an NTLMv2 response with `0x10001747`. `CreateRemoteService` `0x1000516B` and the transaction sequence `0x100046C7` provide the remote write and service path. The hardcoded password list at `0x100134F0` contains 51 entries, including the empty string, `Administrator`, `admin`, `root`, `password`, `qwerty` and numeric sequences.

Observed: `rundll32.exe` PID 7192 records `Reconnect`/`Disconnect` events to ports 139 and 445 for `192.168.122.0` through `192.168.122.199` from 07:04:25.459 to 07:17:46.354. It opens `\\192.168.122.10\admin$\cscc.dat` at 07:04:26.998 and `\\192.168.122.10\admin$\infpub.dat` at 07:04:27.002; both return `0xC0000022`. The same two opens against `\\192.168.122.1\admin$` return the same status at 07:04:34.493. The packet capture has 56 post-execution SYNs, zero SYN-ACKs and zero established TCP conversations. No `wmic.exe` process was created in the capture, so the WMI path below is code-derived only.

Network in this window: the SYNs and RSTs above. No SMB negotiate, session setup, tree connect or remote service creation completed. The `.onion` host was not resolved or contacted.

From the code only: the hardcoded credential list, the NTLMv2 construction and the remote service command. A second spread path maps the same `ADMIN$` share with `WNetAddConnection2W`, writes the current image as `\\<host>\admin$\<basename>`, and runs `<SystemDirectory>\wbem\wmic.exe` with a command ending in `process call create "C:\Windows\System32\rundll32.exe" "C:\Windows\%s" #1`, using `CreateProcessW` or `CreateProcessAsUserW` with a duplicated token. Not established: any successful propagation or remote execution, and the exact `/node:` prefix of the `wmic.exe` command line.

### 6. Reboot and boot-time encryption

The `rhaegal` task is an ONSTART task with the action `C:\Windows\system32\cmd.exe /C Start "" "C:\Windows\dispci.exe" -id 3051760386 && exit`. At boot, the `cscc` service (Start=0) loads the driver and `dispci.exe` runs with `-id`. The locker checks for `C:\Windows\cscc.dat`, opens `\\.\dcrypt`, enumerates volumes, generates a 32-character password, RSA-wraps a 240-byte metadata block, sets the volume password through IOCTL `0x220028`, and starts encryption through IOCTL `0x220034`. `viserion_%u` is a watchdog task that reboots the host if the locker does not signal its event within 30 seconds.

The `drogon` task is a one-shot reboot at 00:22 local time. In the capture it was created at 07:04:24.302 for 00:22:00, with the delay computed from the 15-minute argument plus 3 minutes.

Not observed: the reboot, driver load, `dispci.exe` execution, volume encryption, `DECRYPT.lnk` creation and ransom screen. The capture ends before the reboot and before the note delay.

### Sandbox tags and heuristics reviewed

No sandbox report or tag matrix was supplied, so no tag is attributed to a specific process by a sandbox. The following strings and behaviours were reviewed for misleading labels:

- `Adobe® Flash® Player Installer/Uninstaller 27.0 r0` in the dropper's resources is an installer name, not a Flash component. The dropper's code writes a DLL and starts `rundll32.exe`; the string does not match the observed file activity.
- `Microsoft Display Class Installer` and `GrayWorm` in `dispci.exe` are version-resource strings. The code opens `\\.\dcrypt` and issues DiskCryptor volume IOCTLs, which does not match a display-class installer.
- `Windows Client Side Caching DDriver` is the `cscc` service display name. The driver is a DiskCryptor-derived filter driver, not the Windows client-side caching service.
- `cscc`, `LowerFilters`, `UpperFilters` and `DumpFilters` are real Windows filter-list locations; the values are malicious because they load the dropped driver, not because the registry keys are unusual.
- `caforssztxqzf2nm.onion`, `Readme.txt` and `Oops! Your files have been encrypted.` are ransom-note artifacts. No network request to the `.onion` address was observed.
- `ecs.office.com`, `dns.msftncsi.com`, `fs.microsoft.com` and `ctldl.windowsupdate.com` in the DNS traffic are Windows telemetry and update names, not malware infrastructure.
- A sandbox that flags `rundll32.exe` for network or file activity should attribute it to PID 7192 in this capture; `rundll32.exe` is the host process for the installer DLL, not a separate malware binary.

## Reverse engineering notes

### Dropper (`BadRabbit.exe`)

The file has no TLS callbacks, no static constructors and no `DllMain`. The PE entry point is also export ordinal 1, named `entry`.

| Address | Ghidra name | Assigned name | Callers | Actions |
|---|---|---|---|---|
| `0x401000` | `FUN_00401000` | `ReadWholeFileToHeap` | `0x4010C0` | `CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING)`, `GetFileSize`, `HeapAlloc`, `ReadFile`, `HeapFree`, `CloseHandle`. The path is passed in `EAX` |
| `0x4010C0` | `FUN_004010C0` | `ExtractAndInflateOverlay` | `0x4012C0` | `GetModuleHandleW`, `GetModuleFileNameW`, `ReadWholeFileToHeap`; parses `e_lfanew`, the section table and `DataDirectory[4].Size`; copies the overlay; XORs byte 0 with `0xE9`; reads a 32-bit length; calls `0x401690` |
| `0x401260` | `FUN_00401260` | `WriteInfpubDat` | `0x4012C0` | `CreateFileW("C:\\Windows\\infpub.dat", GENERIC_WRITE, 0, CREATE_ALWAYS)`, `WriteFile`, `CloseHandle`. Returns success only when the full length is written |
| `0x4012C0` | `entry` | `DropperEntry` | PE entry point | Parses the command line, builds the `rundll32` path, extracts and writes the DLL, calls `CreateProcessW(..., 0x08000000, ...)`, then `ExitProcess(0)` |
| `0x401499` | `FUN_00401499` | `SecurityCookieFailFast` | `0x4012C0`, `0x4010C0` | MSVC stack-cookie failure path: `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter`, `TerminateProcess` |
| `0x401690` | `FUN_00401690` | `ZlibInflateWrapper` | `0x4010C0` | Initializes the zlib 1.2.8 stream and drives `inflate` over the overlay |

The overlay starts at `0xDE00` and ends at the security directory `0x689A3`. The extracted stream is 410,760 bytes and matches `infpub.dat` by SHA-256. The embedded PKCS#7 blob at `0x689A3` is 13,448 bytes and ends at EOF; its signer was not verified.

### Installer (`C:\Windows\infpub.dat`, SHA-256 `579fd8…`)

The DLL has image base `0x10000000`, `DllMain` at `0x10007938`, export 1 at `0x100079D7` and export 2 at `0x10007BF7`. `DllMain` only stores the module handle and calls `DisableThreadLibraryCalls`. Export 2 copies the module to `C:\Windows\<basename>` and relaunches `rundll32.exe C:\Windows\<basename>,#1 <argument>`; it is not called internally.

**Initialization and entry.**

| Address | Ghidra name | Assigned name | Callers | Actions |
|---|---|---|---|---|
| `0x100079D7` | `FUN_100079d7` | `InstallerMain` | `0x10009154` (self-map continuation) | Full installer: privileges, self-map, mutex, driver extraction, `rundll32` termination, persistence, `WSAStartup`, delays, discovery, helper, token theft, encryption, cleanup |
| `0x10007897` | `FUN_10007897` | `Initialize` | `0x100079D7` | `srand(GetTickCount())`; enables `SeShutdownPrivilege`, `SeDebugPrivilege`, `SeTcbPrivilege`; probes process hashes; `CryptGenRandom(0x21)` for the installation ID; `GetModuleFileNameW`; reads the current module |
| `0x10007F04` | `FUN_10007f04` | `CreateHostMutex` | `0x100079D7` | `GetComputerNameW`, `GetModuleFileNameW`, `CreateMutexW("%08X%08X")`, checks `ERROR_ALREADY_EXISTS` (0xB7) |
| `0x10007E8E` | `FUN_10007e8e` | `ExtractDriver` | `0x100079D7` | Checks `C:\Windows\cscc.dat`; selects resource 7 or 8 through `IsWow64Process`; `0x10008313` extracts, `0x100087E7` writes |
| `0x10008313` | `FUN_10008313` | `ExtractResource` | `0x10007E8E` | `FindResourceW(..., RT_RCDATA=6)`, `LoadResource`, `LockResource`, `SizeofResource`, XOR of byte 0 when the resource size is odd, zlib inflate through `0x1000A790` |
| `0x100087E7` | `FUN_100087e7` | `WriteFileSimple` | `0x10007E8E` | `CreateFileW(GENERIC_WRITE, CREATE_ALWAYS)`, `WriteFile` |
| `0x10008832` | `FUN_10008832` | `ReadFileSimple` | `0x10007897` | Opens with `GENERIC_READ`, `OPEN_EXISTING`, reads the whole file into a heap buffer |
| `0x100084EE` | `FUN_100084ee` | `KillRundll32` | `0x100079D7` | Enumerates processes, hashes each name with `0x10007D8D`, compares with `0xF4713B0E` (`rundll32.exe`), terminates the process when it runs as SYSTEM |
| `0x1000855F` | `FUN_1000855f` | `ProbeProcesses` | `0x100079D7` | Returns capability bits from hashes of running process names. Seven constants were not resolved; only `rundll32.exe` matched |
| `0x10008A6F` | `FUN_10008a6f` | `ShutdownWatcher` | `0x100079D7` | Waits on the installer event and polls `GetSystemMetrics(0x2000)` (`SM_SHUTTINGDOWN`); runs cleanup on shutdown |

**Persistence and configuration.**

| Address | Ghidra name | Assigned name | Callers | Actions |
|---|---|---|---|---|
| `0x100010A7` | `FUN_100010a7` | `InstallPersistence` | `0x100079D7` | Requires `SeDebugPrivilege`; selects `%ALLUSERSPROFILE%` or `C:\Windows`; extracts resource 9; writes `dispci.exe`; calls `0x10001000` and `0x10001531` |
| `0x10001000` | `FUN_10001000` | `CreateRhaegalTask` | `0x100010A7` | Runs `schtasks /Delete /F /TN rhaegal` and `schtasks /Create /RU SYSTEM /SC ONSTART /TN rhaegal /TR "<cmd.exe> /C Start \"\" \"<dir>dispci.exe\" -id <id> && exit"` through `0x10007FB7` |
| `0x10001368` | `FUN_10001368` | `CreateCsccService` | `0x10001531` | `OpenSCManagerW`, `CreateServiceW("cscc", "Windows Client Side Caching DDriver", SERVICE_KERNEL_DRIVER=1, SERVICE_BOOT_START=0, SERVICE_ERROR_CRITICAL=3, "cscc.dat", "Filter", "FltMgr")` |
| `0x100013E8` | `FUN_100013e8` | `HijackCdfs` | `0x10001531` | Opens `services\cdfs`, proceeds only when `Start == 4`, then writes `Start=0`, `Group=Filter`, `DependOnService=FltMgr`, `ErrorControl=3`, `ImagePath=cscc.dat` |
| `0x10001531` | `FUN_10001531` | `InstallFilterValues` | `0x100010A7` | Copies `cscc` into the filter-name global, calls the service and `cdfs` functions, and prepends `cscc` to `LowerFilters`, `UpperFilters` and (NT > 5) `DumpFilters` |
| `0x100011EF` | `FUN_100011ef` | `AppendMultiSz` | `0x10001531` | Reads an existing Multi-SZ, checks type 7, avoids duplicates, grows the buffer, inserts the new string first, `RegSetValueExW`, `RegFlushKey` |
| `0x10008192` | `FUN_10008192` | `CreateDrogonTask` | `0x100079D7` | `GetLocalTime`, computes `max(FUN_10006477(), 15) + 3` minutes, builds `schtasks /Create /SC once /TN drogon /RU SYSTEM /TR "<system32>\shutdown.exe /r /t 0 /f" /ST %02d:%02d:00` |
| `0x10007DD0` | `FUN_10007dd0` | `ComputeDelays` | `0x100079D7` | Derives four minute counts from `FUN_10006477` and `NetServerGetInfo(101)`; the values are used for the optional discovery sleeps and the final sleep |

`FUN_10006477` returns the remaining whole minutes of the delay stored by `FUN_1000652F`, not a fresh random value. With the forwarded `15`, the `drogon` task is scheduled for local time plus 18 minutes, which matches the observed 00:22 creation at 00:04.

**Cryptography and configuration.**

| Address | Ghidra name | Assigned name | Actions |
|---|---|---|---|
| `0x100015A7` | `FUN_100015a7` | `Md4HmacMd5` | `CryptAcquireContextW` with `PROV_RSA_FULL`, `CRYPT_VERIFYCONTEXT|CRYPT_SILENT`; `CALG_MD4=0x8002` or HMAC-MD5 with `CALG_HMAC=0x8009` and `HP_HMAC_INFO`; returns 16 bytes |
| `0x10005507` | `FUN_10005507` | `AcquireAesProvider` | `CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_AES=0x18, 0xF0000000)`, retry with `CRYPT_NEWKEYSET=8` on `0x80090016` |
| `0x1000554A` | `FUN_1000554a` | `GenRandom` | `CryptGenRandom`; used for the installation ID and the encryption password |
| `0x1000559B` | `FUN_1000559b` | `SetAesCbc` | `CryptSetKeyParam(KP_MODE=4, CRYPT_MODE_CBC=1)`, `KP_PADDING=3`, `PKCS5_PADDING=1`, IV from a `LocalAlloc` buffer |
| `0x10005613` | `FUN_10005613` | `ImportRsaPublicKey` | `CryptStringToBinaryW(CRYPT_STRING_BASE64)`, `CryptDecodeObjectEx(X509_PUBLIC_KEY_INFO=8)`, `CryptImportPublicKeyInfo` |
| `0x100056D8` | `FUN_100056d8` | `RsaEncrypt` | `CryptEncrypt` over 0xF0 (240) bytes |
| `0x10005780` | `FUN_10005780` | `Base64Encode` | `CryptBinaryToStringW` with base64 |
| `0x100057E5` | `FUN_100057e5` | `BuildInstallationKey` | Allocates 0xF0 bytes; writes ID, `GetSystemDefaultLCID`, `GetTimeZoneInformation().Bias`, the 0x21-byte password and `NetWkstaGetInfo` domain/user; RSA-encrypts; prefixes `0x66`, the 4-byte ID, the ciphertext and a CRC32; base64-encodes |
| `0x10006085` | `FUN_10006085` | `DeriveFileKey` | MD5 over the 0x21-byte seed at +0xC, `CryptDeriveKey(CALG_AES_128=0x660E, flags=1)`, `SetAesCbc` |
| `0x10006246` | `FUN_10006246` | `HashPassword` | `CryptCreateHash(CALG_HMAC=0x8003)`, `CryptHashData(password, 0x21)`, `CryptGetHashParam` |
| `0x10006299` | `FUN_10006299` | `EncryptDriveThread` | Creates the event and AES provider, imports the RSA key, derives the file key, hashes the password, starts `0x100060F9`, calls `0x10005E9F`, destroys the hash and keys |
| `0x1000636B` | `FUN_1000636b` | `StartEncryption` | `GetLogicalDrives`, `GetDriveTypeW == 3`, allocates 0x50 bytes per fixed drive, copies the 32-byte password and RSA key, starts `0x10006299` |

The installer and the locker use the same 240-byte metadata layout and the same RSA-2048 public key. The installer prefixes the base64 blob with `0x66`; the locker uses `0x64`. The first four bytes of the block are the installation ID; the next fields are the LCID, the time-zone bias, the 0x21-byte password and the domain/user strings.

**Credential helper and named pipe.**

| Address | Ghidra name | Assigned name | Actions |
|---|---|---|---|
| `0x10007146` | `FUN_10007146` | `RunCredentialHelper` | Selects resource 1 or 2, writes it to `C:\Windows\<random>.tmp`, connects to the named pipe, starts the helper, waits for it and removes the file |
| `0x10006FFE` | `FUN_10006ffe` | `PipeServer` | `CreateNamedPipeW(PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE, 1)`, NULL DACL, `ConnectNamedPipe`, `PeekNamedPipe`, `ReadFile`, splits on `:`, calls `0x100069AE`, disconnects |
| `0x100069AE` | `FUN_100069ae` | `QueueCredential` | Copies host and credential strings and enqueues them through `0x10006E66` |
| `0x10006E66` | `FUN_10006e66` | `QueuePush` | Inserts into a critical-section-protected queue with `HeapAlloc`/`HeapReAlloc`; duplicate check at `0x10006DA4` |
| `0x10006F7C` | `FUN_10006f7c` | `IsWow64` | Resolves `IsWow64Process` dynamically to select the helper resource |

**Discovery and SMB.**

| Address | Ghidra name | Assigned name | Actions |
|---|---|---|---|
| `0x100077D1` | `FUN_100077d1` | `StartDiscovery` | Starts threads for `0x1000733C`, `0x1000742C` and `0x1000751B` |
| `0x1000733C` | `FUN_1000733c` | `DiscoverTcpTable` | `GetExtendedTcpTable`, enqueues remote addresses; filters `127.0.0.1`, `localhost`, `0.0.0.0` |
| `0x1000742C` | `FUN_1000742c` | `DiscoverArpTable` | `GetIpNetTable`, enqueues addresses |
| `0x1000751B` | `FUN_1000751b` | `DiscoverServers` | `NetServerEnum`, enqueues server names |
| `0x100075D8` | `FUN_100075d8` | `EnumShares` | `WNetOpenEnumW`, `WNetEnumResourceW` |
| `0x100076F2` | `FUN_100076f2` | `EnumSavedCredentials` | `CredEnumerateW(L"ERMSRV/", ...)`, enqueues credentials |
| `0x10008B2E` | `FUN_10008b2e` | `EnumAdapters` | `GetAdaptersInfo`, adds `255.255.255.255` |
| `0x10008D39` | `FUN_10008d39` | `EnumDhcpClients` | `DhcpEnumSubnets`, `DhcpGetSubnetInfo`, `DhcpEnumSubnetClients`, `GetComputerNameExW` |
| `0x10005337` | `FUN_10005337` | `SmbSpreadHost` | `connect` to 445, raw SMB2 header (`0xFE 'SMB'`), `NEGOTIATE` command `0x72`, dialect `NT LM 0.12`, then `0x10001CA3` |
| `0x10001CA3` | `FUN_10001ca3` | `SmbAuthenticate` | Parses the `NTLMSSP` challenge and builds the NTLMv2 response |
| `0x10001747` | `FUN_10001747` | `BuildNtlmV2` | `MD4(UTF-16LE(uppercase(password)))` with `0x100015A7(..., 0x8002)`, `HMAC-MD5` over the challenge, client challenge and timestamp |
| `0x1000516B` | `FUN_1000516b` | `CreateRemoteService` | Builds and starts a remote service through the SMB transaction path |
| `0x100046C7` | `FUN_100046c7` | `PipeTransactionSequence` | Heap grooming and SMB transaction sequence with allocation sizes `0x13`, `0x27`, `0x29`, `0x100`; reconnects up to 0x10 times with 2-second sleeps. The byte-level packet sequence was not reconstructed, so no CVE is asserted |
| `0x10009376` | `FUN_10009376` | `SpreadCurrentHost` | Converts host and module basename to ANSI and calls `0x10005337` |
| `0x10009534` | `FUN_10009534` | `SpreadViaWNet` | `WNetAddConnection2(\\<host>\admin$)`, copies the module, `CreateServiceW` with a 16-hex-character name from the file time, `StartServiceW` |
| `0x10009B63` | `FUN_10009b63` | `SpreadViaWmi` | `WNetAddConnection2W` to `\\<host>\admin$`; writes the current image as `\\<host>\admin$\<basename>`; runs `<SystemDirectory>\wbem\wmic.exe` with a command ending in `process call create "C:\Windows\System32\rundll32.exe" "C:\Windows\%s" #1`; `CreateProcessW` or `CreateProcessAsUserW` with a duplicated thread token; deletes the local copy. The `/node:` prefix is composed from stack format strings and was not recovered |
| `0x10009972` | `FUN_10009972` | `BuildWmiCommand` | Composes the `wmic` command text, including the `process call create` clause and the module base name |
| `0x10009F7A` / `0x1000A112` | `FUN_10009f7a` / `FUN_1000a112` | `SpreadHost` / `DispatchHost` | Per-host dispatch that selects the WMI path (`0x10009B63`) or the WNet service path (`0x10009534`) |
| `0x10009F27` / `0x1000A333` | `FUN_10009f27` / `FUN_1000a333` | `SpreadHostSmb` / `DispatchThread` | Host worker that calls `0x10006735` and `0x10009376`; the dispatch thread sleeps between hosts |
| `0x1000A016` / `0x1000A1A9` | `FUN_1000a016` / `FUN_1000a1a9` | `WorkerWithToken` / `StartWorkers` | Opens the thread token, duplicates it, enumerates shares and saved credentials, calls `0x10009534`; `0x1000A1A9` resolves `WaitForMultipleObjects` and starts workers with `CreateThread` |
| `0x10006735` / `0x10006628` | `FUN_10006735` / `FUN_10006628` | `BuildHostCommand` / `BuildShareString` | Compose host command strings under a critical section, with a `FUN_10006477()` minute wait |
| `0x100033A4`, `0x10003680`, `0x10003D0D`, `0x100040E3`, `0x100041E9` | `FUN_100033a4`, `FUN_10003680`, `FUN_10003d0d`, `FUN_100040e3`, `FUN_100041e9` | `Smb* builders` | SMB request construction and receive helpers used by `0x100046C7`; WS2_32 ordinals 9, 16 and 19, `memcpy`, `rand`, `Sleep`. Individual fields were not mapped |
| `0x1000944F` | `FUN_1000944f` | `BuildRundll32ServiceCommand` | Builds `C:\Windows\System32\rundll32.exe "C:\Windows\<name>,#2 <arg>"` |

The password list at `0x100134F0` contains 51 pointers (`0xCC / 4`), beginning with the empty string, `Administrator`, `administrator`, `Guest`, `guest`, `User`, `user`, `Admin`, `adminTest`, `test`, `root`, `123`, `1234`, `12345`, `123456`, `1234567`, `12345678`, `123456789`, `1234567890`, `Administrator123`, `administrator123`, `Guest123`, `guest123`, `User123`, `user123`, `Admin123`, `admin123Test123`, `test123`, `password`, `111111`, `55555`, `77777`, `777`, `qwe`, `qwe123`, `qwe321`, `qwer`, `qwert`, `qwerty`, `qwerty123`, `zxc`, `zxc123`, `zxc321`, `zxcv`, `uiop`, `123321`, `321`, `love`, `secret`, `sex`, `god`.

**Encryption and note.**

| Address | Ghidra name | Assigned name | Actions |
|---|---|---|---|
| `0x10005E9F` | `FUN_10005e9f` | `EncryptTree` | Recursive `FindFirstFileW`/`FindNextFileW`; skips `\Windows` and `\Program Files`, names without extensions, files not in the allowlist, files with the `encrypted` tail; depth 0x11; calls `0x10005D0A` |
| `0x100059B1` | `FUN_100059b1` | `ExtensionAllowlist` | String at `0x10011130`, matched with `StrStrIW`; covers `.3ds`, `.7z`, `.accdb`, `.ai`, `.asm`, `.asp`, `.aspx`, `.avhd`, `.back`, `.bak`, `.bmp`, `.brw`, `.c`, `.cab`, `.cc`, `.cer`, `.cfg`, `.conf`, `.cpp`, `.crt`, `.cs`, `.ctl`, `.cxx`, `.dbf`, `.der`, `.dib`, `.disk`, `.djvu`, `.doc`, `.docx`, `.dwg`, `.eml`, `.fdb`, `.gz`, `.h`, `.hdd`, `.hpp`, `.hxx`, `.iso`, `.java`, `.jfif`, `.jpe`, `.jpeg`, `.jpg`, `.js`, `.kdbx`, `.key`, `.mail`, `.mdb`, `.msg`, `.nrg`, `.odc`, `.odf`, `.odg`, `.odi`, `.odm`, `.odp`, `.ods`, `.odt`, `.ora`, `.ost`, `.ova`, `.ovf`, `.p12`, `.p7b`, `.p7c`, `.pdf`, `.pem`, `.pfx`, `.php`, `.pmf`, `.png`, `.ppt`, `.pptx`, `.ps1`, `.pst`, `.pvi`, `.py`, `.pyc`, `.pyw`, `.qcow`, `.qcow2`, `.rar`, `.rb`, `.rtf`, `.scm`, `.sln`, `.sql`, `.tar`, `.tib`, `.tif`, `.tiff`, `.vb`, `.vbox`, `.vbs`, `.vcb`, `.vdi`, `.vfd`, `.vhd`, `.vhdx`, `.vmc`, `.vmdk`, `.vmsd`, `.vmtm`, `.vmx`, `.vsdx`, `.vsv`, `.work`, `.xls`, `.xlsx`, `.xml`, `.xvd`, `.zip` |
| `0x10005D0A` | `FUN_10005d0a` | `EncryptFile` | `CreateFileW(GENERIC_READ|GENERIC_WRITE)`, `GetFileSizeEx`; files <= 16 MB are encrypted whole with `final=TRUE`, larger files only in the first 16 MB with `final=FALSE`; maps `data_length + 0x12 + 0x10`; `CryptEncrypt`; truncates the tail on failure |
| `0x10005A73` | `FUN_10005a73` | `HasEncryptedFooter` | Compares the last 9 UTF-16 characters with `encrypted` and checks the 4-byte value before the marker against the stored 16-byte MD5 |
| `0x10005BC4` | `FUN_10005bc4` | `WriteFooter` | Writes the MD5 at `footer+4`, the marker at `footer+4+0x10`, `FlushViewOfFile` |
| `0x100060F9` | `FUN_100060f9` | `WriteRansomNote` | `PathCombineW(<drive>:\", "Readme.txt")`, waits `FUN_10006477() * 60000`, builds the note with `0x100057E5` installation key, `CreateFileW(GENERIC_WRITE, CREATE_ALWAYS)`, `WriteFile`, `FlushFileBuffers` |
| `0x1000641A` | `FUN_1000641a` | `AnsiToWide` | `MultiByteToWideChar(CP_UTF8)`, heap allocation |
| `0x10006477` | `FUN_10006477` | `RemainingDelayMinutes` | `GetTickCount` difference divided by 60000, clamped to the configured delay |
| `0x1000652F` | `FUN_1000652f` | `ParseInstallerArgs` | `CommandLineToArgvW`, `StrToIntW` for the delay, `-h` help path, `-f` disables discovery, `host:credential` pairs are queued |

**Token theft, self-map and cleanup.**

| Address | Ghidra name | Assigned name | Actions |
|---|---|---|---|
| `0x100085FB` | `FUN_100085fb` | `StealTokens` | `OpenProcess(0x450)`, `OpenProcessToken`, `DuplicateTokenEx`, `GetTokenInformation(TokenSessionId)`, `SetTokenInformation`; up to 0x40 tokens |
| `0x1000796E` | `FUN_1000796e` | `RunAsToken` | `CreateThread`, `SetThreadToken`, `ResumeThread`, `WaitForSingleObject` |
| `0x1000A3B1` | `FUN_1000a3b1` | `ImpersonateToken` | `ImpersonateLoggedOnUser` |
| `0x10007D8D` | `FUN_10007d8d` | `HashProcessName` | Seed `0x87654321`; three passes over the UTF-16 low bytes; `b[(p+i)&3] = ((char ^ b) - 1) & 0xFF` |
| `0x1000841D` | `FUN_1000841d` | `TerminateIfSystem` | Opens the process and terminates it when the token is SYSTEM |
| `0x10008A23` | `FUN_10008a23` | `CleanupAndReboot` | Calls `0x1000808E`, deletes `drogon`, `InitiateSystemShutdownExW` or `ExitWindowsEx(EWX_FORCE|EWX_REBOOT)`, `ExitProcess(0)` |
| `0x1000808E` | `FUN_1000808e` | `ClearLogs` | `wevtutil cl Setup`, `System`, `Security`, `Application`; `fsutil usn deletejournal /D <drive>:` |
| `0x1000923F` | `FUN_1000923f` | `SelfMapAndReplace` | `VirtualAlloc`, copies the current image, patches from `DAT_10013984`, calls the copy at `0x10009154` |
| `0x10009154` | `FUN_10009154` | `ReplaceImage` | `FreeLibrary(original)`, overwrites and deletes the original file, sets the module base to the copy, re-runs `0x100079D7` with `-1`, `ExitProcess(0)` |

### 64-bit credential helper (`C:\Windows\4788.tmp`, SHA-256 `301b905e…`)

The helper is a PE32+ console executable with image base `0x140000000`, entry `0x14000453C`, CRT startup `0x1400043C4` and `main` `0x14000245C`. It was selected on the 64-bit guest; the 32-bit helper is documented below.

| Address | Ghidra name | Assigned name | Callers | Actions |
|---|---|---|---|---|
| `0x14000245C` | `main` | `HelperMain` | `0x1400043C4` | Opens the pipe from `argv[1]`, calls `RtlGetNtVersionNumbers`, raises `SeDebugPrivilege` (`0x14`), selects the version table and calls `0x1400036D8`; cleanup; closes the pipe |
| `0x140002348` | `FUN_140002348` | `PipeClient` | `0x14000245C` | `HeapAlloc` security descriptor, `InitializeSecurityDescriptor`, `SetSecurityDescriptorDacl(NULL)`, up to three `CreateFileW(pipe, 0xC0000000, OPEN_EXISTING)` attempts, `WaitNamedPipeW(3000)` on `ERROR_PIPE_BUSY`, `Sleep(3000)` on other errors |
| `0x1400036D8` | `FUN_1400036D8` | `ExtractCredentials` | `0x14000245C` | Calls `0x14000326C`; selects a record-size table by NT build (3000, 5000, 7000, 8000, 0x24B7); calls `0x140003AE8` for each entry |
| `0x14000326C` | `FUN_14000326C` | `FindLsass` | `0x1400036D8` | `NtQuerySystemInformation(5)` with a growing buffer, compares image names with `lsasrv.dll` using `RtlEqualUnicodeString(..., TRUE)`, stores the PID; calls `0x140001000` for process or dump mode |
| `0x140001000` | `FUN_140001000` | `MapOrReadSource` | `0x14000326C` | Mode 1 reads process memory; mode 2 opens a dump file, validates MZ/PE, reads version fields and builds a read abstraction |
| `0x14000196C` | `FUN_14000196C` | `WalkModuleList` | `0x14000326C` | Enumerates loaded modules and calls `0x140003600` for each |
| `0x140003600` | `FUN_140003600` | `ModuleCallback` | `0x14000196C` | Compares module names with `lsasrv.dll` and `wdigest.dll`, stores base and size in `DAT_14000F040` and `DAT_14000EF00` |
| `0x140003DA8` | `FUN_140003DA8` | `FindListOffsets` | `0x14000326C` | Locates eight LSASS list offsets; on builds >= 0xECE also produces `DAT_1400106B0` |
| `0x140002518` | `FUN_140002518` | `RegisterLsaNotification` | table path | `LoadLibraryW(L"lsasrv")`, `LsaIRegisterNotification`, `LsaICancelNotification`, module enumeration with `0x1400020F0` |
| `0x140002427` | `FUN_140002427` | `LegacyCredentialList` | table | 0x1C/0x16/0x24/0x1E offset variants, status `0xC0000225`, magic `0x55555552` and `0x4D53534B`; calls `0x140002556` |
| `0x140002997` | `FUN_140002997` | `ModernCredentialList` | table | Walks the 0x3C-byte-stride table at `0x14000BE88` and calls `0x140003074` |
| `0x140003074` | `FUN_140003074` | `ParseCredentialRecord` | `0x140002997` | Selects record sizes by build; decrypts with the 3DES provider |
| `0x140002A34` | `FUN_140002A34` | `LoadBcrypt` | table | `LoadLibraryW(L"bcrypt")`, resolves `BCryptOpenAlgorithmProvider`, `BCryptSetProperty`, `BCryptGetProperty`, `BCryptGenerateSymmetricKey`, `BCryptEncrypt`, `BCryptDecrypt`, `BCryptDestroyKey`, `BCryptCloseAlgorithmProvider` |
| `0x140002CE8` | `FUN_140002CE8` | `Init3Des` | table | Opens `L"3DES"`, sets `ChainingModeCBC`, queries `ObjectLength`, allocates the key object, opens a second provider and sets `ChainingModeCFB` |
| `0x140002F10` | `FUN_140002F10` | `DecryptRecord` | parsers | Record decryption |
| `0x140003B74` | `FUN_140003B74` | `WriteOutput` | `0x140003FF0` | `wsprintfW`, `WriteFile`; writes the extracted strings to the pipe |
| `0x140003FF0` | `FUN_140003FF0` | `HelperOrchestrator` | caller table | Drives the output path |

Runtime: 64 paging reads from `C:\Windows\System32\lsasrv.dll` at offsets 300,032–1,655,808, lengths up to 45,056, between 07:04:24.569721 and 07:04:24.601702. `bcrypt.dll` and `bcryptprimitives.dll` load at 07:04:24.556. No `CreateFileW` for `lsasrv.dll` was recorded; the reads are paging I/O. No pipe, `OpenProcess` or `NtReadVirtualMemory` record appears in the PML.

### 32-bit credential helper (`53,624` bytes, SHA-256 `2f8c…`)

The 32-bit helper was not executed in the capture. Its `main` is `0x4020A4`, pipe client `0x401FD9`, core extraction `0x40338C` -> `0x402FA7`, LSASS access `0x402C5B`, legacy list `0x402427`, modern list `0x402997`, record parser `0x402AC8`, BCrypt loader `0x4025AC`, 3DES init `0x402798`, output `0x4033AB`, cleanup `0x4023F2`/`0x402772`. It follows the same pipe, LSASS and wdigest flow as the 64-bit helper with 32-bit structure sizes. The exact build-specific offset tables at `0x40BEA0`–`0x40BFC0` were not mapped to LSASS field names.

### Boot locker (`C:\Windows\dispci.exe`, SHA-256 `8ebc…`)

The locker is a PE32 console executable with CRT startup at `0x4065F4` and `main` at `0x405660`. It is unsigned. The version resource names it `Microsoft Display Class Installer`, FileVersion `1.1.846.118`, OriginalFilename `dispci.exe`, ProductName `GrayWorm`, LegalCopyright `http://diskcryptor.net/`.

| Address | Ghidra name | Assigned name | Actions |
|---|---|---|---|
| `0x405660` | `main` | `LockerMain` | Checks for `cscc.dat` and opens `\\.\dcrypt`; deletes `rhaegal`; parses `-id`; if present, starts the driver path, watchdog and password/encryption; if absent, runs the unlock/decrypt and password-#2 paths; always creates `DECRYPT.lnk` |
| `0x4052D0` | `FUN_004052d0` | `DriverBootstrap` | `GetFileAttributesW("C:\\Windows\\cscc.dat")`; opens `\\.\dcrypt` twice; enumerates volumes; installs hooks; returns 1 only if the device opens |
| `0x4047E0` | `FUN_004047e0` | `EnumVolumes` | `FindFirstVolumeW`/`FindNextVolumeW`, fills 0x640-byte entries at `0x41A9C0`, stores DOS device paths |
| `0x4042A0` | `FUN_00402a0` | `InstallInputHooks` | Allocates 0x2000 bytes, IOCTL `0x220060`, `VirtualLock`, `SetWindowsHookExW(WH_KEYBOARD=7)`, `SetWindowsHookExW(WH_MOUSE=2)`, `CryptGenRandom(0x200)`, window/clipboard/cursor state, IOCTL `0x220020` |
| `0x405370` | `FUN_00405370` | `SetVolumePassword` | `VirtualAlloc(0x104)`, IOCTL `0x220060`, password generation, RSA metadata, base64, boot-sector restore, volume selection, IOCTL `0x220028`, IOCTL `0x220034`, context free |
| `0x4012A0` | `FUN_004012a0` | `GeneratePassword` | `CryptAcquireContextW(PROV_RSA_FULL)`, `CryptGenRandom(0x21)`, modulo 0x3E over `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz`, 32 characters + NUL |
| `0x4015A0` | `FUN_004015a0` | `BuildVolumeKey` | Imports the RSA public key at `0x414ED8`, calls `0x401320` for the 240-byte block, `0x401160` RSA-encrypts, prefixes `0x64`, ID, ciphertext and CRC32, base64-encodes |
| `0x401320` | `FUN_00401320` | `BuildMetadata` | 0xF0 block: ID, `GetSystemDefaultLCID`, `GetTimeZoneInformation().Bias`, 0x21-byte password, `NetWkstaGetInfo` domain/user |
| `0x401160` | `FUN_00401160` | `RsaEncrypt` | `CryptEncrypt` final=TRUE over 240 bytes |
| `0x402020` | `FUN_00402020` | `DeviceIoControlWrapper` | Reuses the TLS `\\.\dcrypt` handle or opens a new one; returns `0x591` on failure |
| `0x402340` | `FUN_00402340` | `SetPasswordIoctl` | 0x298-byte request, volume path at +0x208, IOCTL `0x220028`, status at +0x28E |
| `0x402470` | `FUN_00402470` | `VerifyPasswordIoctl` | Same layout, IOCTL `0x22002C` |
| `0x404C90` | `FUN_00404c90` | `StartVolumeOperation` | IOCTL `0x22003C`, loop IOCTL `0x220034`, `WaitForSingleObject`, states 0/3 continue, 0x20 done, IOCTL `0x220008` |
| `0x404E00` | `FUN_00404e00` | `DecryptProgress` | IOCTL `0x22003C`, loop IOCTL `0x220038`, prints `Disk decryption progress...` and `%-.3f %%` |
| `0x403540` | `FUN_00403540` | `RestoreBootSector` | Reads the boot volume, gets geometry, scans the first 0x35A bytes for `0x1434A669`/`0x7269DA46`, copies 0x200 bytes from +0x116 to sector 0, writes back |
| `0x405510` | `FUN_00405510` | `UnlockVolumes` | Iterates volume flags; decrypts when bit 2 or bit 1 with password #1 via IOCTL `0x22002C` |
| `0x404550` | `FUN_00404550` | `DecryptFiles` | Prints the anti-virus notice, reads `Readme.txt`, prompts `Enter password#2: `, starts per-drive decryption threads |
| `0x401F30` | `FUN_00401f30` | `StartFileDecryption` | Allocates 0x50 bytes per fixed drive, copies the 0x21-byte password and RSA key, starts `0x401E40` |
| `0x401E40` | `FUN_00401e40` | `DecryptDriveThread` | `PROV_RSA_AES`, imports RSA, derives AES-128 via HMAC-MD5, hashes the password, calls `0x401B80` |
| `0x401B80` | `FUN_00401b80` | `DecryptTree` | Recursive `FindFirstFileW`/`FindNextFileW` to depth 0x11; skips `.`/`..`, reparse points, names without extensions and files not in the allowlist; calls `0x4019F0` |
| `0x4019F0` | `FUN_004019f0` | `DecryptFile` | Opens `GENERIC_READ|GENERIC_WRITE`, `GetFileSizeEx`, subtracts 0x12 + 16, maps up to 0x1000000 bytes, `CryptDecrypt`, `FlushViewOfFile`, prints `OK`, unmaps and truncates the footer |
| `0x405910` | `FUN_00405910` | `CreateViserionTask` | Adds 180 seconds to local time and creates `schtasks /Create /SC ONCE /TN viserion_%u /RU SYSTEM /TR "<system32>\shutdown.exe /r /t 0 /f" /ST %02d:%02d:00` |
| `0x405A50` | `FUN_00405a50` | `ViserionWatchdog` | Creates the task, deletes it by name, waits up to 30 seconds on the global event, repeats until signalled, deletes the task |
| `0x405B90` | `FUN_00405b90` | `StartWatchdog` | Deletes `drogon`, starts `0x405A50` |
| `0x405BF0` | `FUN_00405bf0` | `RebootHost` | Runs `<SystemDirectory>\shutdown.exe /r /t 0 /f` through `cmd.exe /c` |
| `0x405150` | `FUN_00405150` | `CreateDecryptShortcut` | COM `CLSID_ShellLink`, target current module, name `DECRYPT`, path `%PUBLIC%\Desktop\DECRYPT.lnk` or `%ALLUSERSPROFILE%\Desktop\DECRYPT.lnk`, saves, sleeps 5 s |

The locker's `-id` path is the one prepared by the observed `rhaegal` task. It did not run, so the password prompt, driver IOCTLs, boot-sector restore and volume encryption are code-derived. The `viserion` task was not created in the capture.

### Kernel driver (`C:\Windows\cscc.dat`, SHA-256 `0b2f…`)

The driver is a PE32+ native x64 image with base `0x10000`, entry `0x130B0` and 2014-07-09 05:33:45 UTC timestamp. It imports `FLTMGR.SYS` and identifies itself as DiskCryptor driver 1.1.846.118 (`dcrypt.sys`).

| Address | Ghidra name | Assigned name | Actions |
|---|---|---|---|
| `0x130B0` | `DriverEntry` | `DriverEntry` | `PsGetVersion`; if major > 5, opens `\Device\dcrypt` and calls `0x13660` (duplicate path); otherwise counts processors, reads service `config\Flags`, probes features, maps the BIOS date word, sets 28 `MajorFunction` entries to `0x12C60`, sets `FastIoDispatch+8`, allocates the `DCs_` block, initializes the mutex, creates the device and registers reinitialization |
| `0x13660` | `FUN_00013660` | `DuplicateInstance` | Reads crash-dump size, queries IOCTL `0x220000` for version 0x34E, sends IOCTL `0x22007F` to install four callbacks, allocates contiguous dump memory and an MDL |
| `0x12ED0` | `FUN_00012ed0` | `ReadConfig` | Opens the service key and `config`, queries `Flags`, stores at `DAT_00041088` |
| `0x12FF0` | `FUN_00012ff0` | `CreateDevice` | `IoCreateDevice(type 0x22, \Device\dcrypt)`, `IoCreateSymbolicLink(\DosDevices\dcrypt)` |
| `0x12C60` | `FUN_00012c60` | `Dispatch` | Attached filter table at `PTR_0003C3E0`; primary CREATE requires `SeTokenIsAdmin`, CLOSE calls `0x159A0`, DEVICE_CONTROL calls `0x175B0`, all other major functions return `0xC0000010` |
| `0x12E00` | `FUN_00012e00` | `FilterReinitialize` | `FltRegisterFilter(0x3C370)`, `FltStartFiltering`; optionally starts `0x12DC0` (0.5 s delay) and wipes contexts |
| `0x175B0` | `FUN_000175b0` | `DeviceControl` | Validates 0x298-byte input/output for most commands; dispatches the IOCTL table below |
| `0x172C0` | `FUN_000172c0` | `SubDispatch` | Common handler for the sub-commands listed in the IOCTL table |
| `0x15810` | `FUN_00015810` | `QueueVolumeJob` | Checks the mount flag, allocates a 0x48-byte item tagged `DC_P`, inserts into the list at +0x13D, signals the event at +0x142 |
| `0x159A0` | `FUN_000159a0` | `StopVolumeJobs` | Walks the volume list and stops queued jobs on close |
| `0x19290` | `FUN_00019290` | `AllocContext` | Allocates a 0x110-byte header tagged `DCs_` for a PID |
| `0x19400` | `FUN_00019400` | `FreeContext` | Unlinks, zeroes and frees a context |
| `0x1B180` | `FUN_0001b180` | `WipeContexts` | Walks and wipes the context list |

IOCTL contract: `0x220000` returns version 0x34E; `0x220008` wipes the context list; `0x220020` appends entropy to the password buffer; `0x220028` sets a password; `0x22002C` verifies a password; `0x220034` queues encryption; `0x220038` queues decryption; `0x22003C` queries progress; `0x220054` calls `KeBugCheck(10)`; `0x220060` allocates a per-process context; `0x220064` frees it; `0x22007F` returns or installs the four crash-dump callbacks. The full table is documented in the per-binary analysis.

The driver reads `config\Flags` from its service key. The observed `cscc` service key has no `config` subkey, so the default `Flags=0` would be used. No driver load or `\\.\dcrypt` open occurred in the capture.

### 32-bit driver variant (`de04.dump.00021870_00015df0.dump.exe`, SHA-256 `682adc…`)

The x86 driver is a PE32 native image with base `0x10000`, entry `0x12920` and timestamp 2014-07-09 05:33:36 UTC, nine seconds earlier than the x64 build. `DriverEntry` is 591 bytes; dispatch `0x125E0`; IOCTL handler `0x15FF0`; sub-dispatcher `0x15B50`; duplicate path `0x12D40`; device `0x12880`; reinitialization `0x12700`. It uses `ExfInterlockedInsertTailList`, a 0x28-byte queue item, a 0x108-byte context header, 8-byte `0x220060` input and 4-byte `0x220064` input. The string set and DiskCryptor version are identical. It was not written by the installer in the 64-bit capture; only `cscc.dat` was observed.

## Detection

### File

- Alert on a 32-bit console executable that reads its own overlay, contains the zlib 1.2.8 strings, writes `C:\Windows\infpub.dat` and starts `rundll32.exe` with `,#1`.
- Alert on `C:\Windows\cscc.dat` with PE timestamp 2014-07-09, DiskCryptor version 1.1.846.118, `\Device\dcrypt` and the `$dcsys$` strings.
- Alert on `C:\Windows\dispci.exe` with `Microsoft Display Class Installer`, ProductName `GrayWorm`, the RSA public key at `0x414ED8` and the `viserion_%u` format string.
- Alert on a `.tmp` file under `C:\Windows` with the 64-bit helper size 62,328 bytes and the `\\.\pipe\{GUID}` argument.
- Monitor for files that grow by 0x22 bytes and end with the UTF-16 marker `encrypted`.

### Registry

- Monitor creation of a kernel service named `cscc` with `Start=0`, `Group=Filter`, `ImagePath=cscc.dat` and `DependOnService=FltMgr`.
- Monitor prepending of `cscc` to `LowerFilters`, `UpperFilters` or `DumpFilters` under the storage and CD-ROM class keys.
- Monitor `TaskCache` entries for `rhaegal` and `drogon` and the `Boot` index for the `rhaegal` GUID.

### Process

- Monitor `rundll32.exe` loading a `.dat` file from `C:\Windows` with the command line `...,#1 15`.
- Monitor `schtasks.exe` creating an ONSTART task whose action is `cmd.exe /C Start "" "C:\Windows\dispci.exe" -id <decimal>`.
- Monitor `cmd.exe /c schtasks /Create /SC once ... shutdown.exe /r /t 0 /f`.
- Monitor a 64-bit process started from `C:\Windows\4788.tmp` with a `\\.\pipe\{GUID}` argument and paging reads of `lsasrv.dll`.
- Monitor `wbem\wmic.exe` with `process call create` and a `rundll32.exe "C:\Windows\<name>" #1` clause; the code path exists but no `wmic.exe` process was recorded in the capture.

### Network

- Monitor SMB and NetBIOS connection attempts to an entire local /24 at four-second intervals with no successful session.
- Monitor `ADMIN$` writes of `infpub.dat` and `cscc.dat` and `STATUS_ACCESS_DENIED` responses.
- Monitor DNS for `caforssztxqzf2nm.onion`; no query was observed in this capture.

### YARA

The following rules were compiled and tested against the case files. The first matches only `BadRabbit.exe`; the second matches `infpub.dat` and `dispci.exe`; the third matches `cscc.dat` and the x86 driver. The test set also included `/bin/ls`, which matched none.

```
rule BadRabbit_Dropper_Infpub
{
    meta:
        description = "BadRabbit dropper: writes infpub.dat and relaunches through rundll32"
    strings:
        $a = "C:\\Windows\\infpub.dat" ascii wide
        $b = "%ws C:\\Windows\\%ws,#1 %ws" ascii wide
        $c = "\\rundll32.exe" ascii wide
    condition:
        all of them and filesize < 1048576
}

rule BadRabbit_Installer_Strings
{
    meta:
        description = "BadRabbit installer: task names, ransom site and note"
    strings:
        $a = "rhaegal" ascii wide
        $b = "drogon" ascii wide
        $c = "caforssztxqzf2nm.onion" ascii wide
        $d = "Readme.txt" ascii wide
        $e = "Windows Client Side Caching DDriver" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of them and filesize < 2097152
}

rule DiskCryptor_BadRabbit_Driver
{
    meta:
        description = "DiskCryptor-derived driver matching the BadRabbit service payload"
    strings:
        $a = "1.1.846.118" ascii wide
        $b = "DiskCryptor driver" ascii wide
        $c = "\\Device\\dcrypt" ascii wide
        $d = "$dcsys$" ascii wide
        $e = "$DC_TRIM_" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of them and filesize < 1048576
}
```

## MITRE ATT&CK

These are analyst mappings from the code and runtime evidence; no sandbox ATT&CK matrix was supplied.

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1204.002 User Execution: Malicious File | `BadRabbit.exe` started from `C:\binaries\` at 07:04:21.483 |
| Execution | T1218.011 System Binary Proxy Execution: Rundll32 | `C:\Windows\system32\rundll32.exe C:\Windows\infpub.dat,#1 15` at 07:04:21.840 |
| Persistence | T1543.003 Create or Modify System Process: Windows Service | `cscc` kernel service with `Start=0`, `Group=Filter`, `DependOnService=FltMgr` at 07:04:24.228 |
| Persistence | T1053.005 Scheduled Task/Job: Scheduled Task | `rhaegal` ONSTART task and `drogon` one-shot task at 07:04:24.212 and 07:04:24.302 |
| Persistence | T1547.014 Boot or Logon Autostart Execution: Active Setup | The `cscc` boot-start driver and the `rhaegal` boot task provide boot-time execution; no Active Setup key was written, so this mapping is limited to the boot-start mechanism |
| Privilege Escalation | T1134 Access Token Manipulation | `0x100085FB` duplicates tokens; `0x1000796E` and `0x1000A3B1` apply them |
| Defense Evasion | T1070.001 Indicator Removal: Clear Windows Event Logs | `0x1000808E` builds `wevtutil cl Setup/System/Security/Application` and `fsutil usn deletejournal` |
| Defense Evasion | T1027 Obfuscated Files or Information | zlib overlay, resource extraction, XOR of the first resource byte, self-map patch |
| Defense Evasion | T1036 Masquerading | `.dat` DLL hosted by `rundll32.exe`; `Microsoft Display Class Installer` and `Windows Client Side Caching DDriver` names |
| Credential Access | T1003.001 OS Credential Dumping: LSASS Memory | Helper `4788.tmp` reads `lsasrv.dll` pages; code parses wdigest records and decrypts with 3DES |
| Discovery | T1018 Remote System Discovery | `0x100077D1` TCP table, ARP table and `NetServerEnum` |
| Discovery | T1135 Network Share Discovery | `0x100075D8` `WNetOpenEnumW`/`WNetEnumResourceW` |
| Lateral Movement | T1021.002 Remote Services: SMB/Windows Admin Shares | `0x10005337` and `0x10009534`; `ADMIN$` opens returned `0xC0000022` in the capture |
| Lateral Movement | T1047 Windows Management Instrumentation | `0x10009B63` maps `ADMIN$` and runs `wmic.exe ... process call create "C:\Windows\System32\rundll32.exe" "C:\Windows\%s" #1`; code only, no `wmic.exe` process or successful connection was recorded |
| Impact | T1486 Data Encrypted for Impact | 625 files rewritten from 07:04:25.269 to 07:04:30.239 |
| Impact | T1490 Inhibit System Recovery | The code restores or replaces the boot sector and uses a boot-start volume encryption driver; the boot path was not observed |
| Impact | T1529 System Shutdown/Reboot | `drogon` task runs `shutdown.exe /r /t 0 /f`; `viserion` watchdog does the same |

Deliberately not tagged: T1071 Application Layer Protocol (no C2 protocol observed), T1041 Exfiltration Over C2 Channel (no exfiltration observed), T1566 Phishing (the delivery vector is not in the evidence), and T1055 Process Injection (the self-map path is not process injection into another process and was not observed).

## Confidence and limits

**Observed.** The dropper wrote `infpub.dat` and started `rundll32.exe`; the installer wrote `cscc.dat`, `dispci.exe` and `4788.tmp`, created the `cscc` service, the three filter values and both tasks; 625 files were encrypted between 07:04:25.269 and 07:04:30.239; the helper read `lsasrv.dll` pages and exited 0; the installer attempted SMB and NetBIOS connections to the local /24 and its `ADMIN$` writes returned access denied; the packet capture contains 56 post-execution SYNs, zero SYN-ACKs and zero established TCP conversations.

**From the code only.** The boot locker's password generation, RSA metadata, volume IOCTLs, boot-sector restore, `viserion` watchdog and `DECRYPT.lnk` creation; the driver's IOCTL contract, crash-dump path, minifilter registration and context handling; the helper's wdigest record parsing and 3DES decryption; the `cdfs` branch; the token theft and self-map paths; the SMB transaction sequence.

**Inferred.** `cscc` loads at the next boot because `Start=0`; the note would be written at about 07:19:25 because the delay is 15 minutes; the `.onion` address is the payment site named in the note; the boot-sector copy at +0x116 is a restore of a saved loader sector.

**Not established.** Whether any credential was extracted or used; whether the SMB exploit worked against a vulnerable host; whether the WMI path was used and its exact `/node:` argument; whether the boot-time volume encryption completed; the identity of the seven unresolved process-name hashes; the individual fields of the SMB request builders; the signer of the embedded PKCS#7 blob.

The Procmon capture ends at 07:17:48.031; the packet capture ends at 07:14:04.339. The boot task, `dispci.exe`, the driver load, the `viserion` task and the ransom note are outside both windows. Two dump files were incomplete: `BR_00027b82_c006.dump.sys` is truncated at 103,453 of 173,568 required bytes, and `BR_000554dd_00011d52.dump.exe` is a complete PE followed by 29,925 appended bytes and differs from `dispci.exe` at about 0x6148. Neither was used for the behavioural claims above.

## References

- Microsoft, "Malware naming," Microsoft Defender documentation: `https://learn.microsoft.com/en-us/defender-endpoint/malware-naming`
- MITRE ATT&CK: `https://attack.mitre.org/`
- DiskCryptor project: `http://diskcryptor.net/`
- Zlib 1.2.8: `https://zlib.net/`
