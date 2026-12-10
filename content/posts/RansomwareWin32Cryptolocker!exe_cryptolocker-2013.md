---
title: "Ransom:Win32/Cryptolocker!exe(cryptolocker-2013)"
description: "A 346,112-byte native PE32 (Intel 386, GUI subsystem) executable written in C++, linker version 11.0, without a .NET header. The header timestamp is 2013-09-07 14:57:57 UTC and can be altered. The names it uses for itself in its window title and registry entries read CryptoLocker. It carries no version information or signature, and the evidence used here does not establish a relation to other builds."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-12-03
---

*Analysis date: 2026-12-03. Static analysis of one binary, with records from a local VM run, two Triage sandbox runs and three packet captures. The sample was not executed or emulated during this analysis.*

## Summary

The sample is a 32-bit Windows executable. In the recorded runs it copied itself into the Roaming application-data folder under a GUID-shaped name, started that copy and exited. The copy deleted the original file, started a second instance of itself, wrote an autostart value named `CryptoLocker`, and sent an encrypted HTTP POST to `184.164.136.134` followed by the same POST to a sequence of generated domain names.

**No file encryption occurred in the recorded runs: the code starts encrypting only after a server has supplied a public key, and no reply that the code accepts appears in the captures.** The later stages are therefore described from the code: per-file AES-256 keys wrapped with the server-supplied RSA public key, 71 file-name patterns on fixed and network drives, a payment window, a countdown, decryption after the server returns the private key, and self-removal. The evidence does not show how the sample reached a host, what a working server sends, or what encrypted files look like on disk.

| | |
|---|---|
| Sample | `CryptoLocker_2013.exe`, 346,112 bytes, PE32 i386 GUI, native C++ |
| SHA-256 | `d765e722e295969c0a5c2d90f549db8b89ab617900bf4698db41c7cdad993bb9` |
| Detection-style name | `Ransom:Win32/Cryptolocker!exe`, converted from the case label of the evidence set. No Microsoft detection for this file was verified. |
| Header timestamp | 2013-09-07 14:57:57 UTC (can be altered) |
| Environment | Local Windows 10 VM with a simulated internet; Triage `win10v2004-20260911-en` and `win11-20260911-en` |
| Evidence | The binary; Procmon log; Regshot comparison; process listing; ProcDOT, Autoruns and Process Explorer screenshots; FLOSS output; extracted resources; Triage sample `261104-rv9djsxt3j`; three packet captures |

## Concepts used in this sample

- **Crypto-ransomware.** Software that encrypts files and offers decryption in exchange for payment.
- **Hybrid encryption.** Each file is encrypted with its own symmetric key (AES), and that key is encrypted with a public key (RSA). Only the holder of the private key can recover the file keys.
- **Domain generation algorithm (DGA).** Code that computes many host names from the date, so that the server address is not limited to values stored in the file.
- **Run key.** A registry location whose values name programs that Windows starts when the user logs on.
- **Relaunch guard.** A second process whose only task is to start the program again if it ends.
- **Mutex.** A named operating-system object, used here to limit the number of instances and to serialise access to stored settings.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">Execution overview</div><div class="fig-sub">Dashed outline and the label "code only": stage not observed in the runtime evidence</div></div><div class="fig-draw">
<svg viewBox="0 0 640 534" role="img" aria-label="Eight stages of execution; stages 5 to 8 are from code only" style="width:100%;height:auto;font:13px sans-serif"><rect x="70" y="6" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="26" fill="var(--ink)" font-weight="600">1. Copy to %APPDATA%\{GUID}.exe and start it</text><text x="86" y="44" fill="var(--ink-3)">launched file exits</text><path d="M320 54 V68 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="72" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="92" fill="var(--ink)" font-weight="600">2. Copy deletes the original, starts a guard</text><text x="86" y="110" fill="var(--ink-3)">/r path, then /w handle</text><path d="M320 120 V134 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="138" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="158" fill="var(--ink)" font-weight="600">3. Run value CryptoLocker</text><text x="86" y="176" fill="var(--ink-3)">checked every 100 ms</text><path d="M320 186 V200 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="204" width="500" height="48" rx="6" fill="none" stroke="var(--accent)" stroke-width="1.6"/><text x="86" y="224" fill="var(--ink)" font-weight="600">4. Key request</text><text x="86" y="242" fill="var(--ink-3)">184.164.136.134, then generated domains</text><path d="M320 252 V266 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="270" width="500" height="48" rx="6" fill="none" stroke="var(--ink-3)" stroke-width="1.6" stroke-dasharray="7 5"/><text x="86" y="290" fill="var(--ink)" font-weight="600">5. Server key pair stored</text><text x="86" y="308" fill="var(--ink-3)">no accepted reply in any run</text><text x="556" y="290" fill="var(--ink-3)" text-anchor="end">code only</text><path d="M320 318 V332 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="336" width="500" height="48" rx="6" fill="none" stroke="var(--ink-3)" stroke-width="1.6" stroke-dasharray="7 5"/><text x="86" y="356" fill="var(--ink)" font-weight="600">6. Drive scan and encryption</text><text x="86" y="374" fill="var(--ink-3)">AES-256 per file, RSA-wrapped key</text><text x="556" y="356" fill="var(--ink-3)" text-anchor="end">code only</text><path d="M320 384 V398 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="402" width="500" height="48" rx="6" fill="none" stroke="var(--ink-3)" stroke-width="1.6" stroke-dasharray="7 5"/><text x="86" y="422" fill="var(--ink)" font-weight="600">7. Window, countdown, payment</text><text x="86" y="440" fill="var(--ink-3)">status request every 15 minutes</text><text x="556" y="422" fill="var(--ink-3)" text-anchor="end">code only</text><path d="M320 450 V464 m-5 -6 l5 6 l5 -6" fill="none" stroke="var(--line)" stroke-width="1.6"/><rect x="70" y="468" width="500" height="48" rx="6" fill="none" stroke="var(--ink-3)" stroke-width="1.6" stroke-dasharray="7 5"/><text x="86" y="488" fill="var(--ink)" font-weight="600">8. Decryption and removal</text><text x="86" y="506" fill="var(--ink-3)">batch file, registry deletion</text><text x="556" y="488" fill="var(--ink-3)" text-anchor="end">code only</text></svg>
</div></figure>

## Indicators of compromise

### Files

The status of a row describes the file's origin. Rows marked "code only" were not observed on disk. No exfiltration bundle was observed.

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\Users\w10analysis\AppData\Roaming\{C2E5B1A1-242F-0302-1816-45513D3C0E0D}.exe` | Dropped | Not hashed in the evidence; written by `CopyFileExW` from the sample | Installed copy, local VM run |
| `C:\Users\Admin\AppData\Roaming\{34184A33-0407-212E-3320-09040709E2C2}.exe` | Dropped | SHA-256 `d765e722e295969c0a5c2d90f549db8b89ab617900bf4698db41c7cdad993bb9` | Installed copy, both Triage runs |
| `%TEMP%\` + three letters A to Z + hexadecimal number + `.bat` (constructed in code) | Dropped | Content depends on paths | Self-delete script; code only |
| Original file path + `.tmp.tmp` (constructed in code) | Dropped | Varies | Temporary output of encryption and decryption; code only |
| User files matching the patterns listed under [File selection](#file-selection), on fixed and network drives | Modified | Varies | Encrypted in place, name unchanged; code only |
| `C:\Users\w10analysis\Desktop\CryptLocker_2013.exe` | Pre-existing | SHA-256 of the analysed file as above; the on-disk file of the run was not hashed | File launched in the local run; deleted by the installed copy |
| `C:\Users\Admin\AppData\Local\Temp\{71257279-042b-371d-a1d3-fbf8d2fadffa}.exe` | Pre-existing | SHA-256 `d765e722e295969c0a5c2d90f549db8b89ab617900bf4698db41c7cdad993bb9` | File launched in the Triage runs; deleted by the installed copy |
| Program named by `%ComSpec%` | Pre-existing | Not recorded | Ships with Windows; runs the self-delete script; code only |

Other hashes of the sample: MD5 `04fb36199787f2e3e2135611a38321eb`, SHA-1 `65559245709fe98052eb284577f1fd61c01ad20d`.

### Registry

| Key | Value | Purpose |
|---|---|---|
| `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\CryptoLocker` | `"C:\Users\w10analysis\AppData\Roaming\{C2E5B1A1-242F-0302-1816-45513D3C0E0D}.exe"` | The single autostart value. Observed, local run (Regshot) |
| `\REGISTRY\USER\S-1-5-21-2091445952-3649787497-104050984-1000\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\CryptoLocker` | `"C:\\Users\\Admin\\AppData\\Roaming\\{34184A33-0407-212E-3320-09040709E2C2}.exe"` (as printed by the sandbox) | Same value, Triage `behavioral1` |
| `\REGISTRY\USER\S-1-5-21-1826067017-2692080558-3687773357-1000\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\CryptoLocker` | Same string | Same value, Triage `behavioral2` |
| `HKCU\Software\CryptoLocker\VersionInfo` | `REG_BINARY`, `0x16c` bytes, XOR-obfuscated | Stored settings and state; code only |
| `HKCU\Software\CryptoLocker\PublicKey` | `REG_BINARY` | Public key received from the server; code only |
| `HKCU\Software\CryptoLocker\PrivateKey` | `REG_BINARY` | Private key received after activation; code only |
| `HKCU\Software\CryptoLocker\Files\<path with \ replaced by ?>` | `REG_DWORD` | List of encrypted files; code only |
| `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Hostname` | Read | Recorded by Triage for the installed copy |
| `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Domain` | Read | Recorded by Triage for the installed copy |
| `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\NLS\Language` | Opened | Recorded by Triage for the launched file and the installed copy |

The Regshot comparison (07:37:49 to 07:44:54 on 2026-11-08, host `DESKTOP-EMBRA04`) lists 332 changes. The string `CryptoLocker` occurs once in the second snapshot, in the Run value, so `HKCU\Software\CryptoLocker` did not exist when that snapshot was taken. Three further entries name the launched file and are written by Windows when a program is started, not by the sample code:

- `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store\C:\Users\w10analysis\Desktop\CryptLocker_2013.exe`
- `HKU\S-1-5-21-3777368691-943496736-2945925315-1001\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache\C:\Users\w10analysis\Desktop\CryptLocker_2013.exe.FriendlyAppName` = `"CryptLocker_2013.exe"`
- The same `MuiCache` value under `HKU\S-1-5-21-3777368691-943496736-2945925315-1001_Classes`

The remaining changes concern Windows services, certificate stores, Defender, Explorer window state and the monitoring tools.

### Mutexes

Not recorded in the evidence used for this post: none of the runtime sources lists mutex handles. The names below are computed from the code for the two profile paths in the evidence. The same transform yields the observed installed file names, which verifies the computation.

| Name | Host profile | Use |
|---|---|---|
| `Local\{3F38EC07-242F-0302-1816-45513D3C0E0D}` | `w10analysis` | Instance mutex of the launched file |
| `Local\{3F38EC06-242F-0302-1816-45513D3C0E0D}` | `w10analysis` | Instance mutex of the installed copy |
| `Global\{CDBDDBA9-242F-0302-1816-45513D3C0E0D}` | `w10analysis` | Lock for the registry data |
| `Local\{34184A33-0407-212E-3320-090407093F3F}` | `Admin` | Instance mutex, both launched file and installed copy |
| `Global\{34184A33-0407-212E-3320-09040709BACD}` | `Admin` | Lock for the registry data |

### Command lines

Local VM run (Procmon, UTC times on 2026-11-08):

```text
07:39:51.037  PID 7836  "C:\Users\w10analysis\Desktop\CryptLocker_2013.exe" 
07:39:51.421  PID 1120  "C:\Users\w10analysis\AppData\Roaming\{C2E5B1A1-242F-0302-1816-45513D3C0E0D}.exe" "/rC:\Users\w10analysis\Desktop\CryptLocker_2013.exe"
07:39:51.511  PID 5792  "C:\Users\w10analysis\AppData\Roaming\{C2E5B1A1-242F-0302-1816-45513D3C0E0D}.exe" /w00000218
```

Triage runs:

```text
"C:\Users\Admin\AppData\Local\Temp\{71257279-042b-371d-a1d3-fbf8d2fadffa}.exe"
"C:\Users\Admin\AppData\Roaming\{34184A33-0407-212E-3320-09040709E2C2}.exe" "/rC:\Users\Admin\AppData\Local\Temp\{71257279-042b-371d-a1d3-fbf8d2fadffa}.exe"
"C:\Users\Admin\AppData\Roaming\{34184A33-0407-212E-3320-09040709E2C2}.exe" /w00000220      (behavioral1)
"C:\Users\Admin\AppData\Roaming\{34184A33-0407-212E-3320-09040709E2C2}.exe" /w00000240      (behavioral2)
C:\Users\Admin\AppData\Roaming\{34184A33-0407-212E-3320-09040709E2C2}.exe                   (further process entry)
```

From the code only:

```text
%ComSpec% /C "<temporary batch file>"
```

### Network

| Indicator | Role |
|---|---|
| `184.164.136.134`, TCP 80 | Server address stored in the file; first destination in all three captures |
| `POST /home/ HTTP/1.1`, `Connection: Close`, 192-byte body | First request (encrypted key request) |
| Host names of 12 to 15 letters `a` to `y` under `.com`, `.net`, `.biz`, `.ru`, `.org`, `.co.uk`, `.info` | Generated from the UTC date |
| `etocejkwcnuu.info`, `srlyhlirsixv.com`, `gpmudtxfgwqh.net`, `bgsyqekfsbup.biz`, `cstnwmxkgfmj.ru`, `dcqrpoxnwkqc.org`, `eorgvwlskoiv.co.uk` | First generated names of the local capture (date 2026-11-08) |
| `njoanqxnkxkhrpu.ru` | First generated name of the `win10` Triage capture (date 2026-11-04) |
| `mrikxpahcakll.co.uk` | First generated name of the `win11` Triage capture (date 2026-11-04) |

The `User-Agent` header is the string returned by Windows (`ObtainUserAgentString`) and differs between hosts; on its own it is not an indicator. `192.168.122.10` is the simulated internet host of the local VM and is not an indicator. Requests to Microsoft, Intel and DigiCert hosts in the captures, and `c.pki.goog` in one sandbox run, are not produced by the code described here.

### Packet correlation

| Frames | Endpoint | Bytes | Step |
|---|---|---|---|
| Local `128` to `134` | `192.168.122.205:49856` to `184.164.136.134:80` | POST body 192 (frame `132`) | Key request. No HTTP response |
| Local `196` | `184.164.136.134` to host | TCP RST | Connection ends 19.5 s after the request |
| Local `273` to `286` | DNS, then `192.168.122.10:80` (`etocejkwcnuu.info`) | Request 192, response 258 | First generated name; the simulated internet returns `200` with its default HTML page |
| Local `273` to `9854` | Generated names via `192.168.122.10` | 192 per request | 227 POSTs, last request at frame `9851` |
| `win10` `188` to `194`, `223` | `10.127.0.164:49925` to `184.164.136.134:80` | Body 192 (frame `192`) | Key request, no response; RST after 5 s |
| `win10` `336` to `3823` | DNS | | 753 distinct generated names; no HTTP request to them |
| `win11` `6` to `12`, `13` | `10.127.0.114:49939` to `184.164.136.134:80` | Body 192 (frame `10`) | Key request, no response; RST after 5 s |
| `win11` `14` to `3592` | DNS | | 801 distinct generated names; no HTTP request to them |

In the local capture the TCP options of the packets from `184.164.136.134` differ from those of the simulated internet host. Which device answered for that address is not established.

### Cross-run consistency

| Item | Local run | Triage runs | Reason in the code |
|---|---|---|---|
| Installed name | `{C2E5B1A1-…}.exe` | `{34184A33-…}.exe` in both | Derived from the Roaming path, which differs by user name |
| `/w` value | `00000218` | `00000220`, `00000240` | Inherited handle value |
| First server | `184.164.136.134` | Same | Stored in the file |
| DGA date | 2026-11-08 | 2026-11-04 | UTC date of the run |
| DGA start index | 139 | 717 and 243 | Random start; consecutive indices afterwards |
| POST body | 228 requests, all byte-identical | One request each, different between runs | Encrypted once when queued, with a new AES key |
| Server reply accepted | None | None | |

### Other indicators

- Window class `MainWindow`; window title `CryptoLocker`; message box `I'll be back!` with caption `Attention!` (code only).
- Request form: `version=1&id=<n>` followed by parameters; group value `0709`; language value `en-US`.
- Embedded RSA-1024 public key blob (`0x94` bytes at `0x00411da0`), SHA-256 `928f745c2e454532838478fb56a68221bcd500cfd3269a6fe2edf24a8f98a2aa`.
- Encrypted file layout: 20-byte SHA-1, then the RSA block, then AES-256 ciphertext (code only).
- Ransom-page text stored in `RCDATA` 103 (verbatim excerpt; the window itself was not observed):

```text
Your important files encryption produced on this computer: photos, videos, documents, etc.
Encryption was produced using a unique public key RSA-2048 generated for this computer.
Any attempt to remove or damage this software will lead to the immediate destruction of the private key by server.
```

## Execution flow

Times are from the local Procmon log (UTC, 2026-11-08).

### 1. Launch

- Functions: `0x00401e00`, `0x00401d60`, `0x004013e0`, `0x00401990`.
- Basis: process start observed at 07:39:51.037. How the file arrived on the host is not part of the evidence.
- Network activity in this window: none recorded for the process.

The entry point sets the error mode, builds the application object, parses the command line, creates the shutdown event and the lock mutex, and compares its own folder with the Roaming application-data folder. They differ at first launch, so the install path is taken.

### 2. Self-copy and start of the copy

- Functions: `0x0040e900`, `0x0040e990`.
- Basis: observed. Procmon shows the open of the absent destination, the 346,112-byte file creation, the write, the process creation at 07:39:51.421 and the exit of the launched process with status 0 at 07:39:51.462.
- Network activity in this window: none recorded.

The name `{GUID}.exe` is computed from the Roaming path. Any existing file of that name is removed, the sample is copied with `CopyFileExW`, the copy is set hidden and system, and it is started with `/r<original path>`.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Installed copy</div><div class="fig-sub">ProcDOT, local VM</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2013/procdot-dropped-copy.png" alt="ProcDOT file node for the GUID-named executable in C:\Users\w10analysis\AppData\Roaming" width="749" height="139"></div></figure>

### 3. Deletion of the original

- Functions: `0x004010c0`, `0x004013e0`, `0x00401000`.
- Basis: observed. PID 1120 opens the original for attribute write and delete and sets its disposition to delete at 07:39:51.509. Triage records the same behaviour.
- Network activity in this window: none recorded.

### 4. Relaunch guard

- Functions: `0x00401990`, `0x004100e0`.
- Basis: observed. PID 1120 creates PID 5792 with `/w00000218` at 07:39:51.511.
- Network activity in this window: none recorded; PID 5792 has no network events in the log.

The installed copy starts the main window object, the network thread and then this thread. The child inherits the shutdown event, finds the instance mutex already held and waits. If the child's main thread ends while the event is not signalled, the parent starts another; if the parent ends without signalling the event, the child acquires the abandoned mutex (`0x00410260` accepts both `WAIT_OBJECT_0` and `WAIT_ABANDONED_0`) and continues as the main instance.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Two instances</div><div class="fig-sub">Process Explorer, local VM</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2013/procexp-tree.png" alt="Process Explorer tree: the GUID-named process 1120 with child 5792 of the same name" width="676" height="44"></div></figure>

### 5. Autostart value

- Functions: `0x004021f0`, `0x00409010`.
- Basis: value observed (Regshot, Triage, Autoruns, ProcDOT). The saved Procmon log contains no registry events, so the time of the write is not recorded. A write and flush of `C:\Users\w10analysis\ntuser.dat.LOG1` by PID 1120 at 07:39:51.512 to .526 is consistent with the `RegFlushKey` call of this thread (inferred).
- Network activity in this window: none recorded.

The thread checks the value every 100 ms while the process runs and rewrites it if it is removed or changed.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Run value</div><div class="fig-sub">Autoruns, local VM</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2013/autoruns-run-key.png" alt="Autoruns entry CryptoLocker under HKCU SOFTWARE Microsoft Windows CurrentVersion Run" width="706" height="72"></div></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Run value in the process graph</div><div class="fig-sub">ProcDOT, local VM</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2013/procdot-run-key.png" alt="ProcDOT node HKCU SOFTWARE Microsoft Windows CurrentVersion Run CryptoLocker marked as autostart" width="684" height="159"></div></figure>

### 6. State selection and key request

- Functions: `0x004033b0`, `0x004028d0`, `0x00402b20`, `0x00407c00`, `0x00407730`, `0x0040f280`.
- Basis: one encrypted request observed; its content is read from the code, since the AES key is not available.
- Network activity in this window: yes (steps 6 and 7 share the traffic).

With no stored keys the state is 1. The worker queues command 1 (`name=<computer name>`, `group=0709`, `lid=en-US`), encrypted with a new AES-128 key that is itself encrypted with the embedded RSA-1024 key, and waits for the reply.

### 7. Server search

- Functions: `0x004079e0`, `0x00407470`, `0x0040ef50`, `0x0040ef80`, `0x0040fdd0`.
- Basis: observed in all three captures.
- Network activity in this window: yes.

The network thread first waits 5 s with an empty queue and then 1 s before the stored address. The first connection is at 07:39:57.676, 6.3 s after process start. After the reset at 07:40:17.216, three empty address slots and the first generated name each add a 1 s wait; the first generated name is requested about 5 s later. Successive names follow at a median interval of 1.05 to 1.11 s. Every observed generated name equals the output of the re-implemented algorithm for the run date, with consecutive indices.

The local simulated internet answered 227 of the POSTs with status 200 and a 258-byte HTML page. The code accepts a reply only if it decrypts with the request's AES key, so the search continued (the continuation is observed; the decryption failure is read from the code). In the Triage runs the generated names did not resolve.

### 8. Key reply

- Functions: `0x0040f2e0`, `0x0040f3d0`.
- Basis: code only.
- Network activity in this window: not established.

An accepted reply carries a PEM public key and a Bitcoin address. Both are stored, the host is saved, and the worker moves to state 2.

### 9. File discovery and encryption

- Functions: `0x00402380`, `0x00403070`, `0x00402ea0`, `0x00405570`, `0x00402ca0`, `0x00402e20`, `0x00402680`, `0x00404420`, `0x00404040`, `0x00403d70`, `0x00403eb0`.
- Basis: code only.
- Network activity in this window: not established. The encryption functions make no network calls.

State 2 scans fixed and network drives at reduced thread priority without showing a window, resuming after the last completed drive letter. The window appears only after a full pass has completed and at least 10 files are listed (state 3). With fewer than 10 listed files the passes repeat.

### 10. Ransom window, payment and status requests

- Functions: `0x0040b670`, `0x0040a070`, `0x0040a760`, `0x0040cfd0`, `0x0040fce0`, `0x0040ff70`, `0x0040f6b0`, `0x0040f790`.
- Basis: code only.
- Network activity in this window: not established. The code sends command 2 or 4 every 15 minutes and command 3 on payment submission.

The countdown starts from the creation time of the settings record plus 72 hours unless the server has set another deadline. Methods offered are MoneyPak (300 USD), Ukash (amounts per currency, 300 USD or EUR among them), cashU (300 USD) and Bitcoin (2 BTC).

### 11. Decryption and removal

- Functions: `0x00402480`, `0x004018a0`, `0x00401610`, `0x0040ebc0`, `0x0040e720`.
- Basis: code only.
- Network activity in this window: not established.

When the server returns the private key, listed files are decrypted, drives are scanned again, and after the final prompt the registry key and Run value are deleted and a batch file removes the executable and itself. A server reply of `-1` triggers the same removal without decryption.

### Sandbox tags and heuristics reviewed

| Tag or heuristic | Attributed to | Assessment |
|---|---|---|
| Family `cryptolocker`, `ransomware`, score 10/10 | Sample | Consistent with the code. Encryption itself did not occur in these runs |
| Deletes itself (`defense_evasion`) | Installed copy | Confirmed: it deletes the launched file (steps 2 and 3) |
| Executes dropped EXE | Launched file | Confirmed |
| Adds Run key (`persistence`) | Installed copy | Confirmed |
| Reads TCP/IP host name and domain (`discovery`) | Installed copy | The code obtains the computer name with `GetComputerNameW` for command 1 and has no direct read of these keys. Which component read them is not established |
| System Language Discovery | Launched file and installed copy | The code selects a text table by UI language and sends `lid=`. Only an `en-US` table exists, and no exit or branch that excludes a language was found |
| Suspicious use of `WriteProcessMemory` | Parent processes at child creation | The file does not import `WriteProcessMemory`; the entries coincide with `CreateProcessW`. No injection code was found |
| Unsigned PE | Sample | Confirmed: no certificate table |
| "Packed (96%)" entropy heuristic (Detect It Easy) | Sample | The code is not packed. `.text` entropy is 6.343 and imports are complete. The high value comes from the resource section (7.966), mainly the 201,945-byte PNG in `RCDATA` 101 |
| URLs to `wikipedia.org`, `moneypak.com`, `ukash.com`, `cashu.com`, `bitcoin.org` | Strings | Hyperlinks inside the window texts; not server addresses |
| `RSA-2048` in the window text | Strings | The code derives sizes from the key the server sends; no server key was observed, so the length is not verified |
| Certificate-store registry values containing the simulated internet HTML | Windows certificate update | Lab artifact: Windows downloads answered by the simulated internet |

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Entropy heuristic</div><div class="fig-sub">Detect It Easy; the high-entropy range is resource data</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2013/die-entropy.png" alt="Detect It Easy entropy view showing 7.71 and a packed estimate, with the plateau in the resource area of the file" width="1501" height="623"></div></figure>

## Reverse engineering notes

### Binary, method and limits

| Item | Value |
|---|---|
| File | 346,112 bytes; PE32 i386; GUI subsystem; image base `0x00400000`; entry RVA `0x1e00` |
| Header | Timestamp 2013-09-07 14:57:57 UTC; linker 11.0; OS version 5.1; characteristics `0x0102`; DLL characteristics `0x8140`; checksum field 0 (computed `0x0005ee97`) |
| Absent | Overlay, TLS directory, exports, debug directory, version information, certificate |
| Sections (virtual address, virtual size, raw size, raw offset, entropy) | `.text` `0x1000`, `0xfa90`, `0xfc00`, `0x400`, 6.343; `.rdata` `0x11000`, `0x45e8`, `0x4600`, `0x10000`, 4.872; `.data` `0x16000`, `0xf24`, `0x200`, `0x14600`, 2.096; `.rsrc` `0x17000`, `0x3df78`, `0x3e000`, `0x14800`, 7.966; `.reloc` `0x55000`, `0x1f3c`, `0x2000`, `0x52800`, 4.893 |
| Imports (DLLs) | `msvcrt`, `KERNEL32`, `USER32`, `ADVAPI32`, `SHELL32`, `UxTheme`, `GDI32`, `COMCTL32` (ordinals 413, 410), `SHLWAPI`, `MSIMG32`, `WINHTTP`, `gdiplus`, `ole32`, `CRYPT32` |
| Tools | Ghidra 12.1.2 headless (decompiler and disassembly), pefile, FLOSS output, TShark 4.6.3, procmon-parser, YARA 4.5.0, and Python re-implementations of the name derivation and DGA |

All 322 functions that Ghidra identifies, including those reached only through virtual tables, are listed below. Functions that carry behaviour are described individually. Drawing, dialog and runtime-helper functions are summarised in tables from their API calls and callers; their argument handling was not traced in detail. The byte ranges that Ghidra did not assign to instructions (at `0x00403a51`, `0x00405a29`, `0x00406a10`, `0x004070ce`, `0x0040724c`, `0x0040b51d`, `0x0040b9f8`, `0x0040f3b6`) are jump tables with alignment bytes. Server-side behaviour cannot be derived from the file.

### Packing, obfuscation and anti-analysis

No packer, loader stage or string encryption is present; unpacking was not required. The forms of obfuscation found are the XOR of the stored settings record, and the derivation of the install and mutex names from the profile path. No import or code for debugger detection, virtual-machine detection or sandbox delays was found. No code that deletes volume shadow copies, stops services or spreads to other hosts was found.

### Cryptography

**File encryption** (code only):

1. Provider `Microsoft Enhanced RSA and AES Cryptographic Provider`, type 24 (`0x18`), flags `0xF0000040`; the name with ` (Prototype)` appended is the fallback.
2. A new AES-256 key (`CALG_AES_256`, `0x6610`) per file.
3. The key is exported as a `PLAINTEXTKEYBLOB` (`0x2c` bytes) and that whole blob is encrypted with the server's RSA public key by `CryptEncrypt`.
4. Data is encrypted in `0x4000`-byte chunks with a 16-byte zero IV and the provider's default mode (CBC); the last chunk is final (padded).

| Offset | Length (2048-bit key) | Content |
|---|---|---|
| `0x000` | 20 | SHA-1 over four zero bytes followed by the RSA block |
| `0x014` | 256 | RSA-encrypted `PLAINTEXTKEYBLOB` |
| `0x114` | rest | AES-256-CBC ciphertext of the file |

A file is treated as already encrypted when the digest matches. The sizes follow the modulus length of the received key (header = modulus bytes + 20). Output is written to `<path>.tmp.tmp`; the original is then overwritten twice with a counter pattern derived from `GetTickCount`, and the temporary file is moved over it. File times and attributes are restored and the name is unchanged.

**Request encryption** (observed as opaque data): the form string is encrypted with a new AES-128 key (`0x660e`, CBC, zero IV); the 16 raw key bytes are encrypted with the embedded RSA-1024 key; the body is the AES ciphertext followed by the 128-byte RSA block. The observed 192-byte body is 64 + 128. Replies are decrypted with the same AES key and must end in a NUL byte.

Embedded `PUBLICKEYBLOB`: header `06 02 00 00 00 a4 00 00`, magic `RSA1`, 1024 bits, exponent 65537. Modulus (big-endian):

```text
d049de86c6ea154ef6e4c18133cfd692240f931d958730dab2b9e30a5c9f1fb52117fb55a5eddbbf3220ad73a44b134a
0379f1d7df07fd0714904262481a71ba9f21a23dfd362230164356a67d54991ddd26892d3dfbfe6890c77671137a6239
deb29ddf6abaabb84a3e99a3777661ec4cd4cf57f975091d86ea0ec1e88eb871
```

**Bot identifier** (`bid`): the stored public key's modulus is byte-reversed to big-endian and hashed with SHA-1; the 40 lowercase hexadecimal characters are the identifier.

### Configuration and state

`HKCU\Software\CryptoLocker\VersionInfo` is `0x16c` bytes; every 32-bit word is XORed with `0x819c33ae`.

| Offset | Type | Content |
|---|---|---|
| `+0x00` | DWORD | Size, `0x16c` |
| `+0x04` | DWORD | Creation time, Unix seconds |
| `+0x08` | DWORD | Deadline; creation + `0x3f480` (72 h) if not set by the server |
| `+0x0c` | char | Last completed drive letter; `Z` after a full pass |
| `+0x0d` | char[50] | Last server host that answered |
| `+0x3f` | char[35] | Bitcoin address |
| `+0x62` | wchar[20] | Payment method |
| `+0x8a` | wchar[70] | Payment code |
| `+0x116` | wchar[20] | Amount |
| `+0x13e` | char[41] | Payment identifier |

Decoder for an exported value:

```python
import struct
def decode_versioninfo(raw):
    n = len(raw) // 4
    return struct.pack(f"<{n}I", *(w ^ 0x819c33ae for w in struct.unpack(f"<{n}I", raw[:n * 4])))
```

Worker states selected from these values (`0x004028d0`):

| State | Condition, tested in this order | Action |
|---|---|---|
| 0 | State lock not obtained | Wait 10 s |
| 6 | `PrivateKey` present and importable | Decrypt, then remove |
| 1 | No usable `PublicKey` | Request key pair |
| 5 | Payment identifier of 40 characters | Poll activation |
| 4 | Payment code present | Submit payment |
| 2 | Drive letter below `Z`, or fewer than 10 listed files | Encrypt without a window |
| 3 | Otherwise | Show window, continue encrypting |

### Network protocol

HTTP/1.1 `POST` to port 80, path `/home/`, no proxy (`WinHttpOpen` access type 1), up to five queued requests per connection, status 200 required, reply limited to `0x19000` bytes.

| `id` | Parameters after `version=1&id=<n>` | Reply fields (NUL-separated) | Effect |
|---|---|---|---|
| 1 | `name`, `group=0709`, `lid` | field 3: PEM public key; field 4: Bitcoin address | Store both |
| 2 | `bid` | field 2: integer | New deadline |
| 3 | `bid`, `method`, `code`, `amount` | field 2: 40-character identifier | Store identifier |
| 4 | `bid`, `pid` | field 2: integer; field 3: PEM private key or deadline | Positive with valid key: decrypt. Negative: clear payment data and set deadline. Zero: wait |

A first field consisting only of `0` characters causes the reply to be ignored. A first field of `-1` causes removal.

### Domain generation

The index is taken modulo 1000; the start index comes from an MT19937 generator seeded from the performance counter, and indices then increase by one. The date is UTC.

```python
# static re-implementation of FUN_0040fdd0 / FUN_0040ef80
import datetime
M=0xffffffff
TLD=['com','net','biz','ru','org','co.uk','info']
def dga(date,idx):
    n=idx%1000
    s1=((date.day<<16)^date.day)&M
    if s1<=1:
        t=(date.day<<24)&M; s1=t if t>1 else (~t)&M
    s2=((date.month<<16)^date.month)&M
    if s2<=7:
        s2=(date.month<<24)&M
        if s2<=7: s2=(~s2)&M
    y=date.year+n
    s3=((y<<16)^y)&M
    if s3<=15:
        t=(y<<24)&M; s3=(~t)&M
        if t>15: s3=t
    cnt=(((((((((((s2*4&M)^s2)>>6)^s1)>>8)^(s3*8&M)^s3)>>5)^s1)>>6)&3))+12
    out=''
    for i in range(cnt):
        a=(s1<<12)&M
        s1=(a^((a^(s1>>6))&0x1fff)^(s1>>19))&M
        s2=((((s2&0xfffffff8)<<4)&M)^((((s2*4)&M)^s2)>>25))&M
        s3=((((s3&0xfffffff0)<<17)&M)^((((s3*8)&M)^s3)>>11))&M
        out+=chr((s3^s2^s1)%25+97)
    return out+'.'+TLD[n%7]
def table(date): return {dga(date,i):i for i in range(1000)}
```

Validation: the local capture contains 227 distinct generated names (date 2026-11-08, indices from 139), the `win10` capture 753 (2026-11-04, from 717) and the `win11` capture 801 (2026-11-04, from 243). All match, and the names in the Triage domain lists match apart from `c.pki.goog`.

### Names derived from the profile path

```python
import struct, uuid
def derived_guid(roaming_appdata, seed):
    b, s = bytearray(16), struct.pack("<I", seed)
    for i, c in enumerate(roaming_appdata):
        b[i % 16] ^= (~ord(c) & 0xff) ^ s[i % 4]
    return "{%s}" % str(uuid.UUID(bytes_le=bytes(b))).upper()
# install name  seed 0x7c416e09          -> %APPDATA%\{GUID}.exe
# Local mutex   seed 0x819c33ae + n      -> n = 1 before installation, 0 afterwards
# Global mutex  seed 0x73190401
```

For `C:\Users\Admin\AppData\Roaming` and `C:\Users\w10analysis\AppData\Roaming` the install seed gives exactly the observed names. A seed byte at a position covered an even number of times cancels out. For the 30-character `Admin` path this makes the two `Local\` names identical; the installed copy ran normally, which is consistent with the first process having exited before the second one created the mutex (inferred).

### File selection

Drives: letters from `GetLogicalDrives` with type fixed or remote, not read-only, with at least 10 MiB (`0xA00000`) free. Sizes encrypted: `0x80` to `0x6400000` bytes. Excluded folders: `%TEMP%`, `%ProgramW6432%`, and the known folders that `0x00405880` maps from the indices stored at `0x00416000`: Local AppData (1), LocalLow (2), Internet cache (3), Templates (7), common Templates (8), Program Files (9) and Windows (13).

The 71 patterns, in table order:

```text
*.odt *.ods *.odp *.odm *.odc *.odb *.doc *.docx *.docm *.wps *.xls
*.xlsx *.xlsm *.xlsb *.xlk *.ppt *.pptx *.pptm *.mdb *.accdb *.pst
*.dwg *.dxf *.dxg *.wpd *.rtf *.wb2 *.mdf *.dbf *.psd *.pdd *.eps *.ai
*.indd *.cdr ????????.jpg ????????.jpe img_*.jpg *.dng *.3fr *.arw
*.srf *.sr2 *.bay *.crw *.cr2 *.dcr *.kdc *.erf *.mef *.mrw *.nef
*.nrw *.orf *.raf *.raw *.rwl *.rw2 *.r3d *.ptx *.pef *.srw *.x3f
*.der *.cer *.crt *.pem *.pfx *.p12 *.p7b *.p7c
```

### Embedded resources

| Resource | Bytes | Content |
|---|---|---|
| `RCDATA` 101 | 201,945 | PNG, 800 x 600, window background; SHA-256 `a6c3f26b8e0d4be9a5cc80df8e7a7d378be22c78b8d7060ec5d291f343091e48` |
| `RCDATA` 102 | 792 | PNG, 210 x 49, button image; SHA-256 `da625dac0527ae05ff4308dfa0d0262848cf5c603b284e0b9eb3dbe89fc7d4c9` |
| `RCDATA` 103 | 1,499 | RTF, main page; SHA-256 `4cde16621c959b385e982761cca4e7792a1331d74dfcea64de3c683ca7a148a0` |
| `RCDATA` 2000 | 20,488 | PNG, MoneyPak logo; SHA-256 `4bcc7116e6f9c59706fa0b057141a808a04c7800544fb8b3052eac8a7e609771` |
| `RCDATA` 2002 | 10,418 | PNG, Ukash logo; SHA-256 `973e41937dc8fe5b9119705f66f821a57ffd7ca736afd215d7ca1b9bc655fbe4` |
| `RCDATA` 2003 | 2,305 | PNG, cashU logo; SHA-256 `dccc303fd11f4361efb2926503ec828b42726adb3f7fa230f4b654ca459509e9` |
| `RCDATA` 2004 | 4,162 | PNG, Bitcoin logo; SHA-256 `0d17d46d872cfb966719dca8c0540de5f9aa7da8b5bc9bbb2a9b7c4623bf32c4` |
| `RCDATA` 2010 | 1,229 | RTF, MoneyPak text; SHA-256 `9509ff35c80f58c64dec0b56d8174cd7f54fb22138b3dea92978a7537f890854` |
| `RCDATA` 2012 | 1,248 | RTF, Ukash text; SHA-256 `3edfb302a39ba5adde5c760c20da99edff807f8bf4da49b110fb79c503f48060` |
| `RCDATA` 2013 | 786 | RTF, cashU text; SHA-256 `5c8f47c72cb55a828a6e0a2f7d182b9f75b2459d4fb7fca16bff2cd30fbaa681` |
| `RCDATA` 2014 | 1,038 | RTF, Bitcoin text; SHA-256 `95fad350144baffa348ea392ea867cb28fa5bbee145c2088b5f0eb4889b25d9b` |

Dialogs 101 to 105, icons and an `asInvoker` manifest are also present.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Window background</div><div class="fig-sub">RCDATA 101, extracted statically; not a screenshot of a running sample</div></div><div class="fig-draw"><img src="/shared/img/RansomwareWin32Cryptolocker!exe_cryptolocker-2013/rcdata-101-background.png" alt="Red background image with a blue and white shield and an empty white panel" width="800" height="600"></div></figure>

### YARA-relevant features

- UTF-16 strings `Software\CryptoLocker`, `VersionInfo`, `PublicKey`, `.tmp.tmp`, `0709`, `/home/`, `184.164.136.134`, `/w%p`, `"/r%s"`.
- The embedded RSA-1024 blob (file offset `0x10da0`).
- Constants `0x7c416e09`, `0x73190401` and `0x819c33ae`.

### Facts relevant to response

- Encrypted files keep their names; the list of them is the `Files` registry key. Removal of `HKCU\Software\CryptoLocker` removes that list.
- The file key can be recovered only with the RSA private key, which the code receives from the server and does not generate.
- The launched file marks the copy hidden and system, so default Explorer settings do not list it.
- Ending only one of the two processes leads to a restart or a takeover (step 4). The Run value is rewritten while a main instance is alive.

### CryptoLocker_2013.exe, Stage 1: Entry and initialisation

#### entry: `0x00401e00`

Ghidra name `entry`, 15 bytes.

PE entry point (RVA 0x1e00). Calls FUN_00401d60 and passes its return value to ExitProcess. No C runtime start-up code, TLS callback or static-constructor table precedes it.

- Callers: loader (entry point)
- Callees: ExitProcess, AppRun (0x00401d60)

#### DeleteThread: `0x00401000`

Ghidra name `FUN_00401000`, 124 bytes.

Thread body for one /r path. Loop: SetFileAttributesW(path, 0x80) and DeleteFileW; exits on success, on error 2 or 3 (file or path not found) or when the shutdown event is signalled; otherwise waits 100 ms and retries.

- Callers: none direct; address held at 0x0040011c, 0x004001f4, 0x00411548 (indirect call)
- Callees: DeleteFileW, SetFileAttributesW, WaitForSingleObject, GetLastError, HeapFree

#### ParseCommandLine: `0x004010c0`

Ghidra name `FUN_004010c0`, 306 bytes.

CommandLineToArgvW, then for each argument beginning with '/': "/r&lt;path&gt;" appends the path to the delete list; "/n" clears bit 0 of +0x484; "/w&lt;hex&gt;" converts the value (FUN_00402150), calls GetHandleInformation and accepts it as the shutdown event only when (flags &amp; 3) == 1 (inheritable, not protected from close), setting +0x254. LocalFree on the argument vector.

- Callers: App_Init (0x004013e0)
- Callees: ParseHexHandle (0x00402150), LocalFree, Str_DupW (0x00408ae0), GetHandleInformation, CommandLineToArgvW, HeapFree

#### MessageLoop: `0x00401200`

Ghidra name `FUN_00401200`, 175 bytes.

MsgWaitForMultipleObjects on the shutdown event and the input queue; PeekMessageW, IsDialogMessageW, TranslateMessage, DispatchMessageW; PostQuitMessage and exit when the event is signalled or WM_QUIT is received.

- Callers: SelectRoleAndRun (0x00401990)
- Callees: PostQuitMessage, IsDialogMessageW, PeekMessageW, TranslateMessage, MsgWaitForMultipleObjects, DispatchMessageW

#### App_Construct: `0x004012b0`

Ghidra name `FUN_004012b0`, 302 bytes.

Stores the object pointer in DAT_004160e0, initialises the thread list (+0x10) and critical sections, records the UI thread id (+0x498), calls CoInitializeEx(0, 6) (+0x4) and GdiplusStartup (+0x8). Flag byte +0x484 starts with bit 0 set (pass /r to the installed copy).

- Callers: AppRun (0x00401d60)
- Callees: InitializeCriticalSection, CoInitializeEx, GdiplusStartup, GetCurrentThreadId

#### App_Init: `0x004013e0`

Ghidra name `FUN_004013e0`, 549 bytes.

(1) Selects the UI language (FUN_0040ec60). (2) Parses the command line (FUN_004010c0). (3) Creates the shutdown event (+0x258) as an inheritable, manual-reset event (CreateEventW), unless /w supplied an inherited handle. (4) LoadLibraryW("Msftedit.dll"). (5) GetModuleFileNameW for the own path (+0x44); Roaming AppData through FUN_00405880(index 0, CSIDL 0x1a) (+0x25c). (6) GetComputerNameW (+0x464). (7) InitCommonControlsEx with ICC flags 0x4021. (8) Creates the Global state mutex (FUN_004102a0). (9) For each /r path, starts a deletion thread (vtable 0x411548) through FUN_00409540.

- Callers: AppRun (0x00401d60)
- Callees: EnterCriticalSection, GetKnownFolder (0x00405880), Heap_Free (0x0040c8d0), Thread_Start (0x00409540), ParseCommandLine (0x004010c0), HeapAlloc, SelectLanguage (0x0040ec60), PtrArray_Dtor (0x00401e10), GetProcessHeap, GetComputerNameW, InitCommonControlsEx, CreateEventW, CreateStateMutex (0x004102a0), GetModuleFileNameW, LeaveCriticalSection, Obj_FreePathHolder (0x00401080), LoadLibraryW

#### SelectRoleAndRun: `0x00401990`

Ghidra name `FUN_00401990`, 970 bytes.

(1) needInstall = FUN_0040e900 (own directory differs from Roaming AppData). (2) Builds the Local mutex name: "Local\\" + StringFromGUID2 of a 16-byte buffer that starts as zero and for each UTF-16 unit i of the AppData path is XORed at i mod 16 with (NOT low byte) XOR seed[i mod 4]; seed = 0x819c33ae + needInstall. (3) CreateMutexW(initially owned); failure returns 0x1f6. (4) If the mutex already exists (error 0xb7): without /w, or when needInstall, returns 0x20a; otherwise waits for the mutex or the shutdown event (FUN_00410260, failure 0x202). (5) Else, if needInstall: install (FUN_0040e990) and return 0, or 0x217 on failure. (6) Installed instance: thread priority 15; main window (FUN_0040b5a0, failure 0x222); network object of 0x78 bytes and its thread (0x22e); relaunch-guard thread (vtable 0x411558, failure ignored); file worker of 0xd8 bytes (0x245); Run-key thread (vtable 0x411570, 0x250); priority 0; message loop (FUN_00401200).

- Strings referenced: `"Local\"`
- Callers: AppRun (0x00401d60)
- Callees: SetThreadPriority, Install (0x0040e990), EnterCriticalSection, Thread_Start (0x00409540), MessageLoop (0x00401200), CreateMutexW, HeapAlloc, Net_Construct (0x0040fc80), StringFromGUID2, Str_CopyW (0x0040c370), NeedsInstall (0x0040e900), GetCurrentThread, Window_Create (0x0040b5a0), GetProcessHeap, WaitMutexOrShutdown (0x00410260), Net_Release (0x00401850), Worker_Destroy (0x004017e0), Worker_Start (0x00403b60), Worker_Construct (0x00403a70), LeaveCriticalSection, GetLastError, HeapFree

#### AppRun: `0x00401d60`

Ghidra name `FUN_00401d60`, 157 bytes.

(1) SetErrorMode(0x8003). (2) InitializeCriticalSection on the global at 0x416f0c (guards one-time initialisation). (3) Constructs the application object (FUN_004012b0). (4) GetModuleHandleW and GetCommandLineW, then FUN_004013e0; failure returns 0x273. (5) FUN_00401990 (role selection and main loop). (6) Teardown (FUN_00401610), then runs the six registered at-exit slots at 0x416204 and deletes the critical section.

- Callers: entry (0x00401e00)
- Callees: InitializeCriticalSection, App_Init (0x004013e0), SetErrorMode, App_Teardown (0x00401610), GetCommandLineW, SelectRoleAndRun (0x00401990), GetModuleHandleW, DeleteCriticalSection, App_Construct (0x004012b0)

#### Thread_Thunk: `0x00409530`

Ghidra name `FUN_00409530`, 14 bytes.

Calls the first virtual method of the object passed as the thread parameter.

- Callers: none direct; address held at 0x00409580, 0x00409559 (indirect call)
- Callees: none

#### Thread_Start: `0x00409540`

Ghidra name `FUN_00409540`, 141 bytes.

Adds an entry to a thread list (critical section, array growth through FUN_0040c860), CreateThread suspended with thunk FUN_00409530, then ResumeThread.

- Callers: Worker_Start (0x00403b60), SelectRoleAndRun (0x00401990), App_Init (0x004013e0)
- Callees: Heap_Resize (0x0040c860), LeaveCriticalSection, CreateThread, ResumeThread, EnterCriticalSection

#### Thread_WaitAll: `0x004095d0`

Ghidra name `FUN_004095d0`, 117 bytes.

Under the list critical section collects the thread handles and waits for them with WaitForMultipleObjects.

- Callers: App_Teardown (0x00401610)
- Callees: WaitForMultipleObjects, LeaveCriticalSection, EnterCriticalSection

#### WaitMutexOrShutdown: `0x00410260`

Ghidra name `FUN_00410260`, 64 bytes.

WaitForMultipleObjects on the instance mutex and the shutdown event; success only when the mutex is acquired.

- Callers: SelectRoleAndRun (0x00401990)
- Callees: WaitForMultipleObjects

### CryptoLocker_2013.exe, Stage 2: Installation

#### NeedsInstall: `0x0040e900`

Ghidra name `FUN_0040e900`, 129 bytes.

Copies the own path, removes the file name (PathRemoveFileSpecW) and compares the directory with Roaming AppData using StrCmpIW. Returns true when they differ.

- Callers: SelectRoleAndRun (0x00401990)
- Callees: StrCmpIW, Str_CopyW (0x0040c370), PathRemoveFileSpecW

#### Install: `0x0040e990`

Ghidra name `FUN_0040e990`, 548 bytes.

(1) Derives a GUID from the AppData path with seed 0x7c416e09 (same transform as the mutex names) and formats "{GUID}.exe" (StringFromGUID2). (2) Builds %APPDATA%\\{GUID}.exe (FUN_00405a70). (3) SetFileAttributesW(dest, 0x80) and DeleteFileW on any existing file. (4) CopyFileExW(own path, dest, flags 8 = COPY_FILE_ALLOW_DECRYPTED_DESTINATION). (5) SetFileAttributesW(dest, 6 = HIDDEN\|SYSTEM). (6) CreateProcessW with command line "&lt;dest&gt;" "/r&lt;own path&gt;" (the /r argument is omitted after /n), creation flags 0x4000000, current directory AppData. (7) Closes the handles; on failure deletes the copy.

- Strings referenced: `".exe"`
- Callers: SelectRoleAndRun (0x00401990)
- Callees: DeleteFileW, CopyFileExW, BuildCommandLine (0x00408e10), CreateProcessW, memset, CloseHandle, SetFileAttributesW, StringFromGUID2, Str_Cat (0x0040c070), HeapFree, Path_Join (0x00405a70), Str_AllocPrintfW_Thunk (0x0040c700)

### CryptoLocker_2013.exe, Stage 3: Persistence, relaunch guard and removal

#### App_Teardown: `0x00401610`

Ghidra name `FUN_00401610`, 464 bytes.

(1) Hides the page, destroys the window and unregisters its class. (2) SetEvent(shutdown) and waits for all threads (FUN_004095d0). (3) Releases the file worker and network object. (4) When the uninstall bit of +0x484 is set, calls FUN_0040ebc0. (5) Closes the shutdown event, releases the page objects, releases and closes the instance mutex, closes the state mutex and thread handles. (6) GdiplusShutdown and CoUninitialize.

- Callers: AppRun (0x00401d60)
- Callees: GdiplusShutdown, UnregisterClassW, CloseHandle, DestroyWindow, SetEvent, ReleaseMutex, Uninstall (0x0040ebc0), Thread_WaitAll (0x004095d0), Net_Destroy (0x004073e0), Worker_Destroy (0x004017e0), CoUninitialize, DeleteCriticalSection, HeapFree, Window_ShowPage (0x0040b670)

#### RequestUninstall: `0x004018a0`

Ghidra name `FUN_004018a0`, 97 bytes.

Sets bit 1 of the flag byte (+0x484), posts message 0x8105 to the UI thread (or PostQuitMessage on that thread) and signals the shutdown event. Called from the file worker (decryption finished) and from the response handler (server reply "-1").

- Callers: WorkerThread (0x004033b0), Net_OnResponse (0x0040f2e0)
- Callees: PostQuitMessage, GetCurrentThreadId, PostMessageW, SetEvent

#### RunKeyGuardThread: `0x004021f0`

Ghidra name `FUN_004021f0`, 365 bytes.

Thread (vtable 0x411570) at priority 1. Every 100 ms, while holding the state mutex: opens HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run, reads value "CryptoLocker" (FUN_004092a0), builds the quoted own path (PathQuoteSpacesW) and, if the value is missing or differs (StrCmpW), writes it (FUN_00409010) and flushes the key (RegFlushKey). Ends when the shutdown event is signalled.

- Strings referenced: `"Software\Microsoft\Windows\CurrentVersion\Run"`
- Callers: none direct; address held at 0x00411570 (indirect call)
- Callees: SetThreadPriority, Reg_SetString (0x00409010), WaitForSingleObject, PathQuoteSpacesW, Reg_QueryString (0x004092a0), Str_CopyW (0x0040c370), ReleaseMutex, GetCurrentThread, RegOpenKeyExW, StrCmpW, RegCloseKey, HeapFree, RegFlushKey

#### Rng_Seed: `0x00404ef0`

Ghidra name `FUN_00404ef0`, 110 bytes.

One-time seeding of the MT19937 state at 0x416548 from QueryPerformanceCounter, or GetTickCount if that fails.

- Callers: CreateRandomTempBatch (0x004050c0)
- Callees: LeaveCriticalSection, EnterCriticalSection, QueryPerformanceCounter, Rng_InitState (0x00404f60), InitializeCriticalSection, GetTickCount

#### Rng_InitState: `0x00404f60`

Ghidra name `FUN_00404f60`, 53 bytes.

MT19937 initialisation (multiplier 0x6c078965).

- Callers: Rng_Seed (0x00404ef0)
- Callees: none

#### Rng_Next: `0x00404fa0`

Ghidra name `FUN_00404fa0`, 255 bytes.

MT19937 output with tempering. Used for the batch file name and the DGA start index.

- Callers: CreateRandomTempBatch (0x004050c0), Net_JobLoop (0x004079e0)
- Callees: none

#### Rng_AtExit: `0x004050b0`

Ghidra name `FUN_004050b0`, 12 bytes.

Deletes the generator critical section.

- Callers: none direct; address held at 0x00404f45, 0x00407b3c (indirect call)
- Callees: DeleteCriticalSection

#### CreateRandomTempBatch: `0x004050c0`

Ghidra name `FUN_004050c0`, 398 bytes.

GetTempPathW and PathAddBackslashW; builds a name from three random letters A to Z, a hexadecimal number and ".bat" using the MT19937 generator; CreateFileW with CREATE_NEW; at most 100 attempts.

- Strings referenced: `".bat"`
- Callers: SelfDeleteBatch (0x0040e720)
- Callees: CreateFileW, GetTempPathW, PathAddBackslashW, LeaveCriticalSection, GetLastError, EnterCriticalSection, Str_PrintfW (0x0040c410), Rng_Next (0x00404fa0), Rng_Seed (0x00404ef0), Str_CopyW (0x0040c370)

#### Reg_SetString: `0x00409010`

Ghidra name `FUN_00409010`, 170 bytes.

RegCreateKeyExW (access 3), RegSetValueExW with type REG_SZ, RegFlushKey, RegCloseKey.

- Strings referenced: `"Software\Microsoft\Windows\CurrentVersion\Run"`, `"CryptoLocker"`
- Callers: RunKeyGuardThread (0x004021f0)
- Callees: RegSetValueExW, RegCreateKeyExW, Str_LengthW (0x0040c2c0), RegCloseKey, RegFlushKey

#### Reg_QueryString: `0x004092a0`

Ghidra name `FUN_004092a0`, 151 bytes.

RegQueryValueExW with type and termination checks.

- Strings referenced: `"CryptoLocker"`
- Callers: RunKeyGuardThread (0x004021f0)
- Callees: RegQueryValueExW

#### Reg_DeleteKey: `0x00409340`

Ghidra name `FUN_00409340`, 90 bytes.

Resolves RegDeleteKeyExW with GetProcAddress and uses it when present; otherwise RegDeleteKeyW.

- Strings referenced: `"RegDeleteKeyExW"`, `"advapi32.dll"`
- Callers: Reg_DeleteTree (0x004093a0)
- Callees: GetProcAddress, GetModuleHandleW, RegDeleteKeyW

#### Reg_DeleteTree: `0x004093a0`

Ghidra name `FUN_004093a0`, 394 bytes.

RegOpenKeyExW, RegQueryInfoKeyW and RegEnumKeyExW, recursion into each subkey, then deletion of the key (FUN_00409340) and RegFlushKey.

- Callers: Reg_DeleteTree (0x004093a0), Uninstall (0x0040ebc0)
- Callees: Reg_DeleteTree (0x004093a0), RegOpenKeyExW, HeapFree, RegFlushKey, RegCloseKey, RegEnumKeyExW, RegQueryInfoKeyW, Heap_AllocArray (0x0040c800), Reg_DeleteKey (0x00409340)

#### SelfDeleteBatch: `0x0040e720`

Ghidra name `FUN_0040e720`, 478 bytes.

Creates the batch file (FUN_004050c0), writes the script "@echo off / :Repeat / attrib -R -S -H \\"&lt;own&gt;\\" / del /F \\"&lt;own&gt;\\" &gt;nul / if exist \\"&lt;own&gt;\\" goto Repeat / del /F \\"&lt;bat&gt;\\"" in an 8-bit code page (FUN_004087f0), reads %ComSpec% (GetEnvironmentVariableW, PathUnquoteSpacesW) and starts it with /C "&lt;bat&gt;" in a hidden window (STARTF_USESHOWWINDOW, SW_HIDE) through FUN_00408fc0. Deletes the batch file if the start fails.

- Strings referenced: `"ComSpec"`
- Callers: Uninstall (0x0040ebc0)
- Callees: HeapFree, DeleteFileW, memset, SetFileAttributesW, WriteFile, Str_WideToAnsiAlloc (0x004087f0), CloseHandle, GetEnvironmentVariableW, PathUnquoteSpacesW, Str_AllocPrintfW_Thunk (0x0040c700), Process_Start (0x00408fc0), CreateRandomTempBatch (0x004050c0)

#### Uninstall: `0x0040ebc0`

Ghidra name `FUN_0040ebc0`, 158 bytes.

Under the state mutex: recursively deletes HKCU\\Software\\CryptoLocker (FUN_004093a0, registry view 0x100), deletes the Run value "CryptoLocker" (RegDeleteValueW, RegFlushKey), then writes and starts the self-delete batch file (FUN_0040e720).

- Strings referenced: `"Software\CryptoLocker"`, `"Software\Microsoft\Windows\CurrentVersion\Run"`, `"CryptoLocker"`
- Callers: App_Teardown (0x00401610)
- Callees: SelfDeleteBatch (0x0040e720), RegDeleteValueW, ReleaseMutex, RegFlushKey, RegOpenKeyExW, WaitForSingleObject, RegCloseKey, Reg_DeleteTree (0x004093a0)

#### RelaunchGuardThread: `0x004100e0`

Ghidra name `FUN_004100e0`, 378 bytes.

Thread (vtable 0x411558) at priority 15. Formats "/w%p" with the shutdown event handle and builds the quoted own command line (FUN_00408e10). Loop: CreateProcessW with bInheritHandles = 1 and flags 0x4000000, then WaitForMultipleObjects on {child main-thread handle, shutdown event}. If the child thread ends, a new child is created; if the event is signalled the loop exits; if creation fails it retries every 100 ms.

- Strings referenced: `"/w%p"`
- Callers: none direct; address held at 0x00411558 (indirect call)
- Callees: SetThreadPriority, BuildCommandLine (0x00408e10), CreateProcessW, WaitForMultipleObjects, memset, CloseHandle, GetCurrentThread, WaitForSingleObject, Str_PrintfW (0x0040c410), HeapFree

### CryptoLocker_2013.exe, Stage 4: Registry configuration and state

#### SelectState: `0x004028d0`

Ghidra name `FUN_004028d0`, 580 bytes.

Under the state mutex (failure returns 0). (1) PrivateKey present and importable: state 6. (2) PublicKey missing or not importable (FUN_00404370): state 1. (3) VersionInfo payment id (+0x13e) exactly 40 characters: state 5. (4) Payment code (+0x8a) non-empty: state 4. (5) Otherwise, if the drive marker byte (+0x0c, signed compare) is below 'Z' or the Files key holds fewer than 10 entries: state 2; else state 3.

- Strings referenced: `"Software\CryptoLocker"`, `"PublicKey"`, `"PrivateKey"`
- Callers: WorkerThread (0x004033b0)
- Callees: Reg_QueryAlloc (0x00409140), WaitForSingleObject, RegCloseKey, Crypto_ImportKey (0x00404370), Config_Read (0x00410370), RegOpenKeyExW, RegFlushKey, memset, HeapFree, Files_Count (0x00410930), ReleaseMutex

#### RequestKeyPair: `0x00402b20`

Ghidra name `FUN_00402b20`, 179 bytes.

Creates a reply event, queues command id 1 with name=&lt;computer name&gt;, group=0709, lid=&lt;language&gt; (FUN_00407c00) and waits for the reply event or shutdown.

- Strings referenced: `"name"`, `"group"`, `"0709"`
- Callers: WorkerThread (0x004033b0)
- Callees: CloseHandle, Net_Submit (0x00407c00), CreateEventW, WaitForMultipleObjects

#### WorkerThread: `0x004033b0`

Ghidra name `FUN_004033b0`, 1691 bytes.

File-worker thread. Each iteration resets the stop event, clears the decrypt flag, calls FUN_004028d0 and dispatches. State 0: wait 10 s. State 1: status mode 5; request the key pair (FUN_00402b20). State 2: status mode 5; thread priority -15; scan with resume (FUN_00403070(1)); no window is shown. State 3: status mode 2; show page 1 once (retry after 1 s on failure); repeat full scans without resume. State 4: status mode 5; submit the payment (FUN_0040fce0) if no command 3 job is pending (FUN_00407fc0); show page 3; scan. State 5: status mode 4 with the payment id; show page 3; scan. State 6: set the decrypt flag, show page 4, decrypt listed files (FUN_00402480) and run a full scan, then show a Retry/Cancel message box (style 0x10035) and repeat while Retry; on Cancel request uninstall (FUN_004018a0).

- Callers: none direct; address held at 0x00412204 (indirect call)
- Callees: MessageBoxIndirectW, SubmitPayment (0x0040fce0), Window_ShowPage (0x0040b670), RequestKeyPair (0x00402b20), RequestUninstall (0x004018a0), WaitForSingleObject, SetEvent, ScanDrives (0x00403070), Net_IsJobPending (0x00407fc0), WaitForMultipleObjects, GetCurrentThreadId, SelectState (0x004028d0), Str_Length (0x0040c250), DecryptListedFiles (0x00402480), BuildExclusions (0x00402380), EnterCriticalSection, LeaveCriticalSection, GetCurrentThread, memset, SendMessageW, ResetEvent, SetThreadPriority

#### Worker_Construct: `0x00403a70`

Ghidra name `FUN_00403a70`, 234 bytes.

Initialises the 0xd8-byte file-worker object: decrypt flag +0x10, crypto context +0x14, exclusion list +0x4c, status poller +0x5c (initial mode 5 at +0x80), vtables 0x412204 and 0x412210/0x412214.

- Callers: SelectRoleAndRun (0x00401990)
- Callees: InitializeCriticalSection, memset

#### Worker_Start: `0x00403b60`

Ghidra name `FUN_00403b60`, 137 bytes.

Creates the stop event (+0xc) and the poller events (+0x78, +0x7c), then starts the status-poller thread (FUN_0040ff70) and the worker thread (FUN_004033b0).

- Callers: SelectRoleAndRun (0x00401990)
- Callees: Thread_Start (0x00409540), CreateEventW

#### Net_IsJobPending: `0x00407fc0`

Ghidra name `FUN_00407fc0`, 79 bytes.

Under the queue critical section reports whether a job with the given command id is queued.

- Callers: WorkerThread (0x004033b0)
- Callees: LeaveCriticalSection, EnterCriticalSection

#### Reg_SetDword: `0x004090c0`

Ghidra name `FUN_004090c0`, 116 bytes.

RegCreateKeyExW, RegSetValueExW with REG_DWORD, RegFlushKey, RegCloseKey.

- Strings referenced: `"Software\CryptoLocker\Files"`
- Callers: Files_Add (0x004105c0)
- Callees: RegCreateKeyExW, RegSetValueExW, RegFlushKey, RegCloseKey

#### Reg_QueryAlloc: `0x00409140`

Ghidra name `FUN_00409140`, 335 bytes.

Queries the value size, allocates from the process heap and reads the value.

- Callers: BotId (0x0040fa20), SelectState (0x004028d0)
- Callees: HeapFree, HeapAlloc, RegQueryValueExW, LeaveCriticalSection, GetProcessHeap, EnterCriticalSection

#### CreateStateMutex: `0x004102a0`

Ghidra name `FUN_004102a0`, 172 bytes.

Builds "Global\\" + the GUID derived from the AppData path with seed 0x73190401 and calls CreateMutexW without initial ownership. The mutex serialises all accesses to the CryptoLocker registry data.

- Strings referenced: `"Global\"`
- Callers: App_Init (0x004013e0)
- Callees: CreateMutexW, StringFromGUID2, Str_CopyW (0x0040c370)

#### LockState: `0x00410350`

Ghidra name `FUN_00410350`, 27 bytes.

WaitForSingleObject(state mutex, INFINITE).

- Callers: Reply_KeyPair (0x0040f3d0)
- Callees: WaitForSingleObject

#### Config_Read: `0x00410370`

Ghidra name `FUN_00410370`, 376 bytes.

Under the state mutex reads HKCU\\Software\\CryptoLocker value "VersionInfo" (REG_BINARY, 0x16c bytes) and XORs each 32-bit word with 0x819c33ae. If it is absent or invalid, builds a default record: size 0x16c at +0 and the current time as Unix seconds at +4 (GetSystemTime, SystemTimeToFileTime, 64-bit division). Nothing is written by this function.

- Strings referenced: `"Software\CryptoLocker"`, `"VersionInfo"`
- Callers: SaveDriveMarker (0x00403010), ScanDrives (0x00403070), Net_SaveHost (0x0040f1a0), Reply_KeyPair (0x0040f3d0), ClearPayment (0x0040fc10), Payment_Submit (0x0040cfd0), Reply_Payment (0x0040f6b0), SetDeadline (0x0040fb70), SelectState (0x004028d0)
- Callees: GetSystemTime, memset, ReleaseMutex, RegFlushKey, RegOpenKeyExW, RegQueryValueExW, __aulldiv (0x00410a10), WaitForSingleObject, RegCloseKey, SystemTimeToFileTime

#### Config_Write: `0x004104f0`

Ghidra name `FUN_004104f0`, 193 bytes.

XORs the 0x16c-byte record with 0x819c33ae and writes it with RegCreateKeyExW, RegSetValueExW (REG_BINARY) and RegFlushKey.

- Strings referenced: `"Software\CryptoLocker"`, `"VersionInfo"`
- Callers: SaveDriveMarker (0x00403010), ScanDrives (0x00403070), Net_SaveHost (0x0040f1a0), Reply_KeyPair (0x0040f3d0), ClearPayment (0x0040fc10), Payment_Submit (0x0040cfd0), Reply_Payment (0x0040f6b0), SetDeadline (0x0040fb70)
- Callees: RegFlushKey, RegSetValueExW, RegCloseKey, RegCreateKeyExW

#### Files_Add: `0x004105c0`

Ghidra name `FUN_004105c0`, 166 bytes.

Under the state mutex converts the file path to a value name (each '\\' replaced by '?') and writes it under HKCU\\Software\\CryptoLocker\\Files with a GetTickCount DWORD (FUN_004090c0).

- Callers: ProcessFile (0x00402680)
- Callees: GetTickCount, ReleaseMutex, Str_CopyW (0x0040c370), WaitForSingleObject, Reg_SetDword (0x004090c0)

#### Files_Open: `0x00410670`

Ghidra name `FUN_00410670`, 248 bytes.

Opens HKCU\\Software\\CryptoLocker\\Files under the state mutex.

- Strings referenced: `"Software\CryptoLocker\Files"`
- Callers: FileList_Fill (0x0040e0a0), DecryptListedFiles (0x00402480), Files_Count (0x00410930)
- Callees: EnterCriticalSection, HeapAlloc, ReleaseMutex, RegFlushKey, RegOpenKeyExW, WaitForSingleObject, LeaveCriticalSection, RegCloseKey, HeapFree, GetProcessHeap

#### Files_Enum: `0x00410770`

Ghidra name `FUN_00410770`, 177 bytes.

RegEnumValueW; accepts only REG_DWORD values and converts '?' in the name back to '\\'.

- Callers: FileList_Fill (0x0040e0a0), DecryptListedFiles (0x00402480), Files_Count (0x00410930)
- Callees: Str_LengthW (0x0040c2c0), RegEnumValueW

#### Files_Remove: `0x00410830`

Ghidra name `FUN_00410830`, 241 bytes.

Deletes one value from the Files key (RegDeleteValueW, RegFlushKey).

- Strings referenced: `"Software\CryptoLocker\Files"`
- Callers: DecryptListedFiles (0x00402480)
- Callees: RegDeleteValueW, ReleaseMutex, RegFlushKey, RegOpenKeyExW, Str_CopyW (0x0040c370), WaitForSingleObject, RegCloseKey

#### Files_Count: `0x00410930`

Ghidra name `FUN_00410930`, 150 bytes.

Enumerates the Files key and counts entries, stopping at 10.

- Callers: SelectState (0x004028d0)
- Callees: ReleaseMutex, Files_Enum (0x00410770), RegFlushKey, Files_Open (0x00410670), RegCloseKey, HeapFree

### CryptoLocker_2013.exe, Stage 5: File discovery

#### Filter_NoOp0: `0x00402360`

Ghidra name `FUN_00402360`, 5 bytes.

Virtual method returning 0.

- Callers: none direct; address held at 0x004121f8, 0x004121fc (indirect call)
- Callees: none

#### Filter_NoOp2: `0x00402370`

Ghidra name `FUN_00402370`, 8 bytes.

Virtual method returning 2.

- Callers: none direct; address held at 0x00412200 (indirect call)
- Callees: none

#### BuildExclusions: `0x00402380`

Ghidra name `FUN_00402380`, 249 bytes.

Adds %TEMP% (GetTempPathW), the known folders whose indices are listed at 0x416000 (1, 2, 3, 7, 8, 9, 13) resolved by FUN_00405880, and the expansion of %ProgramW6432%; backslashes are trimmed and the strings lowercased (CharLowerW).

- Strings referenced: `"%ProgramW6432%"`
- Callers: WorkerThread (0x004033b0)
- Callees: PathRemoveBackslashW, GetTempPathW, GetKnownFolder (0x00405880), CharLowerW, ExpandEnvironmentStringsW, Str_DupW (0x00408ae0)

#### DirectoryFilter: `0x00402ca0`

Ghidra name `FUN_00402ca0`, 378 bytes.

Called for each directory entry. Returns 2 (stop) when the stop or shutdown event is signalled. Returns 1 (skip) for entries with any attribute in mask 0x1300 (temporary, sparse-file or offline). For directories: lowercases the path, returns 1 for an excluded path (StrCmpW), and for reparse points (0x400) returns 1 unless the target passes FUN_00402f90; otherwise reports the directory to the UI and returns 0.

- Callers: none direct; address held at 0x00412210 (indirect call)
- Callees: CharLowerW, PathAddBackslashW, StrCmpW, Str_CopyW (0x0040c370), Path_Join (0x00405a70), SendMessageW, CheckVolume (0x00402f90), WaitForMultipleObjects, GetCurrentThreadId

#### FileCallback: `0x00402e20`

Ghidra name `FUN_00402e20`, 97 bytes.

When encrypting, accepts only sizes 0x80 to 0x6400000 bytes (128 B to 100 MiB); when decrypting, no size limit. Builds the full path and calls FUN_00402680.

- Callers: none direct; address held at 0x00412214 (indirect call)
- Callees: ProcessFile (0x00402680), Path_Join (0x00405a70)

#### Filter_NoOp1: `0x00402e90`

Ghidra name `FUN_00402e90`, 8 bytes.

Virtual method returning 1.

- Callers: none direct; address held at 0x00412218 (indirect call)
- Callees: none

#### ScanRoot: `0x00402ea0`

Ghidra name `FUN_00402ea0`, 240 bytes.

Sends the status text to the UI (message 0x8103) and calls the recursive walker FUN_00405570 (flags 5, mode 2) with the 71 patterns at 0x4116d0 to 0x4117ec and the filter object of the worker.

- Callers: ScanDrives (0x00403070)
- Callees: WalkDirectory (0x00405570), SendMessageW, GetCurrentThreadId

#### CheckVolume: `0x00402f90`

Ghidra name `FUN_00402f90`, 115 bytes.

Same conditions as the drive loop: drive type 3 or 4, not read-only, minimum free space.

- Callers: DirectoryFilter (0x00402ca0)
- Callees: GetVolumeInformationW, GetDriveTypeW, GetDiskFreeSpaceExW

#### SaveDriveMarker: `0x00403010`

Ghidra name `FUN_00403010`, 92 bytes.

Reads VersionInfo, sets byte +0x0c and writes it back under the state mutex.

- Callers: ScanDrives (0x00403070)
- Callees: WaitForSingleObject, Config_Read (0x00410370), Config_Write (0x004104f0), ReleaseMutex

#### ScanDrives: `0x00403070`

Ghidra name `FUN_00403070`, 814 bytes.

GetLogicalDrives. With resume, begins after the drive letter stored at VersionInfo +0x0c when it is 'A' to 'Y'. For each present drive: waits 100 ms (0 in decrypt mode) on the shutdown and stop events; processes only GetDriveTypeW 3 (fixed) or 4 (network); skips volumes with FILE_READ_ONLY_VOLUME (0x80000) from GetVolumeInformationW; requires at least 0xA00000 bytes free (GetDiskFreeSpaceExW); calls FUN_00402ea0 for the root; in resume mode stores the letter (FUN_00403010). At the end stores 'Z' if a letter other than 'Z' was last stored.

- Strings referenced: `"Software\CryptoLocker"`, `"VersionInfo"`
- Callers: WorkerThread (0x004033b0)
- Callees: ScanRoot (0x00402ea0), WaitForSingleObject, GetSystemTime, RegCloseKey, GetVolumeInformationW, __aulldiv (0x00410a10), Config_Write (0x004104f0), RegOpenKeyExW, RegFlushKey, GetDriveTypeW, GetLogicalDrives, SystemTimeToFileTime, GetDiskFreeSpaceExW, WaitForMultipleObjects, SaveDriveMarker (0x00403010), Config_Read (0x00410370), memset, RegQueryValueExW, ReleaseMutex

#### WalkDirectory: `0x00405570`

Ghidra name `FUN_00405570`, 478 bytes.

FindFirstFileW/FindNextFileW over one directory; matches names with FUN_00405750; calls the directory filter before recursing and the file callback for matches; preserves the last error; FindClose.

- Callers: ScanRoot (0x00402ea0), WalkDirectory (0x00405570)
- Callees: GetLastError, SetLastError, FindFirstFileW, MatchPatterns (0x00405750), FindNextFileW, Path_Join (0x00405a70), WalkDirectory (0x00405570), FindClose

#### MatchPatterns: `0x00405750`

Ghidra name `FUN_00405750`, 211 bytes.

PathMatchSpecW against each pattern in the array.

- Callers: WalkDirectory (0x00405570)
- Callees: PathMatchSpecW

#### GetKnownFolder: `0x00405880`

Ghidra name `FUN_00405880`, 425 bytes.

Maps an index to a CSIDL (0:0x1a, 1:0x1c, 3:0x20, 4:0x21, 5:0x28, 6:0x10, 7:0x15, 8:0x2d, 9:0x26, 10:0x2a, 12:0x25, 13:0x24) and a FOLDERID GUID (table 0x411448 to 0x411518). Uses SHGetKnownFolderPath when GetProcAddress resolves it (CoTaskMemFree), otherwise SHGetFolderPathW with flags 0x3000; removes a trailing backslash.

- Strings referenced: `"shell32.dll"`, `"SHGetKnownFolderPath"`
- Callers: App_Init (0x004013e0), BuildExclusions (0x00402380)
- Callees: SHGetFolderPathW, CoTaskMemFree, GetModuleHandleW, PathRemoveBackslashW, SetLastError, GetProcAddress, Str_CopyW (0x0040c370)

### CryptoLocker_2013.exe, Stage 6: File encryption and decryption

#### DecryptListedFiles: `0x00402480`

Ghidra name `FUN_00402480`, 511 bytes.

Enumerates HKCU\\Software\\CryptoLocker\\Files (FUN_00410670, FUN_00410770), decrypts each path (FUN_00402680) with the retry prompt and removes the entry (FUN_00410830).

- Callers: WorkerThread (0x004033b0)
- Callees: MessageBoxIndirectW, ProcessFile (0x00402680), Str_PrintfW (0x0040c410), Files_Open (0x00410670), GetCurrentThreadId, ReleaseMutex, WaitForMultipleObjects, Files_Enum (0x00410770), SendMessageW, RegCloseKey, Files_Remove (0x00410830), HeapFree, RegFlushKey

#### ProcessFile: `0x00402680`

Ghidra name `FUN_00402680`, 577 bytes.

Reports the path to the UI (message 0x8103). Opens the file (GENERIC_READ, share 7) and tests for the encrypted-file header (FUN_00403c80). Encrypt mode: if the header is absent, FUN_00404420(path, 1) and, on success, records the path (FUN_004105c0). Decrypt mode: if the header is present, FUN_00404420(path, 0); on failure, when prompting is enabled, shows a Retry/Cancel message box (style 0x10015) naming the file and repeats on Retry.

- Callers: FileCallback (0x00402e20), DecryptListedFiles (0x00402480)
- Callees: MessageBoxIndirectW, Str_PrintfW (0x0040c410), Files_Add (0x004105c0), TransformFile (0x00404420), SendMessageW, CreateFileW, CloseHandle, GetCurrentThreadId, IsEncrypted (0x00403c80), WaitForMultipleObjects

#### ProgressCallback: `0x00402be0`

Ghidra name `FUN_00402be0`, 187 bytes.

Computes a percentage from 64-bit byte counts and posts message 0x8103 to the UI; returns false when the stop or shutdown event is signalled.

- Callers: none direct; address held at 0x00412208 (indirect call)
- Callees: __allmul (0x004109d0), __aulldiv (0x00410a10), SendMessageW, WaitForMultipleObjects, GetCurrentThreadId

#### Crypto_Buffer: `0x00403bf0`

Ghidra name `FUN_00403bf0`, 133 bytes.

Allocates the working buffer of at least 0x4010 bytes.

- Callers: CryptStream (0x00404040), IsEncrypted (0x00403c80), OverwriteOriginal (0x00403eb0)
- Callees: HeapAlloc, GetProcessHeap, EnterCriticalSection, LeaveCriticalSection

#### IsEncrypted: `0x00403c80`

Ghidra name `FUN_00403c80`, 229 bytes.

Reads header-size bytes (0x114 for a 2048-bit key), computes SHA-1 over 4 zero bytes and the bytes after offset 0x14, and compares with the first 20 bytes.

- Callers: ProcessFile (0x00402680), TransformFile (0x00404420)
- Callees: SetLastError, Hash_Update (0x00404d60), Hash_Final (0x00404e00), ReadFile, Crypto_Buffer (0x00403bf0), CryptDestroyHash

#### WriteHeader: `0x00403d70`

Ghidra name `FUN_00403d70`, 310 bytes.

CryptExportKey(PLAINTEXTKEYBLOB, 8); requires a 0x20-byte key; RSA-encrypts the whole blob with the imported public key (FUN_00404960); computes SHA-1 over the 4 bytes at ctx+0x28 (zero) followed by the RSA ciphertext; writes the 20-byte digest and then the ciphertext (256 bytes for RSA-2048).

- Callers: CryptStream (0x00404040)
- Callees: WriteFile, Hash_Update (0x00404d60), Hash_Final (0x00404e00), Heap_Free (0x0040c8d0), Crypto_EncryptAlloc (0x00404960), Crypto_ExportKey (0x004047c0), HeapFree, CryptDestroyHash

#### OverwriteOriginal: `0x00403eb0`

Ghidra name `FUN_00403eb0`, 389 bytes.

Two passes over the original file: SetFilePointerEx(0), fill the buffer with bytes (GetTickCount() + i), write it over the whole length in 0x4000-byte chunks, FlushFileBuffers; Sleep(0) before the second pass.

- Callers: TransformFile (0x00404420)
- Callees: WriteFile, SetFilePointerEx, Crypto_Buffer (0x00403bf0), Sleep, FlushFileBuffers, GetFileSizeEx, GetTickCount

#### CryptStream: `0x00404040`

Ghidra name `FUN_00404040`, 668 bytes.

Size must be non-zero. Encrypt: CryptGenKey(CALG_AES_256 0x6610, exportable), then write the header (FUN_00403d70). Decrypt: RSA-decrypt the block at header offset 0x14 (CryptDecrypt), require more than 0xc bytes and key length 0x20, import the AES key (FUN_004046c0). Both: CryptSetKeyParam(KP_IV) with 16 bytes formed from ctx+0x28 (0) followed by zeros; require block size 0x10; read 0x4000-byte chunks, CryptEncrypt or CryptDecrypt in place with the final flag on the last chunk, WriteFile, and report progress. The default cipher mode of the provider (CBC) is not changed.

- Callers: TransformFile (0x00404420)
- Callees: WriteFile, Crypto_Acquire (0x00404620), CryptDestroyKey, CryptGenKey, File_Read (0x00405250), GetFileSizeEx, Crypto_DecryptBuf (0x00404a50), Crypto_BlockBytes (0x004048a0), Crypto_Buffer (0x00403bf0), Crypto_EncryptBuf (0x004048f0), CryptSetKeyParam, WriteHeader (0x00403d70), Crypto_ImportBlob (0x004046c0)

#### Crypto_Cleanup: `0x004042e0`

Ghidra name `FUN_004042e0`, 137 bytes.

CryptDestroyKey, CryptDestroyHash, CryptReleaseContext and buffer release.

- Callers: Worker_Destroy (0x004017e0)
- Callees: CryptDestroyKey, CryptDestroyHash, CryptReleaseContext, HeapFree

#### Crypto_ImportKey: `0x00404370`

Ghidra name `FUN_00404370`, 162 bytes.

Acquires the provider (FUN_00404620), CryptImportKey on the stored blob, reads the key length (CryptGetKeyParam), sets the header size ctx+0x2c to modulus bytes + 0x14 and ctx+0x28 to 0.

- Callers: SelectState (0x004028d0)
- Callees: Crypto_Acquire (0x00404620), CryptImportKey, CryptDestroyKey, CryptGetKeyParam

#### TransformFile: `0x00404420`

Ghidra name `FUN_00404420`, 498 bytes.

(1) CreateFileW on the original (GENERIC_READ\|WRITE, share read, OPEN_EXISTING). (2) Suppresses timestamp updates (FUN_00405460 with 0xFFFFFFFF) and saves the times (FUN_00405390). (3) When decrypting, verifies the header (FUN_00403c80). (4) Creates &lt;path&gt;.tmp.tmp (CREATE_ALWAYS, attributes 6 = hidden and system). (5) FUN_00404040 writes the output. (6) When encrypting, overwrites the original in place (FUN_00403eb0). (7) Copies the saved times to the temporary file. (8) Closes both, reads the original attributes, MoveFileExW(temp, original, MOVEFILE_REPLACE_EXISTING), restores the attributes. On failure the temporary file is deleted (FUN_00405550). The final name and extension equal the original ones.

- Strings referenced: `".tmp.tmp"`
- Callers: ProcessFile (0x00402680)
- Callees: File_SetTimes (0x00405460), Str_Cat (0x0040c070), CloseHandle, CreateFileW, MoveFileExW, CryptStream (0x00404040), GetFileAttributesW, OverwriteOriginal (0x00403eb0), File_GetTimes (0x00405390), SetFileAttributesW, Str_CopyW (0x0040c370), File_DeleteForced (0x00405550), IsEncrypted (0x00403c80)

#### Crypto_Acquire: `0x00404620`

Ghidra name `FUN_00404620`, 98 bytes.

Selector 0: CryptAcquireContextW with "Microsoft Enhanced RSA and AES Cryptographic Provider", type 0x18, flags 0xF0000040, falling back to the "(Prototype)" name. Selector 1: "Microsoft Enhanced Cryptographic Provider v1.0", type 1.

- Strings referenced: `"Microsoft Enhanced Cryptographic Provider v1.0"`, `"Microsoft Enhanced RSA and AES Cryptographic Provider"`, `"Microsoft Enhanced RSA and AES Cryptographic Provider (Prototype)"`
- Callers: Net_EncryptRequest (0x00407730), CryptStream (0x00404040), Crypto_ImportKey (0x00404370), Crypto_ImportBlob (0x004046c0), Net_DecryptResponse (0x004078f0), Net_ServerKey (0x0040f280)
- Callees: CryptAcquireContextW

#### Crypto_Release: `0x00404690`

Ghidra name `FUN_00404690`, 40 bytes.

Destroys the key and releases the provider.

- Callers: Reply_KeyPair (0x0040f3d0), Reply_Activation (0x0040f790)
- Callees: CryptDestroyKey, CryptReleaseContext

#### Crypto_ImportBlob: `0x004046c0`

Ghidra name `FUN_004046c0`, 87 bytes.

Acquires the provider and calls CryptImportKey.

- Callers: CryptStream (0x00404040), Reply_Activation (0x0040f790)
- Callees: Crypto_Acquire (0x00404620), CryptImportKey, CryptDestroyKey

#### Crypto_ImportSpki: `0x00404720`

Ghidra name `FUN_00404720`, 160 bytes.

CryptAcquireContextW and CryptImportPublicKeyInfo.

- Strings referenced: `"Microsoft Enhanced Cryptographic Provider v1.0"`, `"Microsoft Enhanced RSA and AES Cryptographic Provider"`, `"Microsoft Enhanced RSA and AES Cryptographic Provider (Prototype)"`
- Callers: Reply_KeyPair (0x0040f3d0)
- Callees: CryptDestroyKey, CryptAcquireContextW, CryptImportPublicKeyInfo

#### Crypto_ExportKey: `0x004047c0`

Ghidra name `FUN_004047c0`, 221 bytes.

CryptExportKey with the requested blob type into a heap buffer.

- Callers: Net_EncryptRequest (0x00407730), WriteHeader (0x00403d70), Reply_KeyPair (0x0040f3d0)
- Callees: LeaveCriticalSection, CryptExportKey, EnterCriticalSection, HeapAlloc, HeapFree, GetProcessHeap

#### Crypto_BlockBytes: `0x004048a0`

Ghidra name `FUN_004048a0`, 69 bytes.

Block length of the key from CryptGetKeyParam.

- Callers: CryptStream (0x00404040)
- Callees: CryptGetKeyParam

#### Crypto_EncryptBuf: `0x004048f0`

Ghidra name `FUN_004048f0`, 100 bytes.

memcpy into the work buffer and CryptEncrypt.

- Callers: CryptStream (0x00404040), Crypto_EncryptAlloc (0x00404960)
- Callees: memcpy, CryptEncrypt

#### Crypto_EncryptAlloc: `0x00404960`

Ghidra name `FUN_00404960`, 240 bytes.

Size query, heap allocation and FUN_004048f0.

- Callers: Net_EncryptRequest (0x00407730), WriteHeader (0x00403d70)
- Callees: LeaveCriticalSection, CryptEncrypt, EnterCriticalSection, HeapAlloc, Crypto_EncryptBuf (0x004048f0), HeapFree, GetProcessHeap

#### Crypto_DecryptBuf: `0x00404a50`

Ghidra name `FUN_00404a50`, 105 bytes.

memcpy and CryptDecrypt.

- Callers: CryptStream (0x00404040)
- Callees: memcpy, CryptDecrypt

#### Crypto_DecryptAlloc: `0x00404ac0`

Ghidra name `FUN_00404ac0`, 212 bytes.

Allocating variant of the decrypt call.

- Callers: Net_DecryptResponse (0x004078f0)
- Callees: memcpy, LeaveCriticalSection, EnterCriticalSection, CryptDecrypt, HeapAlloc, HeapFree, GetProcessHeap

#### Pem_Decode: `0x00404ba0`

Ghidra name `FUN_00404ba0`, 239 bytes.

CryptStringToBinaryA (PEM/base64) and CryptDecodeObjectEx.

- Callers: Pem_PrivateKey (0x00404c90), Reply_KeyPair (0x0040f3d0)
- Callees: CryptStringToBinaryA, CryptDecodeObjectEx, Heap_Alloc (0x0040c7a0), HeapFree, Str_Length (0x0040c250)

#### Pem_PrivateKey: `0x00404c90`

Ghidra name `FUN_00404c90`, 117 bytes.

Decodes a private key: CryptDecodeObjectEx with structure type 0x2c (PKCS#8), then 0x2b (PKCS#1) to a CryptoAPI blob.

- Callers: Reply_Activation (0x0040f790)
- Callees: CryptDecodeObjectEx, LocalFree, Pem_Decode (0x00404ba0)

#### Hash_Release: `0x00404d10`

Ghidra name `FUN_00404d10`, 76 bytes.

Destroys the hash and releases the provider.

- Callers: none direct; address held at 0x00412388 (indirect call)
- Callees: CryptDestroyHash, CryptReleaseContext, HeapFree

#### Hash_Update: `0x00404d60`

Ghidra name `FUN_00404d60`, 145 bytes.

Creates the SHA-1 hash on first use (CryptAcquireContextW, CryptCreateHash) and CryptHashData.

- Strings referenced: `"Microsoft Enhanced Cryptographic Provider v1.0"`
- Callers: WriteHeader (0x00403d70), Hash_Sha1Buffer (0x00404e50), IsEncrypted (0x00403c80)
- Callees: CryptHashData, CryptAcquireContextW, CryptCreateHash

#### Hash_Final: `0x00404e00`

Ghidra name `FUN_00404e00`, 75 bytes.

CryptGetHashParam for the 20-byte digest.

- Callers: WriteHeader (0x00403d70), IsEncrypted (0x00403c80)
- Callees: CryptGetHashParam

#### Hash_Sha1Buffer: `0x00404e50`

Ghidra name `FUN_00404e50`, 160 bytes.

SHA-1 of one buffer (update, final, release).

- Callers: BotId (0x0040fa20)
- Callees: CryptGetHashParam, CryptDestroyHash, CryptReleaseContext, Hash_Update (0x00404d60)

#### File_Read: `0x00405250`

Ghidra name `FUN_00405250`, 60 bytes.

ReadFile returning the byte count.

- Callers: CryptStream (0x00404040)
- Callees: SetLastError, ReadFile

#### Api_GetFileInfoByHandleEx: `0x00405290`

Ghidra name `FUN_00405290`, 118 bytes.

Resolves GetFileInformationByHandleEx from kernel32 at run time.

- Strings referenced: `"kernel32.dll"`, `"GetFileInformationByHandleEx"`
- Callers: File_SetTimes (0x00405460), File_GetTimes (0x00405390)
- Callees: GetModuleHandleW, SetLastError, GetProcAddress

#### Api_SetFileInfoByHandle: `0x00405310`

Ghidra name `FUN_00405310`, 118 bytes.

Resolves SetFileInformationByHandle from kernel32 at run time.

- Strings referenced: `"kernel32.dll"`, `"SetFileInformationByHandle"`
- Callers: File_SetTimes (0x00405460)
- Callees: GetModuleHandleW, SetLastError, GetProcAddress

#### File_GetTimes: `0x00405390`

Ghidra name `FUN_00405390`, 196 bytes.

File times through FUN_00405290, or GetFileTime.

- Callers: TransformFile (0x00404420)
- Callees: Api_GetFileInfoByHandleEx (0x00405290), GetFileTime

#### File_SetTimes: `0x00405460`

Ghidra name `FUN_00405460`, 233 bytes.

File times through FUN_00405310, or SetFileTime.

- Callers: TransformFile (0x00404420)
- Callees: Api_SetFileInfoByHandle (0x00405310), SetFileTime, Api_GetFileInfoByHandleEx (0x00405290)

#### File_DeleteForced: `0x00405550`

Ghidra name `FUN_00405550`, 30 bytes.

SetFileAttributesW(0x80) and DeleteFileW.

- Callers: TransformFile (0x00404420)
- Callees: DeleteFileW, SetFileAttributesW

### CryptoLocker_2013.exe, Stage 7: C2 transport

#### Net_Release: `0x00401850`

Ghidra name `FUN_00401850`, 74 bytes.

FUN_004073e0, DeleteCriticalSection and HeapFree.

- Callers: SelectRoleAndRun (0x00401990)
- Callees: Net_Destroy (0x004073e0), DeleteCriticalSection, HeapFree

#### Job_Free: `0x00407390`

Ghidra name `FUN_00407390`, 71 bytes.

Releases the buffers of a job copy.

- Callers: Net_RunSession (0x00407470)
- Callees: HeapFree

#### Net_Destroy: `0x004073e0`

Ghidra name `FUN_004073e0`, 137 bytes.

Frees queued jobs and the queue.

- Callers: App_Teardown (0x00401610), Net_Release (0x00401850)
- Callees: HeapFree

#### Net_RunSession: `0x00407470`

Ghidra name `FUN_00407470`, 692 bytes.

Skips an empty host. WinHttpOpen (FUN_00408250), WinHttpConnect port 80 (FUN_004082e0). For each queued job (up to 5): build the request (virtual +0x1c, path "/home/"), open and send it (FUN_00408340), WinHttpWriteData the body, WinHttpReceiveResponse, require status 200, read at most 0x19000 bytes, decrypt with the job's AES key (FUN_004078f0), deliver by SendMessageW or the response handler (virtual +0x24), signal the job event and remove the job. Any failure ends the session. Closes the WinHTTP handles.

- Callers: Net_JobLoop (0x004079e0)
- Callees: SetEvent, LeaveCriticalSection, WinHttpCloseHandle, EnterCriticalSection, WinHttpReceiveResponse, SendMessageW, Net_DecryptResponse (0x004078f0), Net_Connect (0x004082e0), Net_SendRequest (0x00408340), Net_ReadBody (0x00408410), WinHttpWriteData, Net_Open (0x00408250), WaitForSingleObject, Net_StatusCode (0x00408640), Job_Free (0x00407390), HeapFree

#### Net_EncryptRequest: `0x00407730`

Ghidra name `FUN_00407730`, 434 bytes.

Imports the built-in RSA-1024 key (virtual 0x40f280); CryptGenKey(CALG_AES_128 0x660e, exportable); AES-encrypts the form body (default CBC, zero IV); exports the PLAINTEXTKEYBLOB, requires a 16-byte key, RSA-encrypts those 16 bytes and appends the 128-byte block to the ciphertext.

- Callers: Net_Submit (0x00407c00)
- Callees: Crypto_Acquire (0x00404620), CryptDestroyKey, Crypto_EncryptAlloc (0x00404960), CryptReleaseContext, Heap_Append (0x0040c970), HeapFree, Crypto_ExportKey (0x004047c0), CryptGenKey

#### Net_DecryptResponse: `0x004078f0`

Ghidra name `FUN_004078f0`, 228 bytes.

Imports the job's AES key blob, CryptDecrypt of the response body, requires the last byte of the plaintext to be NUL.

- Callers: Net_RunSession (0x00407470)
- Callees: Crypto_Acquire (0x00404620), CryptImportKey, CryptDestroyKey, CryptReleaseContext, Crypto_DecryptAlloc (0x00404ac0), HeapFree

#### Net_JobLoop: `0x004079e0`

Ghidra name `FUN_004079e0`, 542 bytes.

Network thread. When the queue is empty it only waits 5000 ms. Otherwise: (1) try the stored host (virtual 0x40efd0); (2) if that fails, wait 1000 ms before each of the built-in host slots 0 to 3 (virtual 0x40ef50); (3) if all fail, seed MT19937 and try DGA names with index start+i, i = 0 to 999, 1000 ms apart (virtual 0x40ef80). A host that succeeds is saved (virtual 0x40f1a0). Then waits 5000 ms (virtual 0x40ef30) or exits on shutdown.

- Callers: none direct; address held at 0x004124b4, 0x00413c2c (indirect call)
- Callees: LeaveCriticalSection, EnterCriticalSection, Net_RunSession (0x00407470), Rng_Next (0x00404fa0), WaitForSingleObject, QueryPerformanceCounter, InitializeCriticalSection, GetTickCount

#### Net_Submit: `0x00407c00`

Ghidra name `FUN_00407c00`, 953 bytes.

Builds "version=1&amp;id=&lt;command&gt;" followed by "&amp;key=value" pairs (UTF-8 by FUN_00408c80, URL encoding by FUN_00408690), encrypts it once (FUN_00407730) and appends a 0x20-byte job {window, event, sequence, command id, body, length, AES key blob, length} to the queue.

- Strings referenced: `"version=%u&id=%u"`
- Callers: RequestKeyPair (0x00402b20), StatusPollerThread (0x0040ff70), SubmitPayment (0x0040fce0)
- Callees: Net_EncryptRequest (0x00407730), Str_AllocPrintfA_Thunk (0x0040c720), LeaveCriticalSection, EnterCriticalSection, Str_LengthW (0x0040c2c0), Str_ToUtf8 (0x00408c80), WaitForSingleObject, HeapAlloc, UrlEncode (0x00408690), HeapFree, HeapReAlloc, GetProcessHeap

#### Queue_Add: `0x00408010`

Ghidra name `FUN_00408010`, 91 bytes.

Appends a 0x20-byte job record.

- Callers: none direct; address held at 0x004124e8 (indirect call)
- Callees: Queue_Grow (0x004080f0)

#### Queue_Remove: `0x00408070`

Ghidra name `FUN_00408070`, 81 bytes.

Removes the job at an index.

- Callers: none direct; address held at 0x004124ac, 0x004124e0 (indirect call)
- Callees: memcpy, Heap_Resize (0x0040c860)

#### Queue_Truncate: `0x004080d0`

Ghidra name `FUN_004080d0`, 29 bytes.

Shortens the queue.

- Callers: none direct; address held at 0x004124b0, 0x004124e4 (indirect call)
- Callees: Heap_Resize (0x0040c860)

#### Queue_Grow: `0x004080f0`

Ghidra name `FUN_004080f0`, 107 bytes.

Grows the queue buffer.

- Callers: Queue_Add (0x00408010)
- Callees: Heap_Init (0x0040c740), HeapAlloc, HeapFree, HeapReAlloc

#### Net_UserAgent: `0x00408160`

Ghidra name `FUN_00408160`, 228 bytes.

LoadLibraryW("urlmon.dll"), GetProcAddress of ObtainUserAgentString, copy of the result, FreeLibrary. Called for every session.

- Strings referenced: `"urlmon.dll"`, `"ObtainUserAgentString"`
- Callers: Net_Open (0x00408250)
- Callees: LeaveCriticalSection, EnterCriticalSection, LoadLibraryW, GetProcAddress, HeapAlloc, FreeLibrary, HeapFree, GetProcessHeap

#### Net_Open: `0x00408250`

Ghidra name `FUN_00408250`, 132 bytes.

WinHttpOpen with the system user-agent string and access type 1 (no proxy).

- Callers: Net_RunSession (0x00407470)
- Callees: WinHttpOpen, Str_ToWideAlloc (0x00408980), HeapFree, Net_UserAgent (0x00408160)

#### Net_Connect: `0x004082e0`

Ghidra name `FUN_004082e0`, 84 bytes.

WinHttpConnect to port 80.

- Callers: Net_RunSession (0x00407470)
- Callees: WinHttpConnect, WinHttpCloseHandle

#### Net_SendRequest: `0x00408340`

Ghidra name `FUN_00408340`, 197 bytes.

WinHttpOpenRequest ("POST" when job flag 1 is set, "HTTP/1.1", flags 0x100), WinHttpAddRequestHeaders "Connection: Close\\r\\n" unless flag 2 is set, WinHttpSendRequest with the total body length.

- Strings referenced: `"POST"`, `"HTTP/1.1"`
- Callers: Net_RunSession (0x00407470)
- Callees: WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpSendRequest, WinHttpOpenRequest

#### Net_ReadBody: `0x00408410`

Ghidra name `FUN_00408410`, 546 bytes.

WinHttpReadData loop with heap growth, size limit and abort on the shutdown event.

- Callers: Net_RunSession (0x00407470)
- Callees: memcpy, LeaveCriticalSection, EnterCriticalSection, WinHttpReadData, SetLastError, HeapAlloc, WaitForSingleObject, HeapFree, HeapReAlloc, GetProcessHeap

#### Net_StatusCode: `0x00408640`

Ghidra name `FUN_00408640`, 69 bytes.

WinHttpQueryHeaders for the numeric status.

- Callers: Net_RunSession (0x00407470)
- Callees: WinHttpQueryHeaders

#### UrlEncode: `0x00408690`

Ghidra name `FUN_00408690`, 193 bytes.

Space to '+', unreserved characters unchanged, others "%XX".

- Callers: Net_Submit (0x00407c00)
- Callees: Str_Length (0x0040c250)

#### Net_CycleDelayMs: `0x0040ef30`

Ghidra name `FUN_0040ef30`, 8 bytes.

Virtual method returning 5000.

- Callers: none direct; address held at 0x00413c30 (indirect call)
- Callees: none

#### Net_HostDelayMs: `0x0040ef40`

Ghidra name `FUN_0040ef40`, 6 bytes.

Virtual method returning 1000.

- Callers: none direct; address held at 0x00413c34 (indirect call)
- Callees: none

#### Net_BuiltinHost: `0x0040ef50`

Ghidra name `FUN_0040ef50`, 37 bytes.

Returns slot n (n &lt; 4) of a table with 0x1e-character slots at 0x411578. Slot 0 is L"184.164.136.134"; slots 1 to 3 are empty.

- Strings referenced: `"184.164.136.134"`
- Callers: none direct; address held at 0x00413c38 (indirect call)
- Callees: none

#### Net_DgaHost: `0x0040ef80`

Ghidra name `FUN_0040ef80`, 69 bytes.

For index below 1000: GetSystemTime (UTC) and FUN_0040fdd0.

- Callers: none direct; address held at 0x00413c3c (indirect call)
- Callees: GetSystemTime, DgaGenerate (0x0040fdd0)

#### Net_StoredHost: `0x0040efd0`

Ghidra name `FUN_0040efd0`, 458 bytes.

Under the state mutex reads the host string at VersionInfo +0x0d and converts it with MultiByteToWideChar.

- Strings referenced: `"Software\CryptoLocker"`, `"VersionInfo"`
- Callers: none direct; address held at 0x00413c40 (indirect call)
- Callees: GetSystemTime, memset, ReleaseMutex, RegFlushKey, RegOpenKeyExW, RegQueryValueExW, __aulldiv (0x00410a10), MultiByteToWideChar, WaitForSingleObject, Str_Length (0x0040c250), RegCloseKey, SystemTimeToFileTime

#### Net_SaveHost: `0x0040f1a0`

Ghidra name `FUN_0040f1a0`, 193 bytes.

Converts the host to ANSI (at most 0x31 characters) and writes VersionInfo +0x0d.

- Callers: none direct; address held at 0x00413c44 (indirect call)
- Callees: WideCharToMultiByte, Config_Write (0x004104f0), ReleaseMutex, Str_LengthW (0x0040c2c0), WaitForSingleObject, Config_Read (0x00410370)

#### Net_Path: `0x0040f270`

Ghidra name `FUN_0040f270`, 8 bytes.

Returns L"/home/".

- Strings referenced: `"/home/"`
- Callers: none direct; address held at 0x00413c48 (indirect call)
- Callees: none

#### Net_ServerKey: `0x0040f280`

Ghidra name `FUN_0040f280`, 94 bytes.

Imports the built-in PUBLICKEYBLOB at 0x411da0 (0x94 bytes, RSA-1024, exponent 65537).

- Callers: none direct; address held at 0x00413c4c (indirect call)
- Callees: CryptDestroyKey, Crypto_Acquire (0x00404620), CryptImportKey

#### Net_Construct: `0x0040fc80`

Ghidra name `FUN_0040fc80`, 88 bytes.

Initialises the 0x78-byte network object: vtable 0x413c2c, UI message 0x8101 (+0x1c), at most 5 jobs per connection (+0x30), shutdown event (+0x34), job queue.

- Callers: SelectRoleAndRun (0x00401990)
- Callees: InitializeCriticalSection

### CryptoLocker_2013.exe, Stage 8: C2 protocol and response handling

#### HexDigest: `0x00408a70`

Ghidra name `FUN_00408a70`, 102 bytes.

Formats 20 bytes as lowercase hexadecimal.

- Callers: BotId (0x0040fa20)
- Callees: none

#### Net_OnResponse: `0x0040f2e0`

Ghidra name `FUN_0040f2e0`, 214 bytes.

If the response's first field consists only of '0' characters (or is empty) the reply is flagged and ignored. If the first field equals "-1", requests uninstall (FUN_004018a0). Otherwise dispatches on the command id: 1 to FUN_0040f3d0, 2 to FUN_0040f660, 3 to FUN_0040f6b0, 4 to FUN_0040f790. Fields are NUL-separated.

- Callers: none direct; address held at 0x00413c50 (indirect call)
- Callees: Reply_Status (0x0040f660), lstrcmpA, Reply_KeyPair (0x0040f3d0), RequestUninstall (0x004018a0), Reply_Payment (0x0040f6b0), Reply_Activation (0x0040f790)

#### Reply_KeyPair: `0x0040f3d0`

Ghidra name `FUN_0040f3d0`, 648 bytes.

Command 1. Third field: PEM public key of 0x40 to 0x400 characters, decoded and converted to a PUBLICKEYBLOB. Fourth field: Bitcoin address of 27 to 34 characters, stored at VersionInfo +0x3f (zeroed if out of range). Writes VersionInfo and the REG_BINARY value PublicKey.

- Strings referenced: `"Software\CryptoLocker"`, `"PublicKey"`
- Callers: Net_OnResponse (0x0040f2e0)
- Callees: Config_Write (0x004104f0), LockState (0x00410350), Crypto_ImportSpki (0x00404720), Config_Read (0x00410370), Str_Length (0x0040c250), Str_LengthChecked (0x0040c3e0), RegSetValueExW, RegCloseKey, LocalFree, RegCreateKeyExW, CryptDestroyKey, ReleaseMutex, RegFlushKey, CryptReleaseContext, Crypto_ExportKey (0x004047c0), Str_CopyA (0x0040c310), HeapFree, Crypto_Release (0x00404690), Pem_Decode (0x00404ba0)

#### Reply_Status: `0x0040f660`

Ghidra name `FUN_0040f660`, 77 bytes.

Command 2. Passes the second field to FUN_0040fb70.

- Callers: Net_OnResponse (0x0040f2e0)
- Callees: SetDeadline (0x0040fb70)

#### Reply_Payment: `0x0040f6b0`

Ghidra name `FUN_0040f6b0`, 222 bytes.

Command 3. Second field must be 40 characters; stores it as the payment id (VersionInfo +0x13e) and signals the worker stop event.

- Callers: Net_OnResponse (0x0040f2e0)
- Callees: Config_Write (0x004104f0), ReleaseMutex, WaitForSingleObject, Config_Read (0x00410370), Str_CopyA (0x0040c310), Str_Length (0x0040c250), SetEvent

#### Reply_Activation: `0x0040f790`

Ghidra name `FUN_0040f790`, 639 bytes.

Command 4. Parses the second field. Zero or unparsable: no change. Positive: the third field must be a PEM private key that imports; writes REG_BINARY PrivateKey, shows page 4 and signals the worker. Negative, or a positive value without a usable key: sets the deadline from the third field, clears the payment fields (FUN_0040fc10), shows page 2 with the wrong-payment message and signals the worker.

- Strings referenced: `"Software\CryptoLocker"`, `"PrivateKey"`
- Callers: Net_OnResponse (0x0040f2e0)
- Callees: Window_ShowPage (0x0040b670), WaitForSingleObject, ClearPayment (0x0040fc10), RegSetValueExW, RegCloseKey, LocalFree, RegCreateKeyExW, ReleaseMutex, RegFlushKey, Crypto_ImportBlob (0x004046c0), Crypto_Release (0x00404690), SetDeadline (0x0040fb70), SetEvent, ParseInt (0x0040fd60), Pem_PrivateKey (0x00404c90)

#### BotId: `0x0040fa20`

Ghidra name `FUN_0040fa20`, 326 bytes.

Reads PublicKey, requires an 'RSA1' blob of length modulus + 0x14, reverses the modulus bytes and formats their SHA-1 as 40 lowercase hexadecimal characters (FUN_00408a70).

- Strings referenced: `"Software\CryptoLocker"`, `"PublicKey"`
- Callers: SubmitPayment (0x0040fce0), StatusPollerThread (0x0040ff70)
- Callees: ReleaseMutex, RegFlushKey, RegOpenKeyExW, HexDigest (0x00408a70), WaitForSingleObject, Reg_QueryAlloc (0x00409140), RegCloseKey, HeapFree, Hash_Sha1Buffer (0x00404e50)

#### SetDeadline: `0x0040fb70`

Ghidra name `FUN_0040fb70`, 155 bytes.

Parses an integer (FUN_0040fd60) and, if different, writes it to VersionInfo +0x08.

- Callers: Reply_Status (0x0040f660), Reply_Activation (0x0040f790)
- Callees: Config_Write (0x004104f0), ReleaseMutex, WaitForSingleObject, Config_Read (0x00410370), ParseInt (0x0040fd60)

#### ClearPayment: `0x0040fc10`

Ghidra name `FUN_0040fc10`, 111 bytes.

Zeroes 0x106 bytes from VersionInfo +0x62 (method, code, amount, payment id) and writes the record.

- Callers: Reply_Activation (0x0040f790)
- Callees: memset, Config_Write (0x004104f0), ReleaseMutex, WaitForSingleObject, Config_Read (0x00410370)

#### SubmitPayment: `0x0040fce0`

Ghidra name `FUN_0040fce0`, 123 bytes.

Command 3 with bid, method, code and amount.

- Strings referenced: `"method"`, `"code"`, `"amount"`
- Callers: WorkerThread (0x004033b0)
- Callees: BotId (0x0040fa20), Net_Submit (0x00407c00)

#### ParseInt: `0x0040fd60`

Ghidra name `FUN_0040fd60`, 106 bytes.

Signed decimal parser returning error flags.

- Callers: Reply_Activation (0x0040f790), SetDeadline (0x0040fb70)
- Callees: none

#### StatusPollerThread: `0x0040ff70`

Ghidra name `FUN_0040ff70`, 352 bytes.

Waits 900000 ms (15 minutes) or an event. Mode 2: queues command 2 with bid. Mode 4: queues command 4 with bid and pid. After queuing, waits for the reply event or shutdown.

- Callers: none direct; address held at 0x00413c94 (indirect call)
- Callees: WaitForMultipleObjects, EnterCriticalSection, BotId (0x0040fa20), Net_Submit (0x00407c00), LeaveCriticalSection

### CryptoLocker_2013.exe, Stage 9: Domain generation

#### DgaGenerate: `0x0040fdd0`

Ghidra name `FUN_0040fdd0`, 407 bytes.

n = index mod 1000. Seeds s1, s2, s3 from the UTC day, month and year+n; produces 12 to 15 lowercase letters 'a' to 'y' from three combined shift-register generators; appends the TLD at table 0x4119b4 index n mod 7 (com, net, biz, ru, org, co.uk, info).

- Callers: Net_DgaHost (0x0040ef80)
- Callees: none

### CryptoLocker_2013.exe, Stage 10: User interface

#### ShellOpen: `0x00401910`

Ghidra name `FUN_00401910`, 114 bytes.

ShellExecuteExW wrapper.

- Callers: Link_Open (0x00409da0), FileList_Open (0x0040e000)
- Callees: ShellExecuteExW, memset

#### Str_Trim: `0x00408bc0`

Ghidra name `FUN_00408bc0`, 188 bytes.

Trims surrounding white space.

- Callers: Payment_Submit (0x0040cfd0)
- Callees: memcpy, Str_LengthW (0x0040c2c0)

#### Clipboard_SetText: `0x00408d30`

Ghidra name `FUN_00408d30`, 209 bytes.

OpenClipboard, EmptyClipboard, GlobalAlloc, SetClipboardData, CloseClipboard.

- Callers: Link_Open (0x00409da0)
- Callees: memcpy, EmptyClipboard, GlobalUnlock, Str_LengthW (0x0040c2c0), SetClipboardData, GlobalFree, GlobalLock, GlobalAlloc, CloseClipboard, OpenClipboard

#### Link_OnClick: `0x00409b60`

Ghidra name `FUN_00409b60`, 244 bytes.

Handles the RichEdit link notification and passes the URL to FUN_00409da0.

- Callers: PageBase_OnMessage (0x00409850)
- Callees: HeapFree, Link_Open (0x00409da0), HeapAlloc, LeaveCriticalSection, GetProcessHeap, SendMessageW, EnterCriticalSection

#### Text_ContextMenu: `0x00409c60`

Ghidra name `FUN_00409c60`, 310 bytes.

Popup menu with Copy and Select all.

- Callers: PageBase_OnMessage (0x00409850)
- Callees: DestroyMenu, ClientToScreen, Menu_Track (0x00409690), AppendMenuW, SendMessageW, GetCaretPos, GetWindowRect, CreatePopupMenu

#### Link_Open: `0x00409da0`

Ghidra name `FUN_00409da0`, 705 bytes.

"viewfiles" opens the file-list dialog; "bitcoin:" links show a popup menu to open or copy the address; other links are opened with ShellExecuteExW.

- Strings referenced: `"viewfiles"`, `"bitcoin:"`, `"open"`
- Callers: Link_OnClick (0x00409b60)
- Callees: Clipboard_SetText (0x00408d30), HeapAlloc, AppendMenuW, StrCmpNW, GetProcessHeap, FileList_Show (0x0040e220), CreatePopupMenu, StrChrW, SetMenuDefaultItem, DestroyMenu, ShellOpen (0x00401910), GetCursorPos, TrackPopupMenu, LeaveCriticalSection, StrCmpW, Str_PrintfW (0x0040c410), EnterCriticalSection

#### Countdown_Timer: `0x0040a070`

Ghidra name `FUN_0040a070`, 759 bytes.

500 ms timer: reads the deadline (writing creation + 0x3f480 seconds, 72 hours, if it is zero), formats "%u : %02u : %02u" remaining, updates the date text (FUN_0040a660), raises the window once a minute and invalidates the controls.

- Strings referenced: `"Software\CryptoLocker"`, `"VersionInfo"`
- Callers: PageBase_OnMessage (0x00409850)
- Callees: RegOpenKeyExW, RegFlushKey, RegCloseKey, GetSystemTime, RegQueryValueExW, ReleaseMutex, UpdateWindow, memset, Scroll_Update (0x00407270), SystemTimeToFileTime, __aulldiv (0x00410a10), GetTickCount, WaitForSingleObject, Countdown_DateText (0x0040a660), Str_PrintfW (0x0040c410), Window_Raise (0x0040ba10), InvalidateRect

#### Countdown_DateText: `0x0040a660`

Ghidra name `FUN_0040a660`, 247 bytes.

Unix time to local date and time strings (GetDateFormatW, GetTimeFormatW).

- Callers: Countdown_Timer (0x0040a070)
- Callees: GetDateFormatW, FileTimeToLocalFileTime, __allmul (0x004109d0), FileTimeToSystemTime, GetTimeFormatW, Str_PrintfW (0x0040c410)

#### Page_LoadRtf: `0x0040a760`

Ghidra name `FUN_0040a760`, 1153 bytes.

Loads an RTF resource, replaces %AMOUNT_USD% (300), %AMOUNT_EUR% (300), %AMOUNT_BTC% (2) and %BITCOIN_ADDRESS% (VersionInfo +0x3f), and streams it into the RichEdit control with link handling.

- Strings referenced: `"%AMOUNT_USD%"`, `"%AMOUNT_EUR%"`, `"%AMOUNT_BTC%"`, `"Software\CryptoLocker"`, `"VersionInfo"`, `"%BITCOIN_ADDRESS%"`
- Callers: Main_Init (0x0040cc20), Payment_SelectMethod (0x0040d430)
- Callees: RegOpenKeyExW, RegFlushKey, LoadResource, Heap_Duplicate (0x0040c8f0), RegQueryValueExW, SendMessageW, GetDeviceCaps, Str_ReplaceAll (0x0040ca00), memset, SystemTimeToFileTime, ReleaseDC, __aulldiv (0x00410a10), ShowWindow, WaitForSingleObject, Ordinal_410, LockResource, RegCloseKey, Str_Length (0x0040c250), GetSystemTime, GetDlgItem, SizeofResource, GetDC, ReleaseMutex, FindResourceExW, HeapFree

#### Window_OnMessage: `0x0040b2d0`

Ghidra name `FUN_0040b2d0`, 270 bytes.

Sets the title "CryptoLocker" and icon 101; on WM_CLOSE shows the message box "I'll be back!" with caption "Attention!"; forwards private messages 0x8102 to 0x8105 to FUN_0040b420.

- Callers: none direct; address held at 0x00412708 (indirect call)
- Callees: MessageBoxW, SetWindowTextW, Window_OnPrivate (0x0040b420), SendMessageW, Window_SetIcon (0x0040b3e0)

#### Window_OnPrivate: `0x0040b420`

Ghidra name `FUN_0040b420`, 253 bytes.

Handles 0x8102 to 0x8105: message box, page switch and quit.

- Callers: Window_OnMessage (0x0040b2d0)
- Callees: InSendMessage, PostQuitMessage, Str_LengthW (0x0040c2c0), MessageBoxIndirectW, Window_ShowPage (0x0040b670), Str_CopyW (0x0040c370)

#### Window_Create: `0x0040b5a0`

Ghidra name `FUN_0040b5a0`, 205 bytes.

RegisterClassExW "MainWindow" (WndProc FUN_0040bd60) and CreateWindowExW with extended style 0x40000 and style 0x2c80000.

- Strings referenced: `"MainWindow"`
- Callers: SelectRoleAndRun (0x00401990)
- Callees: CreateWindowExW, RegisterClassExW

#### Window_ShowPage: `0x0040b670`

Ghidra name `FUN_0040b670`, 904 bytes.

Switches pages, marshalling to the UI thread with SendMessageW: 0 none; 1 main page (dialog 101, FUN_0040cc90); 2 payment page (dialog 102, FUN_0040d880); 3 waiting or progress page (dialog 103, FUN_0040e560); 4 decryption page (dialog 104, FUN_0040b0a0). Loads RCDATA 101 and 102 as bitmaps, sizes, centres and shows the window, and brings it to the foreground.

- Callers: App_Teardown (0x00401610), Reply_Activation (0x0040f790), Payment_Submit (0x0040cfd0), Main_OnNext (0x0040cc70), Window_OnPrivate (0x0040b420), Payment_OnBack (0x0040d410), WorkerThread (0x004033b0)
- Callees: MonitorFromPoint, HeapAlloc, IsWindowVisible, GetProcessHeap, Window_PlaceOnMonitor (0x0040bff0), SendMessageW, Window_MessageBox (0x0040ba90), UpdateWindow, Wait_Create (0x0040e560), Main_Create (0x0040cc90), GetClientRect, LeaveCriticalSection, Payment_Create (0x0040d880), Decrypt_Create (0x0040b0a0), ShowWindow, Window_RefreshSize (0x00407300), GetCurrentThreadId, Bitmap_FromResource (0x0040bb20), ReplyMessage, Window_Raise (0x0040ba10), EnterCriticalSection

#### Window_Raise: `0x0040ba10`

Ghidra name `FUN_0040ba10`, 119 bytes.

SetForegroundWindow and FlashWindowEx. Called on page changes and once a minute by the countdown.

- Callers: Countdown_Timer (0x0040a070), Window_ShowPage (0x0040b670)
- Callees: GetForegroundWindow, GetParent, FlashWindowEx, SetForegroundWindow

#### Window_MessageBox: `0x0040ba90`

Ghidra name `FUN_0040ba90`, 134 bytes.

Shows a MessageBoxIndirectW on the UI thread.

- Callers: Window_ShowPage (0x0040b670)
- Callees: MessageBoxIndirectW, SendMessageW, GetCurrentThreadId

#### Window_Proc: `0x0040bd60`

Ghidra name `FUN_0040bd60`, 118 bytes.

Stores the object pointer with SetWindowLongW and routes messages to the object, else DefWindowProcW.

- Callers: none direct; address held at 0x0040b5c6 (indirect call)
- Callees: GetWindowLongW, SetWindowLongW, DefWindowProcW

#### Payment_Submit: `0x0040cfd0`

Ghidra name `FUN_0040cfd0`, 1078 bytes.

Reads the entered code, trims it, requires more than 8 characters, all in 0x20 to 0x7E, at most 0x45; asks for confirmation; stores method, code and amount in VersionInfo, signals the worker and shows page 3.

- Callers: none direct; address held at 0x00412944 (indirect call)
- Callees: GetWindowTextW, Config_Write (0x004104f0), Config_Read (0x00410370), ReleaseMutex, SendMessageW, Window_ShowPage (0x0040b670), SetEvent, memset, SetWindowTextW, Str_Trim (0x00408bc0), MessageBoxIndirectW, WaitForSingleObject, GetCurrentThreadId, Str_CopyW (0x0040c370), Str_PrintfW (0x0040c410), SetFocus

#### FileList_Proc: `0x0040dba0`

Ghidra name `FUN_0040dba0`, 363 bytes.

Dialog procedure of the file list.

- Callers: Thunk_E357 (0x0040e357)
- Callees: HeapFree, FileList_Icons (0x0040df60), FileList_Open (0x0040e000), FileList_Resize (0x0040def0), EndDialog, FileList_Init (0x0040dd10)

#### FileList_Init: `0x0040dd10`

Ghidra name `FUN_0040dd10`, 468 bytes.

Sets up the list view (explorer theme, columns Name and Location) and fills it.

- Strings referenced: `"Explorer"`
- Callers: FileList_Proc (0x0040dba0)
- Callees: GetParent, GetWindowLongW, SetWindowTheme, GetSystemMetrics, SetWindowTextW, GetDlgItem, SetWindowLongW, SendMessageW, SetFocus, GetWindowRect, FileList_Fill (0x0040e0a0), Window_PlaceOnRect (0x0040bdf0)

#### FileList_Resize: `0x0040def0`

Ghidra name `FUN_0040def0`, 103 bytes.

Resizes the list with the dialog.

- Callers: FileList_Proc (0x0040dba0)
- Callees: SetWindowPos, GetClientRect, SendMessageW

#### FileList_Icons: `0x0040df60`

Ghidra name `FUN_0040df60`, 147 bytes.

System image list through SHGetFileInfoW.

- Callers: FileList_Proc (0x0040dba0)
- Callees: memset, SendMessageW, SHGetFileInfoW

#### FileList_Open: `0x0040e000`

Ghidra name `FUN_0040e000`, 156 bytes.

Opens or explores the selected file or folder.

- Strings referenced: `"explore"`, `"open"`
- Callers: FileList_Proc (0x0040dba0)
- Callees: ShellOpen (0x00401910), SendMessageW, PathRemoveFileSpecW, Str_CopyW (0x0040c370)

#### FileList_Fill: `0x0040e0a0`

Ghidra name `FUN_0040e0a0`, 376 bytes.

Enumerates the Files registry key into the list view.

- Callers: FileList_Init (0x0040dd10)
- Callees: HeapFree, PathFindFileNameW, RegFlushKey, RegCloseKey, memset, Str_DupW (0x00408ae0), Files_Open (0x00410670), ReleaseMutex, SendMessageW, Files_Enum (0x00410770), PathRemoveFileSpecW

#### FileList_Show: `0x0040e220`

Ghidra name `FUN_0040e220`, 110 bytes.

Creates dialog 105.

- Callers: Link_Open (0x00409da0)
- Callees: none

| Address | Name (Ghidra name) | Actions | Callers | Callees |
|---|---|---|---|---|
| `0x00405bd0` | Ui_CreateFont (`FUN_00405bd0`) | CreateFontIndirectW for a named font. | Page_Layout (0x00405dc0) | CreateFontIndirectW, Str_CopyW (0x0040c370) |
| `0x00405c40` | Bitmap_Dispose (`FUN_00405c40`) | GdipDisposeImage and GdipFree. | Bitmap_FromResource (0x0040bb20) | GdipDisposeImage, GdipFree |
| `0x00405c70` | Bitmap_Clone (`FUN_00405c70`) | GdipCloneImage into a new wrapper. | none found by Ghidra | GdipCloneImage, GdipAlloc |
| `0x00405cc0` | Page_OnMessage (`FUN_00405cc0`) | Message handler of the page dialogs: scroll messages, WM_INITDIALOG, WM_PAINT, WM_CTLCOLOREDIT, WM_CTLCOLORDLG and owner-drawn buttons (WM_DRAWITEM). | PageBase_OnMessage (0x00409850), Thunk_PageOnMessage (0x004067dc) | Scroll_Dispatch (0x00406bd0), Page_DrawButton (0x004062f0), Page_CtlColor (0x00406250), Page_Paint (0x00406010) |
| `0x00405dc0` | Page_Layout (`FUN_00405dc0`) | Sets control texts and fonts, positions controls (MoveWindow) and configures the scroll range. | PageBase_Init (0x004099a0) | SetScrollInfo, SendMessageW, GetDlgItem, MoveWindow, CreateFontIndirectW, SetWindowTextW, Ordinal_410, Ui_CreateFont (0x00405bd0), Str_CopyW (0x0040c370) |
| `0x00406010` | Page_Paint (`FUN_00406010`) | Double-buffered painting of text and background (BeginPaint, DrawTextW, AlphaBlend). | Page_OnMessage (0x00405cc0) | AlphaBlend, SelectObject, SetTextColor, SetBkMode, EndPaint, CreateCompatibleDC, DeleteDC, GetScrollInfo, BeginPaint, IntersectRect, DrawTextW |
| `0x00406250` | Page_CtlColor (`FUN_00406250`) | Text and background colours for edit controls (WM_CTLCOLOREDIT). | Page_OnMessage (0x00405cc0) | CreateSolidBrush, GetDlgCtrlID, SetTextColor, SetBkColor |
| `0x004062f0` | Page_DrawButton (`FUN_004062f0`) | Owner-drawn button rendering with focus rectangle. | Page_OnMessage (0x00405cc0) | AlphaBlend, DrawFocusRect, SelectObject, GetParent, GetClientRect, GetWindowRect, CreateCompatibleDC, DeleteDC, GetScrollInfo, ScreenToClient |
| `0x00406480` | Edit_SubclassProc (`FUN_00406480`) | Subclass procedure forwarding key messages to FUN_00407140. | none direct; address held at 0x00405e26 (indirect call) | Ordinal_413, Scroll_ByKey (0x00407140) |
| `0x004064d0` | Page_Default1 (`FUN_004064d0`) | Virtual method returning 1. | none direct; address held at 0x00412440, 0x00412688, 0x004126e4 (indirect call) | none |
| `0x004064e0` | Page_DefaultVoid (`FUN_004064e0`) | Empty virtual method. | none direct; address held at 0x00412444 (indirect call) | none |
| `0x004064f0` | Page_Default2 (`FUN_004064f0`) | Virtual method returning 1. | none direct; address held at 0x00412448 (indirect call) | none |
| `0x00406500` | Page_Construct (`FUN_00406500`) | Base page constructor. | Dialog_Construct (0x0040abf0) | none |
| `0x004065b0` | Page_DeletingDtor (`FUN_004065b0`) | Destructor with window destruction and HeapFree. | none direct; address held at 0x004067d7 (indirect call) | DestroyWindow, HeapFree, Page_Destroy (0x00406610) |
| `0x00406610` | Page_Destroy (`FUN_00406610`) | Destroys child windows, brushes and bitmaps of a page. | Decrypt_Destroy (0x0040acb0), Dialog_DestroyC (0x0040d9f0), Dialog_DestroyB (0x0040cda0), Dialog_DestroyA (0x0040b1c0), Page_DeletingDtor (0x004065b0), Dialog_DestroyE (0x0040e620) | DestroyWindow, EndDialog, DeleteObject, HeapFree |
| `0x00406720` | Page_SetBackground (`FUN_00406720`) | Creates the background brush and bitmap from a GDI+ image. | Dialog_BackgroundA (0x0040b250), Dialog_BackgroundB (0x0040ce20), Dialog_BackgroundE (0x0040e6a0), Dialog_BackgroundC (0x0040db20) | CreateSolidBrush, Heap_AllocArray (0x0040c800), GdipCreateHBITMAPFromBitmap, GetObjectW |
| `0x004067d4` | Thunk_PageDtor (`FUN_004067d4`) | Adjustor thunk to FUN_004065b0. | none found by Ghidra | none |
| `0x004067dc` | Thunk_PageOnMessage (`FUN_004067dc`) | Adjustor thunk to FUN_00405cc0. | none direct; address held at 0x0041244c (indirect call) | Page_OnMessage (0x00405cc0) |
| `0x004067f0` | RichText_SubclassProc (`FUN_004067f0`) | Control subclass procedure that suppresses selected keyboard, mouse, wheel, text and context-menu messages according to flag bits. | none direct; address held at 0x0040a7fd (indirect call) | GetWindowLongW, GetKeyState, GetParent, SendMessageW, Ordinal_413 |
| `0x00406b40` | RichText_Dtor (`FUN_00406b40`) | Destructor. | none found by Ghidra | DestroyWindow, HeapFree |
| `0x00406b90` | Stream_ReadCallback (`FUN_00406b90`) | Copies the next block of a memory buffer for RichEdit streaming. | none direct; address held at 0x0040ab21 (indirect call) | memcpy |
| `0x00406bd0` | Scroll_Dispatch (`FUN_00406bd0`) | Routes WM_HSCROLL, WM_VSCROLL, WM_SIZE, WM_KEYDOWN and WM_MOUSEWHEEL to virtual methods. | Thunk_ScrollDispatch (0x00407372), Page_OnMessage (0x00405cc0) | none |
| `0x00406cb0` | Scroll_HandlerA (`FUN_00406cb0`) | Scroll virtual method calling FUN_00406f90. | none direct; address held at 0x00412480, 0x00412428, 0x00412670 (indirect call) | Scroll_By (0x00406f90) |
| `0x00406cd0` | Scroll_HandlerB (`FUN_00406cd0`) | Scroll virtual method calling FUN_00406f90. | none direct; address held at 0x00412484, 0x0041242c, 0x00412674 (indirect call) | Scroll_By (0x00406f90) |
| `0x00406cf0` | Scroll_OnSize (`FUN_00406cf0`) | Recomputes scroll information after a resize. | none direct; address held at 0x00412488, 0x00412430, 0x00412678 (indirect call) | ScrollWindowEx, SetScrollInfo, UpdateWindow, GetScrollInfo |
| `0x00406ec0` | Scroll_OnKey (`FUN_00406ec0`) | Calls FUN_00407140. | none direct; address held at 0x0041248c, 0x00412434, 0x0041267c (indirect call) | Scroll_ByKey (0x00407140) |
| `0x00406ee0` | Scroll_OnWheel (`FUN_00406ee0`) | Mouse-wheel scrolling (SystemParametersInfoW). | PageBase_OnWheel (0x00409a70) | Scroll_By (0x00406f90), GetScrollInfo, SystemParametersInfoW |
| `0x00406f90` | Scroll_By (`FUN_00406f90`) | ScrollWindowEx and SetScrollInfo. | Scroll_HandlerA (0x00406cb0), Scroll_HandlerB (0x00406cd0), Scroll_OnWheel (0x00406ee0) | ScrollWindowEx, SetScrollInfo, UpdateWindow, GetScrollInfo |
| `0x004070f0` | Scroll_Dtor (`FUN_004070f0`) | Destructor. | none direct; address held at 0x0040737d (indirect call) | DestroyWindow, HeapFree |
| `0x00407140` | Scroll_ByKey (`FUN_00407140`) | Translates navigation keys into scroll messages. | Edit_SubclassProc (0x00406480), Scroll_OnKey (0x00406ec0) | GetKeyState, SendMessageW, GetScrollInfo |
| `0x00407270` | Scroll_Update (`FUN_00407270`) | Reads scroll information and offsets a rectangle for redraw. | Payment_SelectMethod (0x0040d430), Countdown_Timer (0x0040a070), Wait_Tick (0x0040e450), Decrypt_OnProgress (0x0040af20) | GetScrollInfo |
| `0x00407300` | Window_RefreshSize (`FUN_00407300`) | Resizes the window by the scroll-bar metrics and back with SetWindowPos; the position is not changed. | Window_ShowPage (0x0040b670) | GetSystemMetrics, SetWindowPos |
| `0x00407372` | Thunk_ScrollDispatch (`FUN_00407372`) | Adjustor thunk to FUN_00406bd0. | none direct; address held at 0x00412478 (indirect call) | Scroll_Dispatch (0x00406bd0) |
| `0x0040737a` | Thunk_ScrollDtor (`FUN_0040737a`) | Adjustor thunk to FUN_004070f0. | none found by Ghidra | none |
| `0x00409650` | Menu_Dtor (`FUN_00409650`) | DestroyMenu and HeapFree. | none direct; address held at 0x004125c4 (indirect call) | DestroyMenu, HeapFree |
| `0x00409690` | Menu_Track (`FUN_00409690`) | GetCursorPos and TrackPopupMenu. | Text_ContextMenu (0x00409c60) | GetCursorPos, TrackPopupMenu |
| `0x004096f0` | Brush_Clone (`FUN_004096f0`) | GdipCloneBrush wrapper. | none found by Ghidra | GdipAlloc, GdipDeleteBrush, GdipCloneBrush |
| `0x00409750` | Brush_Delete (`FUN_00409750`) | GdipDeleteBrush wrapper. | none direct; address held at 0x00412668 (indirect call) | GdipFree, GdipDeleteBrush |
| `0x00409780` | Gdi_DrawString (`FUN_00409780`) | GdipDrawString wrapper. | Button_Paint (0x0040a370) | GdipDrawString |
| `0x004097e0` | Gdi_FontFromControl (`FUN_004097e0`) | GDI+ font from the control's logical font. | Button_Paint (0x0040a370) | GetObjectA, GdipCreateFontFromDC, GdipCreateFontFromLogfontA |
| `0x00409850` | PageBase_OnMessage (`FUN_00409850`) | Common page message routing (links, context menu, scrolling, timers). | Decrypt_OnMessage (0x0040ad40), Wait_OnMessage (0x0040e370), Payment_OnMessage (0x0040cea0), Thunk_Ad2b (0x0040ad2b), Thunk_Ce8c (0x0040ce8c) | Text_ContextMenu (0x00409c60), PageBase_OnWheel (0x00409a70), Page_OnMessage (0x00405cc0), Link_OnClick (0x00409b60), Countdown_Timer (0x0040a070) |
| `0x004099a0` | PageBase_Init (`FUN_004099a0`) | Page initialisation (layout and optional SetTimer). | Decrypt_Init (0x0040ada0), Payment_Init (0x0040cf10), Main_Init (0x0040cc20), Wait_Init (0x0040e3d0) | SetTimer, Page_Layout (0x00405dc0) |
| `0x00409a70` | PageBase_OnWheel (`FUN_00409a70`) | Forwards wheel messages over the text control. | PageBase_OnMessage (0x00409850) | GetWindowLongW, Scroll_OnWheel (0x00406ee0), GetDlgItem, SendMessageW, GetWindowRect |
| `0x00409b50` | PageBase_Default (`FUN_00409b50`) | Virtual method returning 1. | none direct; address held at 0x00412694, 0x00412698, 0x004126f0 (indirect call) | none |
| `0x0040a370` | Button_Paint (`FUN_0040a370`) | GDI+ drawing of a captioned button, including logo buttons. | none direct; address held at 0x0041268c, 0x004126e8, 0x00412780 (indirect call) | GdipDrawImageRectI, GdipCreateSolidFill, CreateCompatibleDC, Gdi_FontFromControl (0x004097e0), Gdi_DrawString (0x00409780), GetDC, DeleteDC, GdipDeleteStringFormat, GdipSetStringFormatAlign, SelectObject, StrCmpIW, GetClassNameW, ReleaseDC, GdipDeleteGraphics, GdipSetStringFormatLineAlign, GdipDeleteFont, GdipDeleteBrush, GdipCreateFromHDC, GdipCreateStringFormat, GdipSetStringFormatHotkeyPrefix |
| `0x0040a5f0` | Main_ResolveText (`FUN_0040a5f0`) | Maps control identifiers 0x3eb and 0x3ec and string indices to text pointers. | Payment_DrawLogo (0x0040d560) | none |
| `0x0040a650` | Main_Noop (`FUN_0040a650`) | Empty virtual method. | none direct; address held at 0x0041269c, 0x00412790, 0x0041294c (indirect call) | none |
| `0x0040abf0` | Dialog_Construct (`FUN_0040abf0`) | Common dialog-page constructor. | Wait_Create (0x0040e560), Main_Create (0x0040cc90), Payment_Create (0x0040d880), Decrypt_Create (0x0040b0a0) | memset, Page_Construct (0x00406500) |
| `0x0040ac70` | Decrypt_DeletingDtor (`FUN_0040ac70`) | Destructor wrapper. | none direct; address held at 0x0040ad36 (indirect call) | HeapFree, Decrypt_Destroy (0x0040acb0) |
| `0x0040acb0` | Decrypt_Destroy (`FUN_0040acb0`) | Destroys the decryption page. | Decrypt_DeletingDtor (0x0040ac70) | DestroyWindow, Page_Destroy (0x00406610) |
| `0x0040ad2b` | Thunk_Ad2b (`FUN_0040ad2b`) | Adjustor thunk to FUN_00409850. | none direct; address held at 0x004126a4 (indirect call) | PageBase_OnMessage (0x00409850) |
| `0x0040ad33` | Thunk_Ad33 (`FUN_0040ad33`) | Adjustor thunk to FUN_0040ac70. | none found by Ghidra | none |
| `0x0040ad40` | Decrypt_OnMessage (`FUN_0040ad40`) | On timer 0x3ed calls FUN_0040af20; other messages go to FUN_00409850. | Thunk_B2b4 (0x0040b2b4) | Decrypt_OnProgress (0x0040af20), PageBase_OnMessage (0x00409850) |
| `0x0040ada0` | Decrypt_Init (`FUN_0040ada0`) | Decryption page initialisation with timer and progress bar. | none direct; address held at 0x004126e0 (indirect call) | GetWindowLongW, SetTimer, PageBase_Init (0x004099a0), GetDlgItem, SetWindowLongW, SendMessageW |
| `0x0040aee0` | Decrypt_SetProgress (`FUN_0040aee0`) | Copies the supplied string, if any, into the page buffer (260 characters), sets a redraw flag and stores the percentage byte. | none direct; address held at 0x004126f8 (indirect call) | Str_CopyW (0x0040c370) |
| `0x0040af20` | Decrypt_OnProgress (`FUN_0040af20`) | Redraws the file name when flagged and updates the progress bar (marquee style for value 0xFF). | Decrypt_OnMessage (0x0040ad40) | GetWindowLongW, Scroll_Update (0x00407270), SetWindowLongW, SendMessageW, InvalidateRect |
| `0x0040b020` | Decrypt_ResolveText (`FUN_0040b020`) | Maps control identifiers and string indices to text. | none direct; address held at 0x004126ec (indirect call) | none |
| `0x0040b0a0` | Decrypt_Create (`FUN_0040b0a0`) | Constructor of the decryption page (dialog 104). | Window_ShowPage (0x0040b670) | Dialog_Construct (0x0040abf0) |
| `0x0040b150` | Dialog_DtorA (`FUN_0040b150`) | Destructor wrapper. | none direct; address held at 0x0040b2bf (indirect call) | DestroyWindow, HeapFree, Dialog_DestroyA (0x0040b1c0) |
| `0x0040b1c0` | Dialog_DestroyA (`FUN_0040b1c0`) | Page destruction. | Dialog_DtorA (0x0040b150) | DestroyWindow, Page_Destroy (0x00406610) |
| `0x0040b250` | Dialog_BackgroundA (`FUN_0040b250`) | Sets the background (FUN_00406720) and creates dialog 104 (CreateDialogParamW). | none direct; address held at 0x004126fc (indirect call) | Page_SetBackground (0x00406720) |
| `0x0040b2b4` | Thunk_B2b4 (`FUN_0040b2b4`) | Adjustor thunk to FUN_0040ad40. | none direct; address held at 0x00412700 (indirect call) | Decrypt_OnMessage (0x0040ad40) |
| `0x0040b2bc` | Thunk_B2bc (`FUN_0040b2bc`) | Adjustor thunk to FUN_0040b150. | none found by Ghidra | none |
| `0x0040b3e0` | Window_SetIcon (`FUN_0040b3e0`) | SendMessageW WM_SETICON. | Window_OnMessage (0x0040b2d0) | SendMessageW |
| `0x0040b530` | Window_Dtor (`FUN_0040b530`) | Destructor. | none found by Ghidra | DestroyWindow, HeapFree |
| `0x0040bb20` | Bitmap_FromResource (`FUN_0040bb20`) | FindResourceExW, LoadResource and GdipCreateBitmapFromStream for RCDATA. | Payment_LoadLogos (0x0040d6a0), Window_ShowPage (0x0040b670) | LockResource, GdipAlloc, Ordinal_12, LoadResource, SizeofResource, Bitmap_Dispose (0x00405c40), GdipCreateBitmapFromStream, FindResourceExW |
| `0x0040bbf0` | Com_Release (`FUN_0040bbf0`) | HeapFree and CoUninitialize. | none direct; address held at 0x00412744 (indirect call) | HeapFree, CoUninitialize |
| `0x0040bc40` | Page_DlgProc (`FUN_0040bc40`) | Dialog procedure: stores the object pointer and routes messages. | none direct; address held at 0x0040b288, 0x0040ce58, 0x0040e6d5 (indirect call) | GetWindowLongW, SetWindowLongW |
| `0x0040bcc0` | Dialog_DeletingDtor (`FUN_0040bcc0`) | Destructor wrapper. | none found by Ghidra | HeapFree, Dialog_Destroy (0x0040bcf0) |
| `0x0040bcf0` | Dialog_Destroy (`FUN_0040bcf0`) | EndDialog or DestroyWindow. | Dialog_DeletingDtor (0x0040bcc0) | DestroyWindow, EndDialog |
| `0x0040bde0` | Window_Default (`FUN_0040bde0`) | Virtual method returning a constant. | none direct; address held at 0x00412454, 0x00412748 (indirect call) | none |
| `0x0040bdf0` | Window_PlaceOnRect (`FUN_0040bdf0`) | Sizes and positions a window within a rectangle. | Window_PlaceOnMonitor (0x0040bff0), FileList_Init (0x0040dd10) | GetWindowLongW, GetClientRect, GetSystemMetrics, SetWindowPos, GetWindowRect, AdjustWindowRectEx |
| `0x0040bff0` | Window_PlaceOnMonitor (`FUN_0040bff0`) | MonitorFromWindow, GetMonitorInfoW and FUN_0040bdf0. | Window_ShowPage (0x0040b670) | GetMonitorInfoW, MonitorFromWindow, Window_PlaceOnRect (0x0040bdf0) |
| `0x0040ca00` | Str_ReplaceAll (`FUN_0040ca00`) | Replaces all occurrences of a placeholder in a buffer. | Page_LoadRtf (0x0040a760) | HeapFree, memcpy, HeapAlloc, HeapReAlloc, Heap_Resize (0x0040c860), LeaveCriticalSection, GetProcessHeap, Mem_Find (0x0040cb80), EnterCriticalSection, memmove |
| `0x0040cb80` | Mem_Find (`FUN_0040cb80`) | Returns the first occurrence of a byte sequence in a buffer, or null. | Str_ReplaceAll (0x0040ca00) | none |
| `0x0040cc20` | Main_Init (`FUN_0040cc20`) | Initialises the main page and loads RTF 103. | none direct; address held at 0x00412778 (indirect call) | PageBase_Init (0x004099a0), SendMessageW, Page_LoadRtf (0x0040a760) |
| `0x0040cc70` | Main_OnNext (`FUN_0040cc70`) | "Next &gt;&gt;": shows page 2. | none direct; address held at 0x00412788 (indirect call) | Window_ShowPage (0x0040b670) |
| `0x0040cc90` | Main_Create (`FUN_0040cc90`) | Constructor of the main page (dialog 101). | Window_ShowPage (0x0040b670) | Dialog_Construct (0x0040abf0) |
| `0x0040cd30` | Dialog_DtorB (`FUN_0040cd30`) | Destructor wrapper. | none direct; address held at 0x0040ce87 (indirect call) | DestroyWindow, Dialog_DestroyB (0x0040cda0), HeapFree |
| `0x0040cda0` | Dialog_DestroyB (`FUN_0040cda0`) | Page destruction. | Dialog_DtorB (0x0040cd30) | DestroyWindow, Page_Destroy (0x00406610) |
| `0x0040ce20` | Dialog_BackgroundB (`FUN_0040ce20`) | Sets the background and creates dialog 101 (CreateDialogParamW). | none direct; address held at 0x00412794 (indirect call) | Page_SetBackground (0x00406720) |
| `0x0040ce84` | Thunk_Ce84 (`FUN_0040ce84`) | Adjustor thunk to FUN_0040cd30. | none found by Ghidra | none |
| `0x0040ce8c` | Thunk_Ce8c (`FUN_0040ce8c`) | Adjustor thunk to FUN_00409850. | none direct; address held at 0x00412798 (indirect call) | PageBase_OnMessage (0x00409850) |
| `0x0040cea0` | Payment_OnMessage (`FUN_0040cea0`) | Handles the payment-method selection and forwards other messages. | Thunk_Db84 (0x0040db84) | PageBase_OnMessage (0x00409850), Payment_SelectMethod (0x0040d430) |
| `0x0040cf10` | Payment_Init (`FUN_0040cf10`) | Initialises the payment page, method buttons and edit control. | none direct; address held at 0x00412934 (indirect call) | PageBase_Init (0x004099a0), GetDlgItem, Payment_LoadLogos (0x0040d6a0), SendMessageW, SetFocus |
| `0x0040d410` | Payment_OnBack (`FUN_0040d410`) | "&lt;&lt; Back": shows page 1. | none direct; address held at 0x00412948 (indirect call) | Window_ShowPage (0x0040b670) |
| `0x0040d430` | Payment_SelectMethod (`FUN_0040d430`) | Switches the RTF text, labels and fields for the selected method (table 0x411c90). | Payment_OnMessage (0x0040cea0) | SetWindowTextW, Scroll_Update (0x00407270), ShowWindow, SendMessageW, Page_LoadRtf (0x0040a760), UpdateWindow, Payment_ShowFields (0x0040d7b0), InvalidateRect |
| `0x0040d560` | Payment_DrawLogo (`FUN_0040d560`) | Draws a method logo (AlphaBlend). | none direct; address held at 0x00412940 (indirect call) | Main_ResolveText (0x0040a5f0), CreateCompatibleDC, AlphaBlend, DeleteDC, SelectObject |
| `0x0040d6a0` | Payment_LoadLogos (`FUN_0040d6a0`) | Fills the payment-method list with 4 entries and creates their logo bitmaps from RCDATA 2000, 2002, 2003 and 2004. | Payment_Init (0x0040cf10) | GdipGetImageWidth, GdipGetImageHeight, GdipCreateHBITMAPFromBitmap, SendMessageW, Bitmap_FromResource (0x0040bb20) |
| `0x0040d7b0` | Payment_ShowFields (`FUN_0040d7b0`) | Shows or hides controls and fills the currency list. | Payment_SelectMethod (0x0040d430) | ShowWindow, SendMessageW |
| `0x0040d880` | Payment_Create (`FUN_0040d880`) | Constructor of the payment page (dialog 102). | Window_ShowPage (0x0040b670) | Dialog_Construct (0x0040abf0), memset |
| `0x0040d980` | Dialog_DtorC (`FUN_0040d980`) | Destructor wrapper. | none direct; address held at 0x0040db8f (indirect call) | DestroyWindow, HeapFree, Dialog_DestroyC (0x0040d9f0) |
| `0x0040d9f0` | Dialog_DestroyC (`FUN_0040d9f0`) | Payment page destruction. | Dialog_DtorC (0x0040d980) | DestroyWindow, DeleteObject, Page_Destroy (0x00406610) |
| `0x0040db20` | Dialog_BackgroundC (`FUN_0040db20`) | Sets the background and creates dialog 102 (CreateDialogParamW). | none direct; address held at 0x00412950 (indirect call) | Page_SetBackground (0x00406720) |
| `0x0040db84` | Thunk_Db84 (`FUN_0040db84`) | Adjustor thunk to FUN_0040cea0. | none direct; address held at 0x0041295c (indirect call) | Payment_OnMessage (0x0040cea0) |
| `0x0040db8c` | Thunk_Db8c (`FUN_0040db8c`) | Adjustor thunk to FUN_0040d980. | none found by Ghidra | none |
| `0x0040e290` | Dialog_DtorD (`FUN_0040e290`) | Destructor wrapper. | none direct; address held at 0x0040e362 (indirect call) | DestroyWindow, HeapFree, Dialog_DestroyD (0x0040e2f0) |
| `0x0040e2f0` | Dialog_DestroyD (`FUN_0040e2f0`) | File-list dialog destruction. | Dialog_DtorD (0x0040e290) | DestroyWindow, EndDialog |
| `0x0040e357` | Thunk_E357 (`FUN_0040e357`) | Adjustor thunk to FUN_0040dba0. | none direct; address held at 0x00412990 (indirect call) | FileList_Proc (0x0040dba0) |
| `0x0040e35f` | Thunk_E35f (`FUN_0040e35f`) | Adjustor thunk to a destructor. | none found by Ghidra | none |
| `0x0040e370` | Wait_OnMessage (`FUN_0040e370`) | On timer 0x3ed calls FUN_0040e450; other messages go to FUN_00409850. | Thunk_E701 (0x0040e701) | Wait_Tick (0x0040e450), PageBase_OnMessage (0x00409850) |
| `0x0040e3d0` | Wait_Init (`FUN_0040e3d0`) | Initialises the waiting page and its animation timer. | none direct; address held at 0x004129b4 (indirect call) | SetTimer, PageBase_Init (0x004099a0) |
| `0x0040e450` | Wait_Tick (`FUN_0040e450`) | Redraws the animated area. | Wait_OnMessage (0x0040e370) | Scroll_Update (0x00407270), UpdateWindow, InvalidateRect |
| `0x0040e4a0` | Wait_ResolveText (`FUN_0040e4a0`) | Builds the animated dot string (1 to 5 groups) and maps text identifiers. | none direct; address held at 0x004129c0 (indirect call) | none |
| `0x0040e560` | Wait_Create (`FUN_0040e560`) | Constructor of the waiting page (dialog 103). | Window_ShowPage (0x0040b670) | Dialog_Construct (0x0040abf0) |
| `0x0040e5e0` | Dialog_DtorE (`FUN_0040e5e0`) | Destructor wrapper. | none direct; address held at 0x0040e70c (indirect call) | HeapFree, Dialog_DestroyE (0x0040e620) |
| `0x0040e620` | Dialog_DestroyE (`FUN_0040e620`) | Page destruction. | Dialog_DtorE (0x0040e5e0) | DestroyWindow, Page_Destroy (0x00406610) |
| `0x0040e6a0` | Dialog_BackgroundE (`FUN_0040e6a0`) | Sets the background and creates dialog 103 (CreateDialogParamW). | none direct; address held at 0x004129d0 (indirect call) | Page_SetBackground (0x00406720) |
| `0x0040e701` | Thunk_E701 (`FUN_0040e701`) | Adjustor thunk to FUN_0040e370. | none direct; address held at 0x004129dc (indirect call) | Wait_OnMessage (0x0040e370) |
| `0x0040e709` | Thunk_E709 (`FUN_0040e709`) | Adjustor thunk to FUN_0040e5e0. | none found by Ghidra | none |

### CryptoLocker_2013.exe, Stage 11: Language selection and process helpers

#### ParseHexHandle: `0x00402150`

Ghidra name `FUN_00402150`, 159 bytes.

Hexadecimal parser (optional 0x prefix) for the /w value.

- Callers: ParseCommandLine (0x004010c0)
- Callees: none

#### MultiSz_Next: `0x00405830`

Ghidra name `FUN_00405830`, 76 bytes.

Iterator over a double-NUL-terminated list.

- Callers: SelectLanguage (0x0040ec60)
- Callees: none

#### BuildCommandLine: `0x00408e10`

Ghidra name `FUN_00408e10`, 241 bytes.

Formats "\\"%s\\"" or "\\"%s\\" %s".

- Callers: RelaunchGuardThread (0x004100e0), Install (0x0040e990), Process_Start (0x00408fc0)
- Callees: Str_PrintfW (0x0040c410), SetLastError, Str_LengthW (0x0040c2c0), Heap_Alloc (0x0040c7a0), HeapFree

#### Process_Create: `0x00408f10`

Ghidra name `FUN_00408f10`, 172 bytes.

CreateProcessW wrapper closing the returned handles.

- Callers: Process_Start (0x00408fc0)
- Callees: CreateProcessW, CloseHandle, memset

#### Process_Start: `0x00408fc0`

Ghidra name `FUN_00408fc0`, 71 bytes.

FUN_00408e10 followed by FUN_00408f10.

- Callers: SelfDeleteBatch (0x0040e720)
- Callees: Process_Create (0x00408f10), BuildCommandLine (0x00408e10), HeapFree

#### SelectLanguage: `0x0040ec60`

Ghidra name `FUN_0040ec60`, 350 bytes.

Resolves GetUserPreferredUILanguages, falling back to GetUserDefaultUILanguage, and picks a string table. Only an en-US table (LANGID 0x409 at 0x411d98, strings at 0x416020) is present.

- Strings referenced: `"GetUserPreferredUILanguages"`, `"kernel32.dll"`
- Callers: App_Init (0x004013e0)
- Callees: Heap_Alloc (0x0040c7a0), ParseHexLangId (0x0040ee80), GetModuleHandleW, GetProcAddress, MultiSz_Next (0x00405830), HeapFree, GetUserDefaultUILanguage, MultiSz_Length (0x0040edd0)

#### MultiSz_Length: `0x0040edd0`

Ghidra name `FUN_0040edd0`, 135 bytes.

Length of a double-NUL-terminated list.

- Callers: SelectLanguage (0x0040ec60)
- Callees: none

#### ParseHexLangId: `0x0040ee80`

Ghidra name `FUN_0040ee80`, 162 bytes.

Hexadecimal parser for a language identifier.

- Callers: SelectLanguage (0x0040ec60)
- Callees: none

### CryptoLocker_2013.exe, Stage 12: Runtime helpers (strings, arrays, heap, compiler support)

| Address | Name (Ghidra name) | Actions | Callers | Callees |
|---|---|---|---|---|
| `0x00401080` | Obj_FreePathHolder (`FUN_00401080`) | HeapFree of a delete-thread object and its path. | App_Init (0x004013e0) | HeapFree |
| `0x004017e0` | Worker_Destroy (`FUN_004017e0`) | FUN_004042e0, CloseHandle, DeleteCriticalSection and HeapFree for the file worker. | App_Teardown (0x00401610), SelectRoleAndRun (0x00401990) | Crypto_Cleanup (0x004042e0), CloseHandle, PtrArray_Dtor (0x00401e10), DeleteCriticalSection, HeapFree |
| `0x00401e10` | PtrArray_Dtor (`FUN_00401e10`) | Releases a pointer array. | App_Init (0x004013e0), Worker_Destroy (0x004017e0) | HeapFree, PtrArray_Free (0x00401ec0) |
| `0x00401e70` | PtrArray_Clear (`FUN_00401e70`) | Deletes each element and frees the buffer. | none direct; address held at 0x0041155c (indirect call) | HeapFree |
| `0x00401ec0` | PtrArray_Free (`FUN_00401ec0`) | HeapFree of the buffer. | PtrArray_Dtor (0x00401e10) | HeapFree |
| `0x00401ee0` | PtrArray_Add (`FUN_00401ee0`) | Appends a pointer. | none found by Ghidra | Array_Grow4 (0x004020e0) |
| `0x00401f20` | PtrArray_RemoveAt (`FUN_00401f20`) | Removes the element at an index. | none direct; address held at 0x00411560 (indirect call) | Heap_Resize (0x0040c860), memcpy |
| `0x00401f90` | PtrArray_Truncate (`FUN_00401f90`) | Truncates a pointer array to the given count, deleting removed elements when the array owns them. | none direct; address held at 0x00411564 (indirect call) | HeapAlloc, HeapReAlloc, Heap_Init (0x0040c740), HeapFree |
| `0x00402030` | Array_Free (`FUN_00402030`) | Frees an array buffer. | none direct; address held at 0x004124a8, 0x0041154c, 0x004124dc (indirect call) | HeapFree |
| `0x00402060` | Array_RemoveAt (`FUN_00402060`) | Removes an element with memcpy. | none direct; address held at 0x00411550 (indirect call) | Heap_Resize (0x0040c860), memcpy |
| `0x004020c0` | Array_Truncate (`FUN_004020c0`) | Shortens an array. | none direct; address held at 0x00411554 (indirect call) | Heap_Resize (0x0040c860) |
| `0x004020e0` | Array_Grow4 (`FUN_004020e0`) | Grows a pointer array. | PtrArray_Add (0x00401ee0) | HeapAlloc, HeapReAlloc, Heap_Init (0x0040c740), HeapFree |
| `0x00405a70` | Path_Join (`FUN_00405a70`) | Joins directory and name into a bounded buffer. | Install (0x0040e990), FileCallback (0x00402e20), DirectoryFilter (0x00402ca0), WalkDirectory (0x00405570) | memcpy, PathRemoveBackslashW, Str_LengthW (0x0040c2c0) |
| `0x00408760` | Str_WideToCode (`FUN_00408760`) | WideCharToMultiByte into a buffer. | Str_WideToAnsiAlloc (0x004087f0) | Str_LengthW (0x0040c2c0), WideCharToMultiByte |
| `0x004087f0` | Str_WideToAnsiAlloc (`FUN_004087f0`) | Allocating wide-to-multibyte conversion. | SelfDeleteBatch (0x0040e720) | LeaveCriticalSection, EnterCriticalSection, Str_LengthW (0x0040c2c0), WideCharToMultiByte, Str_WideToCode (0x00408760), HeapAlloc, HeapFree, GetProcessHeap |
| `0x00408900` | Str_ToWide (`FUN_00408900`) | MultiByteToWideChar into a buffer. | Str_ToWideAlloc (0x00408980) | MultiByteToWideChar, Str_Length (0x0040c250) |
| `0x00408980` | Str_ToWideAlloc (`FUN_00408980`) | Allocating multibyte-to-wide conversion. | Net_Open (0x00408250) | LeaveCriticalSection, MultiByteToWideChar, EnterCriticalSection, HeapAlloc, HeapFree, Str_Length (0x0040c250), GetProcessHeap, Str_ToWide (0x00408900) |
| `0x00408ae0` | Str_DupW (`FUN_00408ae0`) | Heap duplicate of a wide string. | ParseCommandLine (0x004010c0), FileList_Fill (0x0040e0a0), BuildExclusions (0x00402380) | memcpy, LeaveCriticalSection, EnterCriticalSection, Str_LengthW (0x0040c2c0), HeapAlloc, GetProcessHeap |
| `0x00408c80` | Str_ToUtf8 (`FUN_00408c80`) | WideCharToMultiByte for form values. | Net_Submit (0x00407c00) | WideCharToMultiByte, Heap_Alloc (0x0040c7a0), HeapFree |
| `0x0040c070` | Str_Cat (`FUN_0040c070`) | Bounded wide-string concatenation. | Install (0x0040e990), TransformFile (0x00404420) | Str_LengthW (0x0040c2c0), Str_CopyW (0x0040c370) |
| `0x0040c110` | Str_VPrintfA (`FUN_0040c110`) | _vsnprintf wrapper. | Str_AllocPrintfA (0x0040c5a0) | _vsnprintf |
| `0x0040c1b0` | Str_VPrintfW (`FUN_0040c1b0`) | _vsnwprintf wrapper. | Str_AllocPrintfW (0x0040c430), Str_PrintfW (0x0040c410) | _vsnwprintf |
| `0x0040c250` | Str_Length (`FUN_0040c250`) | Bounded string length. | Reply_Payment (0x0040f6b0), Str_ToWideAlloc (0x00408980), Str_LengthChecked (0x0040c3e0), Net_StoredHost (0x0040efd0), Str_AllocPrintfA (0x0040c5a0), Str_ToWide (0x00408900), Page_LoadRtf (0x0040a760), Reply_KeyPair (0x0040f3d0), UrlEncode (0x00408690), Pem_Decode (0x00404ba0), WorkerThread (0x004033b0) | none |
| `0x0040c2c0` | Str_LengthW (`FUN_0040c2c0`) | Bounded wide-string length. | Clipboard_SetText (0x00408d30), Str_AllocPrintfW (0x0040c430), Str_WideToCode (0x00408760), Path_Join (0x00405a70), Net_Submit (0x00407c00), Reg_SetString (0x00409010), Str_DupW (0x00408ae0), Net_SaveHost (0x0040f1a0), Window_OnPrivate (0x0040b420), Files_Enum (0x00410770), Str_Trim (0x00408bc0), Str_WideToAnsiAlloc (0x004087f0), Str_Cat (0x0040c070), BuildCommandLine (0x00408e10) | none |
| `0x0040c310` | Str_CopyA (`FUN_0040c310`) | Bounded narrow copy. | Reply_Payment (0x0040f6b0), Reply_KeyPair (0x0040f3d0) | none |
| `0x0040c370` | Str_CopyW (`FUN_0040c370`) | Bounded wide copy returning the end pointer. | Files_Add (0x004105c0), NeedsInstall (0x0040e900), Files_Remove (0x00410830), Page_Layout (0x00405dc0), Window_OnPrivate (0x0040b420), DirectoryFilter (0x00402ca0), RunKeyGuardThread (0x004021f0), Decrypt_SetProgress (0x0040aee0), Str_Cat (0x0040c070), Ui_CreateFont (0x00405bd0), Payment_Submit (0x0040cfd0), FileList_Open (0x0040e000), GetKnownFolder (0x00405880), SelectRoleAndRun (0x00401990), TransformFile (0x00404420), CreateRandomTempBatch (0x004050c0), CreateStateMutex (0x004102a0) | none |
| `0x0040c3e0` | Str_LengthChecked (`FUN_0040c3e0`) | Length with limit. | Reply_KeyPair (0x0040f3d0) | Str_Length (0x0040c250) |
| `0x0040c410` | Str_PrintfW (`FUN_0040c410`) | Formatted print (FUN_0040c1b0). | DecryptListedFiles (0x00402480), Link_Open (0x00409da0), Payment_Submit (0x0040cfd0), Countdown_Timer (0x0040a070), Countdown_DateText (0x0040a660), RelaunchGuardThread (0x004100e0), ProcessFile (0x00402680), BuildCommandLine (0x00408e10), CreateRandomTempBatch (0x004050c0) | Str_VPrintfW (0x0040c1b0) |
| `0x0040c430` | Str_AllocPrintfW (`FUN_0040c430`) | Allocating wide format. | Str_AllocPrintfW_Thunk (0x0040c700) | HeapFree, HeapAlloc, HeapReAlloc, Str_LengthW (0x0040c2c0), LeaveCriticalSection, GetProcessHeap, Str_VPrintfW (0x0040c1b0), EnterCriticalSection |
| `0x0040c5a0` | Str_AllocPrintfA (`FUN_0040c5a0`) | Allocating narrow format. | Str_AllocPrintfA_Thunk (0x0040c720) | HeapFree, Str_Length (0x0040c250), HeapAlloc, HeapReAlloc, LeaveCriticalSection, GetProcessHeap, Str_VPrintfA (0x0040c110), EnterCriticalSection |
| `0x0040c700` | Str_AllocPrintfW_Thunk (`FUN_0040c700`) | Calls FUN_0040c430. | SelfDeleteBatch (0x0040e720), Install (0x0040e990) | Str_AllocPrintfW (0x0040c430) |
| `0x0040c720` | Str_AllocPrintfA_Thunk (`FUN_0040c720`) | Calls FUN_0040c5a0. | Net_Submit (0x00407c00) | Str_AllocPrintfA (0x0040c5a0) |
| `0x0040c740` | Heap_Init (`FUN_0040c740`) | Gets the process heap handle. | PtrArray_Truncate (0x00401f90), Heap_Resize (0x0040c860), Array_Grow4 (0x004020e0), Queue_Grow (0x004080f0), Heap_Append (0x0040c970) | LeaveCriticalSection, GetProcessHeap, EnterCriticalSection |
| `0x0040c790` | Heap_AtExit (`FUN_0040c790`) | Empty at-exit function. | none direct; address held at 0x0040156f, 0x00401b2c, 0x00401bad (indirect call) | none |
| `0x0040c7a0` | Heap_Alloc (`FUN_0040c7a0`) | HeapAlloc. | Str_ToUtf8 (0x00408c80), SelectLanguage (0x0040ec60), BuildCommandLine (0x00408e10), Pem_Decode (0x00404ba0) | HeapAlloc, LeaveCriticalSection, GetProcessHeap, EnterCriticalSection |
| `0x0040c800` | Heap_AllocArray (`FUN_0040c800`) | HeapAlloc with HEAP_ZERO_MEMORY. | Reg_DeleteTree (0x004093a0), Page_SetBackground (0x00406720) | HeapAlloc, LeaveCriticalSection, GetProcessHeap, EnterCriticalSection |
| `0x0040c860` | Heap_Resize (`FUN_0040c860`) | HeapAlloc, HeapReAlloc or HeapFree by size. | Array_RemoveAt (0x00402060), Queue_Remove (0x00408070), Queue_Truncate (0x004080d0), Array_Truncate (0x004020c0), Thread_Start (0x00409540), Str_ReplaceAll (0x0040ca00), PtrArray_RemoveAt (0x00401f20) | HeapFree, HeapAlloc, HeapReAlloc, Heap_Init (0x0040c740) |
| `0x0040c8d0` | Heap_Free (`FUN_0040c8d0`) | HeapFree. | WriteHeader (0x00403d70), App_Init (0x004013e0) | HeapFree |
| `0x0040c8f0` | Heap_Duplicate (`FUN_0040c8f0`) | Allocate and memcpy. | Page_LoadRtf (0x0040a760) | memcpy, HeapAlloc, LeaveCriticalSection, GetProcessHeap, EnterCriticalSection |
| `0x0040c970` | Heap_Append (`FUN_0040c970`) | Reallocates and appends a block. | Net_EncryptRequest (0x00407730) | HeapFree, memcpy, HeapAlloc, HeapReAlloc, Heap_Init (0x0040c740) |
| `0x0040ee57` | Seh_Filter (`FUN_0040ee57`) | Exception filter returning 1. | none found by Ghidra | none |
| `0x0040ee5d` | Seh_Handler (`FUN_0040ee5d`) | Exception handler epilogue. | none found by Ghidra | none |
| `0x004109c6` | _purecall (`_purecall`) | Import thunk for a pure virtual call. | none direct; address held at 0x004124b8, 0x004124bc, 0x004124c0 (indirect call) | none |
| `0x004109d0` | __allmul (`__allmul`) | Compiler 64-bit multiplication helper. | ProgressCallback (0x00402be0), Countdown_DateText (0x0040a660) | none |
| `0x00410a10` | __aulldiv (`__aulldiv`) | Compiler 64-bit unsigned division helper. | ScanDrives (0x00403070), ProgressCallback (0x00402be0), Page_LoadRtf (0x0040a760), Net_StoredHost (0x0040efd0), Config_Read (0x00410370), Countdown_Timer (0x0040a070) | none |
| `0x00410a7e` | memcpy (`memcpy`) | Import thunk. | Clipboard_SetText (0x00408d30), Queue_Remove (0x00408070), Heap_Append (0x0040c970), Str_ReplaceAll (0x0040ca00), Heap_Duplicate (0x0040c8f0), Stream_ReadCallback (0x00406b90), Crypto_EncryptBuf (0x004048f0), Crypto_DecryptAlloc (0x00404ac0), Str_DupW (0x00408ae0), Net_ReadBody (0x00408410), Crypto_DecryptBuf (0x00404a50), Str_Trim (0x00408bc0), Array_RemoveAt (0x00402060), Path_Join (0x00405a70), PtrArray_RemoveAt (0x00401f20) | none |
| `0x00410a84` | memset (`memset`) | Import thunk. | Process_Create (0x00408f10), Net_StoredHost (0x0040efd0), Payment_Create (0x0040d880), Install (0x0040e990), Config_Read (0x00410370), ClearPayment (0x0040fc10), ShellOpen (0x00401910), FileList_Icons (0x0040df60), Countdown_Timer (0x0040a070), ScanDrives (0x00403070), SelfDeleteBatch (0x0040e720), FileList_Fill (0x0040e0a0), Worker_Construct (0x00403a70), Dialog_Construct (0x0040abf0), Page_LoadRtf (0x0040a760), RelaunchGuardThread (0x004100e0), Payment_Submit (0x0040cfd0), SelectState (0x004028d0), WorkerThread (0x004033b0) | none |


## Detection

- **File:** a hidden, system executable named as a GUID directly in `%APPDATA%`; hidden, system files ending in `.tmp.tmp` next to user documents; a batch file in `%TEMP%` containing `:Repeat`, `attrib -R -S -H` and a self-deletion line.
- **Registry:** value `CryptoLocker` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`; key `HKCU\Software\CryptoLocker` with `PublicKey`, `PrivateKey`, `VersionInfo` or `Files`.
- **Process:** an executable in `%APPDATA%` started with `/r<path>`, with a child of the same image started with `/w` and eight hexadecimal digits.
- **Network:** `POST /home/` with a body of 128 bytes plus a multiple of 16, to `184.164.136.134` or to names matching `^[a-y]{12,15}\.(com|net|biz|ru|org|co\.uk|info)$`; the same body repeated about once per second across different hosts; bursts of failed lookups for such names.

The rule below was tested statically against the analysed file, which it matches. It was not tested against a collection of benign files.

```yara
rule Ransom_Win32_Cryptolocker_2013_d765e722
{
    meta:
        description = "CryptoLocker PE32, header timestamp 2013-09-07: registry paths, file markers, name-derivation seeds, DGA TLD set and embedded RSA-1024 public key"
        sha256 = "d765e722e295969c0a5c2d90f549db8b89ab617900bf4698db41c7cdad993bb9"

    strings:
        $reg   = "Software\\CryptoLocker" wide
        $v1    = "VersionInfo" wide
        $v2    = "PublicKey" wide
        $tmp   = ".tmp.tmp" wide
        $grp   = "0709" wide
        $path  = "/home/" wide
        $ip    = "184.164.136.134" wide
        $w     = "/w%p" wide
        $r     = "\"/r%s\"" wide
        $t1    = "co.uk" wide
        $t2    = "info" wide
        // embedded PUBLICKEYBLOB header, 1024-bit, e = 65537, first modulus bytes
        $key   = { 06 02 00 00 00 A4 00 00 52 53 41 31 00 04 00 00 01 00 01 00 71 B8 8E E8 C1 0E EA 86 }
        // seeds used to derive the install name and the Global mutex name
        $seed1 = { 09 6E 41 7C }
        $seed2 = { 01 04 19 73 }
        // XOR key applied to the VersionInfo registry value
        $xor   = { AE 33 9C 81 }

    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and filesize < 1MB and
        ( $key or
          ( $reg and $tmp and 3 of ($v1, $v2, $grp, $path, $ip, $w, $r, $t1, $t2) ) or
          ( all of ($seed*, $xor) and $reg ) )
}
```

## MITRE ATT&CK

"Sandbox" marks entries that appear in the Triage ATT&CK matrix. "Own" marks mappings made in this analysis.

| Tactic | Technique | Evidence |
|---|---|---|
| Persistence | T1547.001 Registry Run Keys / Startup Folder (sandbox) | Run value `CryptoLocker`, observed |
| Defense Evasion | T1070.004 File Deletion (sandbox) | Original file deleted, observed; batch self-delete, code only |
| Defense Evasion | T1112 Modify Registry (sandbox) | Run value, observed; stored settings, code only |
| Discovery | T1614.001 System Language Discovery (sandbox) | Language key opened; `lid` parameter in code |
| Discovery | T1016 System Network Configuration Discovery (sandbox) | Host name and domain keys read; attribution to sample code not established |
| Execution | T1059.003 Windows Command Shell (own) | Self-delete batch file, code only |
| Defense Evasion | T1564.001 Hidden Files and Directories (own) | Attributes hidden and system on the copy and temporary files, code |
| Defense Evasion | T1027 Obfuscated Files or Information (own) | XOR-obfuscated settings record, code only |
| Discovery | T1082 System Information Discovery (own) | Computer name, volume information, free space, code |
| Discovery | T1083 File and Directory Discovery (own) | Recursive drive walk, code only |
| Command and Control | T1071.001 Web Protocols (own) | HTTP POST, observed |
| Command and Control | T1568.002 Domain Generation Algorithms (own) | Generated names, observed |
| Command and Control | T1008 Fallback Channels (own) | Stored address followed by generated names, observed |
| Command and Control | T1573.001 Symmetric Cryptography (own) | AES-128 request body, code and observed opaque data |
| Command and Control | T1573.002 Asymmetric Cryptography (own) | AES key wrapped with embedded RSA key, code |
| Impact | T1486 Data Encrypted for Impact (own) | Encryption routine, code only |

Deliberately not tagged:

- T1055 Process Injection: no injection code; the sandbox entry corresponds to process creation.
- T1027.002 Software Packing: the file is not packed.
- T1490 Inhibit System Recovery and T1489 Service Stop: no corresponding code found.
- T1497 Virtualization/Sandbox Evasion and T1622 Debugger Evasion: no checks found.
- T1041 Exfiltration Over C2 Channel: the requests carry identifiers and payment fields, not user files.
- T1566 Phishing and other delivery techniques: delivery is not part of the evidence.
- Lateral movement: network drives are included in encryption, but no code copies the sample to another host.

## Confidence and limits

**Observed.** Self-copy with the stated names, start of the copy, exit of the first process, deletion of the original, the second instance with `/w`, the Run value, one POST to `184.164.136.134` per capture with no HTTP response, repeated POSTs and lookups for generated names, and 200 replies from the simulated internet.

**From the code only.** Key reply handling, file selection and encryption, the settings record, the window, countdown and payment pages, status requests, decryption, removal, and the batch file.

**Inferred.** The time of the Run value write from the registry log flush; the reason the simulated replies were not accepted; the release of the shared `Local\` mutex name on the `Admin` profile before the second process created it; the roles of the resource images from the code that loads them and their appearance.

**Not established.** How the sample is delivered. Whether any server was operating, which device answered for `184.164.136.134`, and what a real reply contains beyond what the parser requires. The length of the server's RSA key. The appearance of the window and of encrypted files on a running system. Mutex names at runtime. Which component read the host name and domain keys. The meaning of the further bare-path process entry in the Triage process list. Any relation to other builds or families.

Limits of the evidence: the saved Procmon log has 9,648 events and no registry events. The two Regshot snapshot files were examined only by string search; registry changes are taken from the comparison output. The payment states in which the 15-minute status request is sent were not reached in any run. Only the captures, records and screenshots listed in the Summary were available; no memory image was analysed.

## References

- [MITRE ATT&CK T1486, Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK T1568.002, Domain Generation Algorithms](https://attack.mitre.org/techniques/T1568/002/)
- [MITRE ATT&CK T1547.001, Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
- [Microsoft Learn: CryptGenKey](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptgenkey)
- [Microsoft Learn: CryptExportKey](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptexportkey)
- [Microsoft Learn: MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw)
- [Microsoft Learn: Run and RunOnce registry keys](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)
