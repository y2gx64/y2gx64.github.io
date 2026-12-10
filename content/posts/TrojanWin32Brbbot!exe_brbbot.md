---
title: "Trojan:Win32/Brbbot!exe_brbbot(brbbot.exe)"
description: "A 75,776-byte 64-bit (x64) Windows GUI executable, not packed and not signed, statically linked against the Microsoft C runtime with linker version 10.0. The header timestamp is 2015-02-25 06:12:18 UTC (can be altered by the builder). No version or string resource is present, so the file carries no product name; the text `brbbot` occurs twice, as the persistence value name and as the Base64 form `YnJiYm90` used in key derivation. The file name recorded for the analysed run is `brbbot.exe`. No earlier or later build of the same family is present in the evidence used for this post, so no relation between builds is stated."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-10-28
---

*Analysis date: 10 December 2026. Static analysis only, with Ghidra 12.1.2 in headless mode (function inventory, per-function decompilation and disassembly, cross-reference export), pefile, FLOSS and Python for the decryption and decoding steps. The binary and everything extracted from it were not executed, no host or address found in it was contacted, and the strings and file contents were treated as data. Runtime evidence comes from a capture supplied with the case: one Procmon log (2,940 events, filtered to a single process) and two packet captures, recorded on 29 July 2026 on a Windows 10 x64 guest with INetSim providing name resolution and HTTP.*

## Summary

The sample is a single-file HTTP bot client. On start it copies itself to `%APPDATA%`, registers `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` value `brbbot`, schedules the copy it was launched from for deletion at the next restart, and writes a 73-byte configuration file named `brbconfig.tmp` from an embedded resource of custom type `CONFIG`, identifier 101. The file is RC4 ciphertext; the key is derived as `MD5("YnJiYm90")` — the Base64 of `brbbot` — through `CryptDeriveKey` with `CALG_RC4`. Decrypted, it holds seven semicolon-separated pairs:

```text
uri=ads.php;exec=cexe;file=elif;conf=fnoc;exit=tixe;encode=5b;sleep=30000
```

Those values define everything else. The client waits 30,000 ms between beacons, sends one HTTP `GET` per beacon to `/ads.php` on the hard-coded host `brb.3dtuts.by`, and puts three items in the query string: the local IPv4 address (`i=`), the computer name (`c=`) and the full list of running process names, each byte XORed with `0x5b` (`encode`) and then hex-encoded (`p=`). The list is obtained from `ntdll!ZwQuerySystemInformation` with class 5, resolved by `GetProcAddress` because `ntdll` is not in the import table.

The response body is split on the first space and its first token is compared with the four keywords from the configuration. Each keyword is one of the configuration key names written backwards, so the command words are `cexe`, `tixe`, `fnoc` and `elif` rather than `exec`, `exit`, `conf` and `file`:

| Response token | Code | Action taken by the sample |
|---|---|---|
| `cexe <command line>` | 1 | `CreateProcessA` with the text as the command line |
| `tixe` | 2 | signal the wait event, leave the beacon loop, run the removal routine |
| `fnoc <hex>` | 3 | hex-decode to a plaintext configuration, RC4-encrypt it, overwrite `brbconfig.tmp`, re-parse it in memory |
| `elif <hex>` | 4 | hex-decode to file bytes, write `%TEMP%\brbNNNN.tmp`, start it with `CreateProcessA`, schedule it for deletion at restart |

**The command channel was never exercised in the evidence.** All eight HTTP responses recorded in the capture were INetSim's 258-byte default page returned with status 200, which contains none of the four tokens, so no command was dispatched and no second-stage file was dropped or executed during the run. The `exec`, `exit`, `conf` and `file` paths, and the removal routine that runs after them, are documented from the code alone; the beacon, the persistence, the configuration file and the process list are corroborated by the capture.

| | |
|---|---|
| Sample | `/home/remnux/malware_analysis/QODER/complete.TrojanWin32Brbbot!exe_brbbot/TrojanWin32Brbbot!exe_brbbot_programs/f47060d0f7de5ee651878eb18dd2d24b5003bdb03ef4f49879f448f05034a21e.exe` |
| SHA-256 | `f47060d0f7de5ee651878eb18dd2d24b5003bdb03ef4f49879f448f05034a21e` (75,776 bytes, computed from the file) |
| Detection-style name | `Trojan:Win32/Brbbot!exe_brbbot`, converted from the case label `TrojanWin32Brbbot!exe_brbbot`; not verified against a vendor detection feed. Platform mismatch: the `Win32` element of a Microsoft name denotes the platform family, while the analysed file is an x64 image (`Machine 0x8664`, PE32+), so the name and the binary disagree about the architecture. |
| Self-name | None present. No version resource, no exported function, no product or file-name string; the only self-identifying text is the value name `brbbot` written under the Run key and the Base64 fragment `YnJiYm90`. |
| C2 | `brb.3dtuts.by` (stored in `.data` XORed with `0x41`), TCP port 80, URI from the configuration (`/ads.php`) |
| Environment | Windows 10 x64 guest, host `DESKTOP-EMBRA04`, user `w10analysis`, run from `C:\binaries\brbbot\` with INetSim and Wireshark on a separate VM at `192.168.122.10` |
| Evidence | The sample; `/home/remnux/malware_analysis/QODER/complete.TrojanWin32Brbbot!exe_brbbot/TrojanWin32Brbbot!exe_brbbot_artifacts/pm_brbbot.CSV` (2,940 events); `…/TrojanWin32Brbbot!exe_brbbot_artifacts/pcap_brbbot.pcap` and `…/TrojanWin32Brbbot!exe_brbbot_artifacts/ws_brbbot.pcapng`; `…/TrojanWin32Brbbot!exe_brbbot_artifacts/brbconfig.tmp` |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **Custom resource type.** Data is stored under the resource type name `CONFIG` instead of the standard `RCDATA`. `FindResourceA` accepts a type string, so nothing in the Portable Executable format marks the entry as anything but an unnamed-type resource; the choice moves the payload out of the type names that automated extractors list first.
- **`CryptDeriveKey` with `CALG_RC4`.** Instead of using a key blob, the sample hashes an eight-byte ASCII literal with MD5 and lets the CryptoAPI provider turn that hash into a 128-bit RC4 key. The same construction is used for reading and for writing the configuration file.
- **GET-only HTTP control channel.** All collected data is carried in the query string of an HTTP `GET`; the response body carries the command. The `Host:` header is the only place where the C2 name appears on the wire, and no `POST`, cookie or authorisation header is used.
- **Single-byte XOR plus hex.** The process list is obfuscated by XORing every byte with the configuration value `encode` and then rendering each byte as two hex digits. The transformation is reversible without a key beyond that one byte.
- **`ZwQuerySystemInformation` class 5.** `SYSTEM_PROCESS_INFORMATION` returns a chain of records, one per process, each with an embedded array of thread records. The image name is a counted `UNICODE_STRING`; the Idle entry has a null name pointer, which is why a hard-coded `Idle` string appears first in the collected list.
- **`MOVEFILE_DELAY_UNTIL_REBOOT`.** `MoveFileExA` with an empty destination and flag 4 writes into `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations`; the session manager deletes the file at the next start, before the file can be locked by a new process.
- **Reverse-keyword commands.** The words the server must send are the configuration key names spelled backwards, which keeps the obvious strings `exec`, `exit`, `conf` and `file` out of the ciphertext-free parts of the file while leaving the configuration self-describing.

## High-level overview

The process is single-threaded from the point of view of its own code: no thread-creation application programming interface is referenced anywhere in the image, and the additional threads visible in the capture belong to system libraries loaded into the process. Execution begins in the C runtime start-up, which reaches `main` at `0x1400027c0` with no arguments used. The first two calls are `GetDC` on a NULL window, whose return value is discarded, and `WSAStartup` for version 2.2.

Persistence and staging follow immediately, before the first network request: the file is copied to `%APPDATA%`, the Run key is written, the original file and the configuration file are scheduled for deletion at the next restart, and the embedded configuration resource is written verbatim to `brbconfig.tmp` in the current directory. The file is then read back, decrypted with RC4 and parsed into a 0x51c-byte structure. A failure at any of these steps is not retried: `main` proceeds straight to the removal routine.

The remaining lifetime is one loop. Each iteration collects the process list, obfuscates and hex-encodes it, adds the local address and the computer name, opens an HTTP connection to `brb.3dtuts.by` with 60-second connect, send and receive timeouts, sends a single `GET`, requires status 200, reads the whole response body and looks for a command keyword. Handles are closed, buffers are freed, and the loop waits on one unnamed manual-reset event for the configured interval. Only a `tixe` response sets that event; the loop otherwise continues until the process is terminated.

The removal routine is reached only when the loop ends. It schedules the running image for deletion at restart, deletes and schedules a copy in the system directory, deletes `brbconfig.tmp` and removes the `brbbot` value from the Run key. In the recorded run this path was not reached; the log ends while the beacon loop is still running.

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">Execution chain</div><div class="fig-sub">One binary, one process; dashed boxes are read from the code only and were not observed at runtime</div></div><div class="fig-draw"><svg viewBox="0 0 750 424" role="img" aria-label="Chain: brbbot.exe starts through the C runtime into main; initialisation calls GetDC and WSAStartup; persistence copies the file to APPDATA, writes the HKLM Run value brbbot and schedules the original for deletion; the CONFIG resource is written as brbconfig.tmp; RC4 with the key MD5 of YnJiYm90 decrypts it; the seven configuration keys fill a structure; a beacon sends a GET with the local IP, computer name and hex-encoded XOR-obfuscated process list to brb.3dtuts.by; the response token is matched against the reversed keywords; the handlers for exec, file, conf and exit run in a dashed box; the loop repeats every 30 seconds" xmlns="http://www.w3.org/2000/svg" font-family="inherit" font-size="12">
<defs><marker id="bba" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="var(--ink-3)"/></marker></defs>
<g fill="var(--bg)" stroke="var(--ink-3)" stroke-width="1.2">
<rect x="10" y="20" width="230" height="78" rx="3"/>
<rect x="260" y="20" width="230" height="78" rx="3"/>
<rect x="510" y="20" width="230" height="78" rx="3"/>
<rect x="510" y="150" width="230" height="78" rx="3"/>
<rect x="260" y="150" width="230" height="78" rx="3"/>
<rect x="10" y="150" width="230" height="78" rx="3"/>
<rect x="10" y="280" width="230" height="78" rx="3" stroke="var(--accent)"/>
<rect x="260" y="280" width="230" height="78" rx="3" stroke-dasharray="3 2"/>
<rect x="510" y="280" width="230" height="78" rx="3" stroke-dasharray="3 2"/>
</g>
<g stroke="var(--ink-3)" stroke-width="1.2" fill="none" marker-end="url(#bba)">
<path d="M240 59 H258"/>
<path d="M490 59 H508"/>
<path d="M625 98 V148"/>
<path d="M510 189 H492"/>
<path d="M260 189 H242"/>
<path d="M125 228 V278"/>
<path d="M240 319 H258"/>
<path d="M490 319 H508"/>
</g>
<path d="M625 358 V384 H125 V362" fill="none" stroke="var(--ink-3)" stroke-width="1.2" stroke-dasharray="4 3" marker-end="url(#bba)"/>
<g fill="var(--ink)">
<text x="20" y="42" font-weight="600">1. brbbot.exe</text><text x="20" y="60">x64 GUI, entry 0x140003f94</text><text x="20" y="75">CRT start-up, main 0x1400027c0</text>
<text x="270" y="42" font-weight="600">2. Initialisation</text><text x="270" y="60">GetDC(NULL), WSAStartup 2.2</text><text x="270" y="75">no thread created by the sample</text>
<text x="520" y="42" font-weight="600">3. Persistence 0x140002230</text><text x="520" y="60">CopyFileA to %APPDATA%\brbbot.exe</text><text x="520" y="75">HKLM Run value brbbot, reboot delete</text>
<text x="520" y="172" font-weight="600">4. Staging 0x140001150</text><text x="520" y="190">resource CONFIG/101 to brbconfig.tmp</text><text x="520" y="205">73 bytes written unchanged</text>
<text x="270" y="172" font-weight="600">5. Decrypt 0x140002c50</text><text x="270" y="190">RC4, key MD5("YnJiYm90")</text><text x="270" y="205">1,000-byte chunks</text>
<text x="20" y="172" font-weight="600">6. Parse 0x1400012e0</text><text x="20" y="190">uri exec file conf exit sleep encode</text><text x="20" y="205">0x51c-byte structure</text>
<text x="20" y="302" font-weight="600">7. Beacon 0x140001c10</text><text x="20" y="320">GET /ads.php?i=&c=&p=</text><text x="20" y="335">brb.3dtuts.by:80, status 200 required</text>
<text x="270" y="302" font-weight="600">8. Response 0x140001840</text><text x="270" y="320">strip CR, LF, TAB; match token</text><text x="270" y="335">no command in the recorded run</text>
<text x="520" y="302" font-weight="600">9. Handlers 0x140001fb0</text><text x="520" y="320">exec, file to %TEMP%, conf, exit</text><text x="520" y="335">exit leads to the removal routine</text>
</g>
<text x="375" y="398" text-anchor="middle" fill="var(--ink-3)">WaitForSingleObject on an unnamed event, timeout from "sleep" = 30,000 ms</text>
</svg></div><figcaption class="fig-cap">Boxes 1–7 were recorded in the supplied capture. Box 8 ran and found no command; box 9 and the removal routine are reconstructed from the code and were not reached at runtime.</figcaption></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Process graph of the recorded run</div><div class="fig-sub">Generated from the supplied process-monitor log; every element was re-checked against the log and the packet captures</div></div><div class="fig-draw"><img src="/shared/img/TrojanWin32Brbbot!exe_brbbot/pd_brbbot.png" alt="Process graph showing the single monitored process brbbot.exe with file, registry and network edges: write to brbconfig.tmp, copy to the roaming application-data folder, set of the Run key value brbbot, pending file rename entries and repeated Hypertext Transfer Protocol requests to port 80" width="784" height="398"></div><figcaption class="fig-cap">The graph is a rendering of the same log quoted below, not an independent source. Parent process 4112 is not identified in the evidence; only the sample's own process was recorded.</figcaption></figure>

## Indicators of compromise

Absolute paths are given as recorded. A path built at run time from an environment variable is marked; the two relative names used by the code (`brbconfig.tmp` and the `%TEMP%` file) resolve against the process current directory and the temporary directory respectively.

### Files

| Path | SHA-256 | Size | Role | Status |
|---|---|---|---|---|
| `/home/remnux/malware_analysis/QODER/complete.TrojanWin32Brbbot!exe_brbbot/TrojanWin32Brbbot!exe_brbbot_programs/f47060d0f7de5ee651878eb18dd2d24b5003bdb03ef4f49879f448f05034a21e.exe` | `f47060d0f7de5ee651878eb18dd2d24b5003bdb03ef4f49879f448f05034a21e` | 75,776 | The analysed image, recorded in the capture as `C:\binaries\brbbot\brbbot.exe` | Pre-existing |
| `C:\binaries\brbbot\brbconfig.tmp` | `ee20ec1f9a574280270c0045caa6eda5b35b35d131e7a45db7d0afdaef131e08` | 73 | RC4 ciphertext of the configuration, byte-identical to resource `CONFIG`/101 | Dropped |
| `C:\Users\w10analysis\AppData\Roaming\brbbot.exe` | Not recorded in the evidence used for this post | 75,776 | Persistence copy; `SetEndOfFileInformationFile` reports `EndOfFile: 75,776`, and the copy's last-write time is preserved (`7/28/2026 10:05:24 AM`) | Dropped |
| `%TEMP%\brbNNNN.tmp` (expanded in the environment as `C:\Users\W10ANA~1\AppData\Local\Temp`) | — | server-defined | Second-stage file, name from `GetTempFileNameA` with prefix `brb`, scheduled for deletion at restart | Dropped |
| `C:\Users\w10analysis\AppData\Roaming\Microsoft\Crypto\RSA\S-1-5-21-3777368691-943496736-2945925315-1001\5313c5a9a0a5b340cfb194fc3c988910_615847be-d041-4218-b350-999a7017292d` | Not recorded in the evidence used for this post | 52 | CryptoAPI key container created by `CryptAcquireContextW` with `CRYPT_NEWKEYSET`; an operating-system side effect, not a file the sample writes | Dropped |
| `C:\Users\w10analysis\AppData\Local\Microsoft\Windows\INetCache\IE\BA75UDV4\ads[1].htm` | Not recorded in the evidence used for this post | 258 | WinINet response cache, written and then deleted in the same iteration because of the `RELOAD` and `PRAGMA_NOCACHE` request flags; a WinINet side effect | Dropped |

The `%TEMP%` file and the INetCache entry are listed for different reasons: the first is created only if a `file` command arrives, the second is created by the network stack for every beacon in a normal Windows environment. Neither was captured on disk in the evidence, and no hash of either is asserted.

### Registry

| Key and value | Type | Data | Evidence |
|---|---|---|---|
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\brbbot` | `REG_SZ` | `C:\Users\w10analysis\AppData\Roaming\brbbot.exe` | Written during the recorded run at 1:25:32.3523750 AM, `Length: 96` (47 characters plus terminator in UTF-16), preceded by `RegOpenKey` with `Desired Access: Write` and followed by `RegFlushKey` |
| `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations` | `REG_MULTI_SZ` | `\??\C:\binaries\brbbot\brbbot.exe` then `\??\C:\binaries\brbbot\brbbot.exe`, `\??\C:\binaries\brbbot\brbconfig.tmp` | Two `RegSetValue` events at 1:25:32.3603719 AM (`Length: 72`) and 1:25:32.3609611 AM (`Length: 148`); written by the operating system on behalf of the two `MoveFileExA` calls with flag 4, not by a registry function in the sample |
| `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\…`, `…\Internet Settings\5.0\Cache\…` | `REG_DWORD`, `REG_SZ` | `ProxyBypass 1`, `IntranetName 1`, `UNCAsIntranet 1`, `AutoDetect 0`, `CachePrefix ""`/`Cookie: `/`Visited: ` | Fourteen `RegSetValue` events from a WinINet worker thread of the process at 1:25:32.4558488 AM to 1:25:32.5324756 AM. First-use initialisation of the WinINet per-user configuration; not authored by the sample's code, which calls no registry function under `Internet Settings` |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` value `brbbot`, deletion | — | — | `RegDeleteValueA` exists in the import table and is called by the removal routine at `0x140002770`; no delete event appears in the log, which ends while the beacon loop is still running |

No service key, scheduled task, RunOnce entry, Shell extension, AppInit_DLLs value or profile value is written by the code or recorded in the capture.

### Mutexes

None observed. No mutex, semaphore or named-event creation is referenced in the binary; the only synchronisation object the code creates is an unnamed manual-reset event (`CreateEventW(NULL, TRUE, FALSE, NULL)`), which cannot be used for single-instance checking. The process-monitor log is filtered to one process, so a named object created by another component would not appear in it; within the evidence available, no such object was recorded.

### Command lines

| Command line | Source |
|---|---|
| `"C:\binaries\brbbot\brbbot.exe"` | Recorded in the `Process Start` event at 1:25:32.1343469 AM, process identifier 6796, parent process identifier 4112, current directory `C:\binaries\brbbot\` |
| `<the text after the token "cexe ">` | Code path at `0x140002201`: `CreateProcessA(NULL, argument, NULL, NULL, 0, 0, NULL, NULL, &startupInfo, &processInfo)` with `lpApplicationName` NULL, so the remainder of the response line is parsed as a command line by the operating system. Marked as written, not as observed: no `exec` command was issued in the recorded run |
| `<the generated temporary file path>` | Code path at `0x1400032ae`: `CreateProcessA` with the `GetTempFileNameA` result as the command line. Not observed in the evidence |

### Network

| Indicator | Value | Basis |
|---|---|---|
| Domain | `brb.3dtuts.by` | Decoded from the 14-byte blob at `.data` offset `0x115e8` (`23 33 23 6f 72 25 34 35 32 6f 23 38 41 00`, XOR `0x41`); sent as the `Host:` header of every request |
| Resolved address | `192.168.122.10` | Address record returned in the capture for the query `brb.3dtuts.by` (frames 303 and 304). That answer comes from INetSim, the lab name sink, so it describes the laboratory network and not the infrastructure the sample would reach outside it |
| Port and protocol | TCP 80, HTTP/1.1 `GET` | `InternetConnectA(…, 0x50, …, 3, …)` at `0x140002ff5`; eight requests in the capture |
| URI | `/ads.php?i=<local IPv4>&c=<computer name>&p=<hex of XOR(0x5b, process list)>` | Format string at `0x14000fe60`; `uri` value `ads.php` from the configuration |
| Request headers | `Accept: */*`, `User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)`, `Host: brb.3dtuts.by`, `Connection: Close`, `Cache-Control: no-cache` | Observed; the user-agent literal is at `0x14000ff30` and the header literal `Connection: close` at `0x14000ff80` |
| Beacon cadence | 30.0 s, eight requests at 08:25:32.505, 08:26:02.553, 08:26:32.603, 08:27:02.662, 08:27:32.707, 08:28:02.757, 08:28:32.858 and 08:29:02.905 UTC | `sleep=30000` in the configuration; no jitter in the code |
| Response | `HTTP/1.1 200 OK`, `Server: INetSim HTTP Server`, `Content-Type: text/html`, `Content-Length: 258` | Observed for all eight requests; the body is INetSim's default page and contains none of the four command keywords |
| Volume | Requests 3,142–3,260 bytes of URI; 3,335–3,479 bytes per connection as recorded by the process monitor | The `p=` field is 3,116–3,260 hex characters per beacon |
| Listener behaviour | No listening socket, no User Datagram Protocol traffic, no connection to any other address from the monitored process | The only sockets opened are the eight client connections above |

### Other indicators

- A resource entry of custom type name `CONFIG`, identifier 101, language `0x0409`, 73 bytes, at resource data address `0x17070` (file offset `0x12270`), whose SHA-256 is `ee20ec1f9a574280270c0045caa6eda5b35b35d131e7a45db7d0afdaef131e08`.
- The 14-byte host-name blob `23 33 23 6f 72 25 34 35 32 6f 23 38 41 00` at file offset `0x115e8`, and the WinINet timeout table `02 00 00 00 60 ea 00 00 06 00 00 00 60 ea 00 00 05 00 00 00 60 ea 00 00` at file offset `0x115d0`.
- The process list reported by the sample changes between beacons (122, 119, 117, 117, 116, 116, 116 and 119 entries), which shows live enumeration rather than a cached string.

## Execution flow

The process-monitor timestamps are local to the guest (UTC−7); the packet-capture timestamps are UTC. The two clocks agree to within the milliseconds quoted. Every event in the log belongs to `brbbot.exe`, process identifier 6796.

### 1. Start-up and C runtime initialisation

`Process Start` at 1:25:32.1343469 AM records command line `"C:\binaries\brbbot\brbbot.exe"`, parent process identifier 4112 and current directory `C:\binaries\brbbot\`, with `APPDATA=C:\Users\w10analysis\AppData\Roaming` and `COMPUTERNAME=DESKTOP-EMBRA04` in the environment block. The image entry point is `0x140003f94`, which calls `__security_init_cookie` (`0x140008994`) and then jumps to `__tmainCRTStartup` (`0x140003df8`); the CRT initializer reaches `main` at `0x1400027c0`. There is no exported function, no Transport Layer Security callback and no static constructor of sample code in the image, so this is the only way into it.
Observed at runtime (process start, image load at `0x7ff685fa0000`); the code path is read from the binary. Network activity in this window: none.

### 2. Initial calls in `main`

At `0x1400027ed` `GetDC(NULL)` is called and its result discarded; at `0x1400027fd` `WSAStartup(0x202, …)` requests Winsock 2.2. Neither return value is checked.
Read from the code. The load of `mswsock.dll` at 1:25:32.4019155 AM is the Winsock provider initialisation that the first `WSAStartup` triggers, and `wininet.dll` is mapped at 1:25:32.3312260 AM, consistent with the static import. Network activity in this window: none.

### 3. Persistence and self-copy (`0x140002230`)

The routine at `0x140002230` runs before any network contact. It reads its own path, takes the last path separator with `strrchr`, reads `APPDATA` and builds `<%APPDATA%>\brbbot.exe`. `CopyFileA(self, target, FALSE)` at `0x1400023e2` produces the log's `SetEndOfFileInformationFile … EndOfFile: 75,776` and `WriteFile` events for `C:\Users\w10analysis\AppData\Roaming\brbbot.exe` between 1:25:32.3475503 AM and 1:25:32.3522010 AM. Then `RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\Microsoft\Windows\CurrentVersion\Run", 0, 0x20006, …)` (`0x140002432`) is followed by `RegSetValueExA(hKey, "brbbot", 0, REG_SZ, target, len)` (`0x14000247a`) and `RegFlushKey` (`0x140002498`), matching the `RegOpenKey Desired Access: Write`, `RegSetValue … Length: 96` and `RegFlushKey` events at 1:25:32.3523232 AM to 1:25:32.3525225 AM. Because the running path was not under `%APPDATA%`, `MoveFileExA(self, NULL, 4)` runs at `0x1400024b0`, and `MoveFileExA("brbconfig.tmp", NULL, 4)` runs unconditionally at `0x1400024c3`; the two `RegSetValue` events for `PendingFileRenameOperations` (72 then 148 bytes) at 1:25:32.3603719 AM and 1:25:32.3609611 AM are those calls. The `RegCloseKey` of the Run handle is logged last, at 1:25:32.3610268 AM, which confirms the call order in the binary.
Observed at runtime, including the copy, the registry write and both reboot-deletion entries. Network activity in this window: none.

### 4. Configuration file written from the resource (`0x140001150`)

`FindResourceA(GetModuleHandleA(NULL), (LPCSTR)0x65, "CONFIG")` at `0x1400011a3`, then `SizeofResource`, `LoadResource` and `LockResource`, then `CreateFileA("brbconfig.tmp", GENERIC_READ|GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL)` at `0x140001252` and `WriteFile` of the resource size at `0x140001297`. The bytes are written unchanged, so the file equals the resource. The log shows the `CreateFile … Disposition: OverwriteIf` at 1:25:32.3612845 AM and `WriteFile … Length: 73` at 1:25:32.3629565 AM on `C:\binaries\brbbot\brbconfig.tmp`.
Observed at runtime; the byte-identity with the resource was verified statically (same 73 bytes, same SHA-256). Network activity in this window: none.

### 5. Decryption and parsing (`0x140002c50`, `0x1400012e0`)

`CreateFileA("brbconfig.tmp", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)` at `0x140002ca4` corresponds to the open at 1:25:32.3633785 AM, the `QueryStandardInformationFile … EndOfFile: 73` at 1:25:32.3634433 AM and the `ReadFile … Length: 73` at 1:25:32.3890549 AM. Between them the sample acquires the enhanced cryptographic provider — `CryptAcquireContextW(&prov, NULL, L"Microsoft Enhanced Cryptographic Provider v1.0", PROV_RSA_FULL, 0)` at `0x140002d1c`, retried with `CRYPT_NEWKEYSET` on `NTE_BAD_KEYSET` — which produces the container-file events in `…\Roaming\Microsoft\Crypto\RSA\S-1-5-21-3777368691-943496736-2945925315-1001\` between 1:25:32.3755677 AM and 1:25:32.3884504 AM, including the 52-byte write that creates it. `bcryptprimitives.dll` is mapped at 1:25:32.3761802 AM, the provider's crypto backend. `CryptCreateHash(CALG_MD5)`, `CryptHashData("YnJiYm90", 8)` and `CryptDeriveKey(CALG_RC4, 0x800000)` at `0x140002d9a`, `0x140002db7` and `0x140002de3` give the key `e2834a5bba1c28b7f536bd3ec5f1d8e0`; `CryptDecrypt` at `0x140002e7a` runs once because the file is one chunk.
`parse_config` at `0x1400012e0` then reads the seven keys in the order `uri`, `exec`, `file`, `conf`, `exit`, `sleep`, `encode` through the `strstr`/`strchr('=')`/`strchr(';')` extraction at `0x140001000`, zeroes the 0x51c-byte structure at `0x1400014fd`, stores the five strings at offsets 0x000, 0x104, 0x208, 0x30c and 0x410, converts `encode` with `sscanf("%2x")` into the byte at 0x514 and `sleep` with `strtol(…, 10)` into the value at 0x518. Any missing key aborts the whole parse with `0x80070057`.
Observed at runtime (file read, provider creation, one decrypt call); the resulting values were recovered statically and independently. Network activity in this window: none.

### 6. Beacon construction (`0x140001c10`)

Per iteration, `collect_process_list` at `0x140003300` resolves `ZwQuerySystemInformation` from the already-mapped `ntdll.dll` (`0x140003359`, `0x140003369`), calls it with class 5 in a doubling buffer until the call stops returning `STATUS_INFO_LENGTH_MISMATCH`, and concatenates the `ImageName` of each record with `;` between entries, substituting `Idle` for the null name of the Idle entry. `build_and_send_beacon` XORs every byte of that string with `0x5b` in place at `0x140001c9f`, hex-encodes it with `sprintf("%02x", …)` at `0x140001d3e`, gets the local address at `0x140001d54`, reads the computer name with `GetComputerNameA(…, &size)` where `size` is initialised to `0x104`, formats the URL at `0x140001e48`, decodes the host blob and frees that buffer immediately after `open_http_connection` returns, and sends the request at `0x140001ec7`.
`get_local_address` (`0x140001770`) uses `gethostname` then `gethostbyname` on that name and `inet_ntoa` on the first entry of `h_addr_list`; it opens no socket. `open_http_connection` (`0x140002f50`) sets the MSIE 8.0 user agent and three 60,000 ms timeouts and connects to port 80. `send_get_request` (`0x140003030`) opens a `GET` with `HTTP/1.1`, flags `0x8404f700`, the header `Connection: close`, and accepts the answer only if `HttpQueryInfoA` returns status 200.
Observed at runtime: eight requests with the exact structure above; decoding the `p=` fields with `0x5b` yields process lists beginning `Idle;System;Registry;smss.exe;csrss.exe;wininit.exe;` and ending `…;Procmon64.exe;Procmon64.exe;procexp64.exe;Wireshark.exe;dumpcap.exe;conhost.exe;…;brbbot.exe`. Network activity in this window: yes — one `GET` and one 200 response per iteration.

### 7. Response handling (`0x140001840`, `0x140001fb0`)

The body is read to completion with `InternetQueryDataAvailable` and `InternetReadFile` (`0x140001880`–`0x140001905`); the first carriage return, line feed and tab found are each replaced by a terminator; the text before the first space is compared with the four configuration keywords in the order `exec`, `exit`, `file`, `conf`; a match stores a code and, for three of them, the remaining bytes as an argument. `run_command` at `0x140001fb0` then starts a process, signals the exit event, rewrites and re-reads the configuration, or writes and starts a temporary file.
Read from the code. In the recorded run this function did execute once per beacon and took the "no match" exit at `0x140001bc5` — the responses were the 258-byte INetSim default page — but no command was dispatched, so none of the four handlers ran. Because the analysis never executed the sample, no handler was exercised by any means. Network activity in this window: the response read of the same beacon; no additional traffic.

### 8. Removal routine (`0x140002550`)

Reached when the beacon loop ends. `MoveFileExA(self, NULL, 4)` at `0x1400025ff`; `GetSystemWow64DirectoryA(…, 0x104)` with `GetSystemDirectoryA` as fallback, and a `<system directory>\<own file name>` string built with `strncpy`/`strncat` at `0x1400026e3` and `0x140002700`; `DeleteFileA("brbconfig.tmp")` at `0x14000270c`; `DeleteFileA` and `MoveFileExA(…, NULL, 4)` on that system-directory path; `RegOpenKeyExA` on the Run key, `RegDeleteValueA(hKey, "brbbot")`, `RegFlushKey`, `RegCloseKey`. The `%APPDATA%` copy this sample creates is not among the paths the routine deletes, and the system-directory path it deletes is one the sample never writes to; both are stated as read from the code, with no interpretation of the mismatch.
Read from the code only. Not observed at runtime: the log ends at 1:28:32.9002985 AM during the seventh beacon, and no `RegDeleteValue`, `DeleteFile` of `brbconfig.tmp` or reboot-deletion entry for the roaming copy appears. Network activity in this window: none recorded.

### Sandbox tags and heuristics reviewed

No automated-sandbox verdict, score or behavioural tag accompanies the evidence used for this post; the run was recorded with a process monitor and packet captures on a local guest, so there is no tag list to assess. Three items that a tag-driven workflow could misread are recorded here instead.

- The user-agent string `Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)` is set by the sample at `0x140002f76`, but the same string is common to legitimate WinINet callers that do not override it, so a "browser-like traffic" tag on this sample would be weak evidence on its own.
- The registry writes under `HKCU\…\Internet Settings\ZoneMap` and `…\5.0\Cache` are attributable to WinINet's per-user initialisation, not to sample code: the binary calls no registry function with those paths, and the events come from a WinINet worker thread of the process. A "modifies browser settings" tag would be a false positive here.
- The files enumerated in the reported process list include `Procmon64.exe`, `procexp64.exe`, `Wireshark.exe` and `dumpcap.exe`. They are the analysis tools present in the guest, not components of the infection; their appearance is the expected output of a full process enumeration. Conversely, the absence of any anti-analysis branch is a positive finding: the only reference to `IsDebuggerPresent` in the image sits inside C runtime fault reporting (`0x140004098`, `0x1400042b5`), reached only after a buffer-overrun or invalid-parameter fault.

Process attribution: every logged event carries process identifier 6796 and image name `brbbot.exe`. The parent process 4112 and any other component active during the window are not covered by this log, which is filtered to the single process; their behaviour is not described in this post.

## Reverse engineering notes

Program code occupies 20 functions; everything else in the image is the statically linked C runtime. The functions below are given in call order within each stage, with the Ghidra address and default name, the name assigned in this analysis, and the actions in chronological order.

### Portable executable layout

Machine `0x8664` (AMD64), PE32+ (`Magic 0x20b`), subsystem 2 (window), image base `0x140000000`, `SizeOfImage 0x19000`, entry point RVA `0x3f94`, linker 10.0, `TimeDateStamp 0x54ed67c2` (2015-02-25 06:12:18 UTC, alterable), `CheckSum 0`, `DllCharacteristics 0x8140` (`DYNAMIC_BASE`, `NX_COMPAT`, `TERMINAL_SERVER_AWARE`), characteristics `0x22`. Six sections: `.text` `0x1000`/`0xc29f`, `.rdata` `0xe000`/`0x385a`, `.data` `0x12000`/`0x3d00` (0x1400 raw), `.pdata` `0x16000`, `.rsrc` `0x17000`, `.reloc` `0x18000`; entropy of `.text` 6.35, `.rdata` 4.76, `.data` 1.97, `.rsrc` 1.87. No section is executable and writable, and no property of the layout indicates a packer.

Present data directories: import, resource, exception, base relocation, import address table. Absent: export, Transport Layer Security, debug, certificate, load configuration, bound and delayed import. The consequences are that there is no exported entry point, no Transport Layer Security callback, no code-view path to recover, and no signature.

Imports: `ADVAPI32` (14 entries, 5 registry and 9 cryptographic), `WININET` (9), `WS2_32` (5), `KERNEL32` (86 entries, of which program code calls 31), `USER32` (1, `GetDC`). `ZwQuerySystemInformation` is resolved at run time and does not appear in the import table.

### Entry point

`0x140003f94` (`entry`): `SUB RSP,0x28`; `CALL 0x140008994` (`__security_init_cookie`); `ADD RSP,0x28`; `JMP 0x140003df8` (`__tmainCRTStartup`). The cookie function reads `GetSystemTimeAsFileTime`, `GetTickCount`, `QueryPerformanceCounter`, `GetCurrentProcessId` and `GetCurrentThreadId`; those are the only references to the two timing functions in the image and they are not used as an environment check. `__tmainCRTStartup` runs `_mtinit`, `_heap_init`, `_ioinit`, `_cinit`, reads the command line and the start-up information, then calls `main` at `0x140003f47` and finally `ExitProcess` through `__crtExitProcess`. Both terminate tables are empty, so no constructor belongs to the sample.

### Stage: process start and initialisation

**`0x1400027c0` `FUN_1400027c0` — `bot_main`.** Callers: `__tmainCRTStartup` (`0x140003f47`). Callees: `GetDC`, `WSAStartup`, `install_autostart`, `drop_config_resource`, `parse_config`, `CreateEventW`, `build_and_send_beacon`, `read_and_parse_command`, `run_command`, `InternetCloseHandle` twice, `HeapFree`, `WaitForSingleObject`, `remove_autostart_and_files`, `WSACleanup`.

1. `GetDC((HWND)0x0)` at `0x1400027ed`; the device context is neither used nor released, and no other GDI call exists in the sample. Purpose not established from the code.
2. `WSAStartup(0x202, &wsaData)` at `0x1400027fd`; return value unchecked.
3. `install_autostart()` at `0x140002803`; return value unchecked, so a persistence failure does not stop execution.
4. `drop_config_resource()` at `0x140002808`, continued only when the returned value is non-negative.
5. `parse_config(&DAT_140014560)` at `0x14000281e`, same condition; on either failure control jumps to the removal routine.
6. `DAT_140014558 = CreateEventW(NULL, TRUE, FALSE, NULL)` at `0x140002838` — unnamed, manual-reset, initially non-signalled.
7. Loop from `0x140002856`: `build_and_send_beacon(&config, &hConnect, &hRequest)`; on success `read_and_parse_command(hRequest, &cmdStruct, &config)`; on success `run_command(&cmdStruct)`; `InternetCloseHandle(hRequest)`, `InternetCloseHandle(hConnect)`; `HeapFree` of the command argument if set; the 24-byte command structure zeroed; `WaitForSingleObject(DAT_140014558, DAT_140014a78)` at `0x1400028f7`, where `DAT_140014a78` is the configuration `sleep` field at structure offset `0x518`. `WAIT_TIMEOUT` continues, `WAIT_OBJECT_0` ends.
8. `remove_autostart_and_files()` at `0x140002907`, `WSACleanup()` at `0x14000290c`, return.

### Stage: persistence and staging

**`0x140002230` `FUN_140002230` — `install_autostart`.** Callers: `bot_main` (`0x140002803`). Callees: `GetModuleFileNameA`, `strrchr`, `GetEnvironmentVariableA`, `strstr`, `HeapAlloc`, `strncpy`, `strncat`, `CopyFileA`, `RegOpenKeyExA`, `RegSetValueExA`, `RegFlushKey`, `MoveFileExA`, `DeleteFileA`, `RegCloseKey`, `HeapFree`, `GetLastError`, memset (`0x1400044b0`).

1. Two 0x104-byte buffers zeroed, handle set to NULL, two flags cleared.
2. `GetModuleFileNameA(GetModuleHandleW(NULL), buf, 0x104)`; on failure `GetLastError` is converted to an HRESULT (`err & 0xffff | 0x80070000`) and returned.
3. `strrchr(path, '\\')` gives the file-name component including the separator.
4. `GetEnvironmentVariableA("APPDATA", buf, 0x104)`; if the variable is absent the function returns without writing anything.
5. `strstr(selfPath, appdataPath)` records whether the sample already runs from that directory.
6. A zeroed heap buffer of the combined length is filled with `strncpy(appdataPath)` and `strncat(fileName)`, producing `<%APPDATA%>\brbbot.exe`; allocation failure gives `0x8007000e`.
7. `CopyFileA(selfPath, target, FALSE)` at `0x1400023e2` — `FALSE` permits overwriting. The registry step is entered if the copy succeeded or if the sample was already running from that directory; otherwise the error is converted and returned without touching the registry.
8. `RegOpenKeyExA(0x80000002, "Software\Microsoft\Windows\CurrentVersion\Run", 0, 0x20006, &hKey)` at `0x140002432`; `0x20006` is `KEY_SET_VALUE` plus `KEY_WOW64_64KEY`, so the 64-bit view of the key is used and no prior existence check is made.
9. `RegSetValueExA(hKey, "brbbot", 0, 1 /*REG_SZ*/, target, strlen(target)+1)` at `0x14000247a`; `RegFlushKey(hKey)` at `0x140002498`.
10. If the sample was not already running from `%APPDATA%`, `MoveFileExA(selfPath, NULL, 4)` at `0x1400024b0` schedules the launched file for deletion at restart.
11. `MoveFileExA("brbconfig.tmp", NULL, 4)` at `0x1400024c3` — a relative path against the current directory, executed before `drop_config_resource` has written the file in this run, so on a first run it refers to a file from an earlier run or to nothing.
12. If the registry step failed and the copy had been made, `DeleteFileA(target)` rolls the copy back.
13. `RegCloseKey`, `HeapFree`, return.

**`0x140001150` `FUN_140001150` — `drop_config_resource`.** Callers: `bot_main` (`0x140002808`). Callees: `GetModuleHandleA`, `FindResourceA`, `SizeofResource`, `LoadResource`, `LockResource`, `CreateFileA`, `WriteFile`, `CloseHandle`.

1. `GetModuleHandleA(NULL)`; failure returns an HRESULT.
2. `FindResourceA(hModule, (LPCSTR)0x65, "CONFIG")` at `0x1400011a3`; the type name literal is at `0x14000fdf8`.
3. `SizeofResource`, `LoadResource`, `LockResource` give a pointer to the 73 ciphertext bytes inside the mapped image; no transformation is applied.
4. `CreateFileA("brbconfig.tmp", 0xc0000000, 1, NULL, 2 /*CREATE_ALWAYS*/, 0, NULL)` at `0x140001252`.
5. `WriteFile(hFile, pResource, SizeofResource(…), &written, NULL)` at `0x140001297`; `CloseHandle`.

### Stage: configuration decryption and parsing

**`0x140002c50` `FUN_140002c50` — `read_decrypted_config`.** Callers: `parse_config` (`0x14000131e`). Callees: `CreateFileA`, `GetFileSize`, `HeapAlloc`, `CryptAcquireContextW`, `CryptCreateHash`, `CryptHashData`, `CryptDeriveKey`, `ReadFile`, `CryptDecrypt`, `memcpy`, `CloseHandle`, `CryptDestroyHash`, `CryptDestroyKey`, `CryptReleaseContext`, `HeapFree`.

1. `CreateFileA("brbconfig.tmp", 1, 1, NULL, 3 /*OPEN_EXISTING*/, 0x80, NULL)` at `0x140002ca4`.
2. `GetFileSize`, then a zeroed heap allocation of `size + 1` for the plaintext; the returned length is `size + 1`.
3. `CryptAcquireContextW(&prov, NULL, L"Microsoft Enhanced Cryptographic Provider v1.0", 1 /*PROV_RSA_FULL*/, 0)` at `0x140002d1c`; if it fails with `0x80090016` (`NTE_BAD_KEYSET`) the same call is repeated with `dwFlags = 8` (`CRYPT_NEWKEYSET`). The provider call is what creates the per-user key container seen in the log.
4. `CryptCreateHash(prov, 0x8003 /*CALG_MD5*/, 0, 0, &hash)`, `CryptHashData(hash, (BYTE *)"YnJiYm90", 8, 0)`, `CryptDeriveKey(prov, 0x6801 /*CALG_RC4*/, hash, 0x800000, &key)` at `0x140002d9a`, `0x140002db7` and `0x140002de3`. The flag places 128 in the derive-entropy field, and the derived key is the MD5 of the eight ASCII bytes.
5. Loop: `ReadFile(hFile, chunk, 1000, &got, NULL)`; `final = got < 1000`; break if `got == 0`; `CryptDecrypt(key, 0, final, 0, chunk, &got)`; `memcpy(out, chunk, got)`; the chunk buffer is zeroed with memset after each pass; the output pointer advances.
6. Handles and provider released in order; the buffer holds the plaintext plus a terminator.

**`0x1400012e0` `FUN_1400012e0` — `parse_config`.** Callers: `bot_main` (`0x14000281e`), `run_command` (`0x1400021b1`). Callees: `read_decrypted_config`, `get_config_value` seven times, `strtol` wrapper (`0x140003704`), memset, `strncpy`, `sscanf("%2x")`, `HeapFree`.

1. `read_decrypted_config(&buf, &len)`; a negative result is returned unchanged.
2. Seven `get_config_value(buf, len, "<key>", &value)` calls, keys in the order `uri` `0x14000fe1c`, `exec` `0x14000fe20`, `file` `0x14000fe28`, `conf` `0x14000fe30`, `exit` `0x14000fe38`, `sleep` `0x14000fe40`, `encode` `0x14000fe48`. All seven must resolve, otherwise `0x80070057`.
3. Length validation: `encode` shorter than 3, each other value shorter than 0x105.
4. The whole 0x51c-byte structure is zeroed at `0x1400014fd`, then the values are stored with `strncpy` at 0x000, 0x104, 0x208, 0x30c and 0x410; `sscanf(encode, "%2x", &struct+0x514)`; `strtol(sleep, NULL, 10)` at 0x518.
5. Each temporary value is zeroed and freed.

**`0x140001000` `FUN_140001000` — `get_config_value`.** Copies the configuration text into a heap buffer so the original is not modified, finds the key with `strstr`, advances past `=` found with `strchr`, terminates the value at the `;` found with `strchr` when one exists, allocates `strlen(value)+3` zeroed bytes and `strncpy`s the value out. A missing key or missing `=` yields `0x80070057`.

**`0x140002940` `FUN_140002940` — `write_encrypted_config`.** Callers: `run_command` (`0x1400021a5`). Opens `brbconfig.tmp` with `GENERIC_WRITE` and `CREATE_ALWAYS` (`0x140002991`), repeats the same provider, MD5 and `CALG_RC4` derivation, allocates a 1,008-byte buffer and in a loop copies at most 1,000 input bytes, calls `CryptEncrypt(key, 0, final, 0, buf, &len)` and `WriteFile(hFile, buf, len, &written, NULL)` until the whole plaintext is written, then closes the file, frees the buffer and releases the provider. RC4 is a stream cipher, so the output file has the same length as the received configuration. Not observed at runtime: reaching it requires a `conf` command.

### Stage: beacon

**`0x140001c10` `FUN_140001c10` — `build_and_send_beacon`.** Callers: `bot_main` (`0x140002856`). Callees: `collect_process_list`, `get_local_address`, `GetComputerNameA`, `strlen`, `HeapAlloc`, `HeapFree`, `sprintf`, memset, `open_http_connection`, `send_get_request`, `GetLastError`.

1. A 0x104-byte computer-name buffer is zeroed; the format template `%s?i=%s&c=%s&p=%s` (`0x14000fe60`) is assembled on the stack.
2. `collect_process_list(&list)` at `0x140001ca4`.
3. Every byte of the list is XORed with the `encode` byte from configuration offset `0x514` in the loop at `0x140001ce0`–`0x140001cf7`.
4. `HeapAlloc(strlen*2 + 1)` and a `sprintf(pcVar, "%02x", byte)` loop with a two-byte destination stride (`0x140001d3e`) produce the hex form.
5. `get_local_address(&ip)` at `0x140001d54`; `GetComputerNameA(nameBuf, &size)` with `size = 0x104` at `0x140001d75`.
6. Five `strlen` calls and one allocation of their sum minus five, then `sprintf(url, "%s?i=%s&c=%s&p=%s", config.uri, ip, computerName, hexList)` at `0x140001e48`.
7. Host recovery at `0x140001e79`: a 14-byte heap buffer is filled from the three `.data` fields at `0x1400133e8`, `0x1400133f0` and `0x1400133f4` — bytes `23 33 23 6f 72 25 34 35 32 6f 23 38 41 00` at file offset `0x115e8` — and XORed with `0x41` in a 14-iteration loop, giving `brb.3dtuts.by`. The buffer is freed right after the connection is opened, so the decoded name exists only transiently.
8. `open_http_connection(host)` at `0x140001eae`; `send_get_request(hConnect, url)` at `0x140001ec7`; the two handles are written to the out parameters on success and converted errors are returned otherwise.

**`0x140003300` `FUN_140003300` — `collect_process_list`.** Callers: `build_and_send_beacon` (`0x140001ca4`).

1. `GetModuleHandleA("ntdll.dll")` and `GetProcAddress(hModule, "ZwQuerySystemInformation")` at `0x140003359` and `0x140003369`; the two literals are at `0x14000ffb8` and `0x14000ff98`.
2. A zeroed buffer starting at 0x1,000 bytes is allocated and passed to `ZwQuerySystemInformation(5, buf, size)`; while the status is `0xC0000004` the buffer is freed and the size doubled.
3. A 0x400-byte zeroed output string is allocated; the record chain is walked with `NextEntryOffset` at offset `0x00` and `ImageName.Buffer` at offset `0x40`; a NULL name becomes the wide literal `Idle` at `0x14000ffc8`.
4. `WideCharToMultiByte(0, 0, name, -1, ansi, 0x104, NULL, NULL)` converts the name in the active code page; the output buffer is doubled with `HeapReAlloc` when the appended name would not fit.
5. `strncat(out, ansiName, strlen(name))`, then `strncat(out, ";", 1)` for every record except the last, so the list is semicolon-separated with no trailing separator.

**`0x140001770` `FUN_140001770` — `get_local_address`.** Zeroes a 254-byte buffer, calls `gethostname(buf, 0xff)`, passes that name to `gethostbyname`, reads `*(hostent + 0x18)` then its first element as an IPv4 address, allocates 0x104 zeroed bytes and `sprintf`s the result of `inet_ntoa` into it.

**`0x140002f50` `FUN_140002f50` — `open_http_connection`.** `InternetOpenA("Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)", 1, NULL, NULL, 0)` at `0x140002f76` with `INTERNET_OPEN_TYPE_PRECONFIG`, so system proxy settings are inherited. A table at file offset `0x115d0` (`02 00 00 00 60 ea 00 00`, `06 00 00 00 60 ea 00 00`, `05 00 00 00 60 ea 00 00`) drives three `InternetSetOptionA` calls that set the connect, send and receive timeouts to 60,000 ms. `InternetConnectA(hInternet, host, 0x50, NULL, NULL, 3 /*INTERNET_SERVICE_HTTP*/, 0, 0)` follows; on failure the session handle is closed.

**`0x140003030` `FUN_140003030` — `send_get_request`.** `HttpOpenRequestA(hConnect, "GET", uri, "HTTP/1.1", NULL, &acceptTypes, 0x8404f700, 0)` at `0x14000306b`, where the verb literal is at `0x14000ff7c`, the version at `0x14000ff70` and the single accept entry `*/*` at `0x14000ff20`. The flag word is `INTERNET_FLAG_RELOAD` | `INTERNET_FLAG_NO_CACHE_WRITE` | `INTERNET_FLAG_IGNORE_CERT_CN_INVALID` | `INTERNET_FLAG_IGNORE_CERT_DATE_INVALID` | `INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTP` | `INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTPS` | `INTERNET_FLAG_HYPERLINK` | `INTERNET_FLAG_RESYNCHRONIZE` | `INTERNET_FLAG_PRAGMA_NOCACHE`; the two certificate flags have no effect on a plain HTTP request and `INTERNET_FLAG_SECURE` is absent. `HttpSendRequestA(hRequest, "Connection: close\r\n", 0x13, NULL, 0)` at `0x14000308e` sends no body. `HttpQueryInfoA(hRequest, 0x20000013, &status, &len /*4*/, NULL)` at `0x1400030bb` must report 200, otherwise the request handle is closed and 0 is returned.

### Stage: response and command dispatch

**`0x140001840` `FUN_140001840` — `read_and_parse_command`.** Callers: `bot_main` (`0x140002875`). The decompiler reports unreachable blocks in this function and produces a lossy body, so the description below comes from the disassembly at `0x140001840`–`0x140001c03`.

1. Accumulation: `InternetQueryDataAvailable(hRequest, 0, &available, 0)`; the body buffer is grown to `total + available + 4` with `HeapReAlloc(…, HEAP_ZERO_MEMORY, …)`, `InternetReadFile(hRequest, buf + total, available, &read)` appends, and the loop ends when `available` is 0. `total == 0` returns success without parsing.
2. `strchr(body, 0x0d)`, `strchr(body, 0x0a)` and `strchr(body, 0x09)` are each replaced with a terminator, first occurrence only, at `0x14000191a`–`0x140001944`.
3. `strchr(body, 0x20)` locates the end of the command token; if no space exists the whole string is the token.
4. Four `strncmp` comparisons against the configuration keyword fields, in the order `exec` (`config+0x104`) at `0x1400019ef` → code 1, `exit` (`config+0x208`) at `0x140001ab1` → code 2, `file` (`config+0x410`) at `0x140001b05` → code 4, `conf` (`config+0x30c`) at `0x140001b59` → code 3. For codes 1, 3 and 4 the text after the keyword is stored as the argument (`strncpy` for 1, `memcpy` for 3 and 4) with its length at structure offset `0x10` and its pointer at `0x08`. No match stores `0x80070057` at `0x140001bc5`.
5. The body buffer is freed at `0x140001be3`.

**`0x140001fb0` `FUN_140001fb0` — `run_command`.** Callers: `bot_main` (`0x140002885`). A 0x68-byte `STARTUPINFOA` (`cb = 0x68`) and a `PROCESS_INFORMATION` are zeroed, then the code at structure offset `0x00` selects:

- 1: `CreateProcessA(NULL, argument, NULL, NULL, 0, 0, NULL, NULL, &si, &pi)` at `0x140002201`; the error is read and discarded; the process handles are never waited on or closed.
- 2: `SetEvent(DAT_140014558)` at `0x1400021c2`, which ends the loop in `bot_main` and leads to the removal routine.
- 3: the argument is decoded two hex characters at a time with `sscanf(ptr, "%2x", &b)` into a heap buffer of `strlen/2` bytes, `write_encrypted_config(buffer, length)` at `0x1400021a5` re-encrypts and overwrites `brbconfig.tmp`, and `parse_config(&DAT_140014560)` at `0x1400021b1` reloads the live structure. The server therefore sends plaintext in hex and the sample stores ciphertext.
- 4: the same hex decoding, then `write_temp_and_execute(buffer, length)` at `0x1400020c1`. No decryption is applied to the payload.
- The decoded buffer is freed on every path.

**`0x140003100` `FUN_140003100` — `write_temp_and_execute`.** Callers: `run_command` (`0x1400020c1`).

1. Two 0x104-byte buffers, a 0x68-byte `STARTUPINFOA` and a `PROCESS_INFORMATION` are zeroed.
2. `GetTempPathA(0x104, dir)`; `GetTempFileNameA(dir, "brb", 0, fileName)` with the prefix literal at `0x14000ff94` — the resulting name is `<8-character prefix>brb<4-digit>.tmp` in the Windows temporary directory.
3. `CreateFileA(fileName, 0xc0000000, 1, NULL, 2, 0, NULL)` and `WriteFile(hFile, data, length, &written, NULL)`, then `CloseHandle`.
4. `CreateProcessA(NULL, fileName, NULL, NULL, 0, 0, NULL, NULL, &si, &pi)` at `0x1400032ae`.
5. On success `MoveFileExA(fileName, NULL, 4)` schedules the dropped file for deletion at restart.

### Stage: removal

**`0x140002550` `FUN_140002550` — `remove_autostart_and_files`.** Callers: `bot_main` (`0x140002907`).

1. `GetModuleFileNameA(GetModuleHandleW(NULL), buf, 0x104)`; `MoveFileExA(selfPath, NULL, 4)` at `0x1400025ff`.
2. `strrchr(selfPath, '\\')` for the file-name component.
3. `GetSystemWow64DirectoryA(dir, 0x104)`; on failure with error `0x78` (`ERROR_CALL_NOT_IMPLEMENTED`) or 0, `GetSystemDirectoryA(dir, 0x104)`.
4. A heap string `<system directory>\<own file name>` is built with `strncpy` and `strncat`.
5. `DeleteFileA("brbconfig.tmp")` at `0x14000270c`; `DeleteFileA(systemPath)`; `MoveFileExA(systemPath, NULL, 4)`.
6. `RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\Microsoft\Windows\CurrentVersion\Run", 0, 0x20006, &hKey)`; `RegDeleteValueA(hKey, "brbbot")`; `RegFlushKey(hKey)`; `RegCloseKey(hKey)`.

The `%APPDATA%` path written by `install_autostart` is never reconstructed here: the routine looks in the system directory instead. The behaviour is documented as written; no explanation for the difference is available from the file.

### Support routines and data

| Address | Name | Notes |
|---|---|---|
| `0x1400044b0` | memset (CRT) | 14 call sites in sample code, always `memset(dst, 0, len)`; used to clear stack paths and the decryption working buffer between chunks |
| `0x1400036f1` | strchr (CRT) | reached through the thunk at `0x1400036e8` |
| `0x140003704` | atoi wrapper | `strtol(param_1, NULL, 10)` |
| `0x140003884`, `0x140003720`, `0x140003940`, `0x140003af0`, `0x140004110`, `0x140003dd0`, `0x140003658` | sprintf, strncpy, strncat, strncmp, strlen, strrchr, sscanf | CRT, used with the format strings `%02x` (`0x14000fe54`), `%s` (`0x14000fe5c`), `%s?i=%s&c=%s&p=%s` (`0x14000fe60`) and `%2x` (`0x14000fe50`) |
| `0x140014560`–`0x140014a7c` | configuration structure | 0x51c bytes: five 260-byte fields, the encode byte at 0x514, the sleep value at 0x518 |
| `0x1400133e8` | host blob | 14 bytes, XOR `0x41`, decodes to `brb.3dtuts.by` |
| `0x1400133d0` | WinINet option table | three option/value pairs, all values `0xea60` |
| `0x140014540` | command structure | code, argument pointer, argument length |
| `0x140014558` | event handle | the single synchronisation object |

### Anti-analysis findings

No environment check exists in sample code. Absent from the image, outside C runtime error handling and console I/O: `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `OutputDebugString`, `FindWindow`, `GetForegroundWindow`, `GetCursorPos`, timing-based checks using `GetTickCount` or `QueryPerformanceCounter` (both referenced only in `__security_init_cookie`), `Sleep` in sample code (the four references are the out-of-memory retries inside the CRT heap-allocation wrappers `_malloc_crt`, `_calloc_crt`, `_realloc_crt` and `_recalloc_crt`, at `0x140008b12`, `0x140008b99`, `0x140008c1f` and `0x140008cac`), `GetVersionEx`, `GlobalMemoryStatusEx`, registry or Windows Management Instrumentation queries for hardware or firmware identifiers, `CreateToolhelp32Snapshot`, virtual-memory allocation and cross-process write APIs, and any window hook. `MessageBoxW`, `GetProcessWindowStation`, `GetUserObjectInformationW`, `GetLastActivePopup`, `GetActiveWindow` and the string `CONOUT$` are C runtime error-reporting residue and are never called by sample code.

The obfuscation present serves detection avoidance rather than analysis resistance: the C2 name is stored as an XOR blob and freed after use, the configuration is RC4-encrypted on disk and its plaintext does not occur in the file (the sequence `uri=` is not present in the 75,776 bytes), the process list is XORed and hex-encoded inside the URI, and the four command keywords are spelled backwards.

### Unpacking

No unpacking stage exists. The imports resolve statically except `ZwQuerySystemInformation`, which is fetched from an already-loaded module; no section is written or decrypted at run time; no self-extraction, no dropped loader, and no second executable is referenced. The only file written by the sample itself is the configuration copy of the embedded resource.

### Cryptography

| Use | Algorithm | Provider call | Key |
|---|---|---|---|
| Configuration file, both directions | RC4, 128-bit | `CryptAcquireContextW` / `CryptCreateHash` / `CryptHashData` / `CryptDeriveKey` / `CryptEncrypt` / `CryptDecrypt` | `MD5("YnJiYm90")` = `e2834a5bba1c28b7f536bd3ec5f1d8e0` |
| Beacon payload | single-byte XOR then hex | none (inline loop) | byte from configuration key `encode`, value `0x5b` |
| Host name | single-byte XOR | none (inline loop) | constant `0x41` |

No hashing of integrity data, no signing, no public-key operation, no transport encryption: the HTTP request carries the certificate-ignoring flags even though the connection is never TLS.

### Configuration decoding, reproducible statically

The 73 bytes at file offset `0x12270` are the encrypted configuration; the file `brbconfig.tmp` recorded in the capture is byte-identical to them. Decryption with the derived key gives:

```text
uri=ads.php;exec=cexe;file=elif;conf=fnoc;exit=tixe;encode=5b;sleep=30000
```

A decoder that performs only the key derivation read from the code:

```python
import hashlib
blob = open(CONFIG_PATH, 'rb').read()          # 73 bytes
key = hashlib.md5(b'YnJiYm90').digest()        # RC4 key, 128-bit
S = list(range(256)); j = 0
for i in range(256):
    j = (j + S[i] + key[i % 16]) & 0xff
    S[i], S[j] = S[j], S[i]
out = bytearray(); i = j = 0
for b in blob:
    i = (i + 1) & 0xff; j = (j + S[i]) & 0xff
    S[i], S[j] = S[j], S[i]
    out.append(b ^ S[(S[i] + S[j]) & 0xff])
print(out.decode())
```

Beacon payload:

```python
p = bytes.fromhex(uri.split('p=')[1])
print(bytes(c ^ 0x5b for c in p).decode())     # 0x5b = configuration "encode"
```

The decoded list from the first beacon begins `Idle;System;Registry;smss.exe;csrss.exe;wininit.exe;` and contains 122 entries, confirming that the shipped configuration was the one in use during the capture.

### Functions and regions not analysed

| Range | Reason |
|---|---|
| Approximately 190 functions in `0x140004110`–`0x14000bd70` | Statically linked Microsoft C runtime (formatted I/O, string routines, locale and multibyte conversion, thread-local storage, heap and file-descriptor layers, error reporting). Reached by sample code only through the documented calls in the table above, always with sample-independent arguments. |
| `__tmainCRTStartup`, `__security_init_cookie` internals | Described to the point where `main` is reached; the rest is CRT behaviour. |
| `.pdata`, `.reloc` | Exception-directory and relocation data; no code. |
| Memory of the running process | Not available; the sample was not executed for this analysis. |
| The archive supplied with the sample | An AES-encrypted ZIP (local-header method 99, encrypted entry flag set), 38,113 bytes, SHA-256 `7d6641891b4e830a2ed261db0b380f278c5e324b4a785607ca356d18d854cf46`, containing one entry named `f47060d0f7de5ee651878eb18dd2d24b5003bdb03ef4f49879f448f05034a21e.exe` with an uncompressed size of 75,776 bytes. No password accompanies the evidence, so it was not unpacked; the entry size matches the analysed file. |
| Other processes and components in the laboratory | The process-monitor log is filtered to process identifier 6796, and the parent process 4112 is not identified in the evidence. Nothing in this post describes them. |

## Detection

### Portable Executable content

Statically detectable properties, all verified against the file:

| Feature | Value |
|---|---|
| Resource type name | `CONFIG` (custom, not `RCDATA`), one entry, identifier 101, 73 bytes |
| Literal strings | `brbconfig.tmp`, `YnJiYm90`, `uri`, `exec`, `file`, `conf`, `exit`, `sleep`, `encode`, `%2x`, `%02x`, `%s?i=%s&c=%s&p=%s`, `APPDATA`, `Software\Microsoft\Windows\CurrentVersion\Run`, `brbbot`, `ZwQuerySystemInformation`, `ntdll.dll`, `GET`, `HTTP/1.1`, `*/*`, `brb`, `Idle`, `Microsoft Enhanced Cryptographic Provider v1.0` |
| Encoded data | 14-byte host blob `23 33 23 6f 72 25 34 35 32 6f 23 38 41 00` at offset `0x115e8`; 24-byte timeout table at offset `0x115d0` |
| Import set | `WININET` (9) plus `ADVAPI32` (14, of which nine are `Crypt*` and five `Reg*`) in a GUI-subsystem x64 executable that imports exactly one `USER32` function (`GetDC`) and no `CreateThread`, `VirtualAlloc` or `WinExec` |
| Header | `TimeDateStamp 0x54ed67c2`, `CheckSum 0`, `SizeOfImage 0x19000`, no debug, export, certificate or load-configuration directory |

The combination is the useful part: a 64-bit graphical executable that imports the cryptographic provider, the registry writer and WinINet, references no window class and no thread API, and carries a single resource of a custom type name.

### YARA

```yara
rule M_Win32_Brbbot_BeaconClient
{
    meta:
        description = "Detects the brbbot HTTP beacon client by its configuration handling, beacon format and encoded host blob"
        author      = "Y2GX64"
        date        = "2026-12-10"
        hash        = "f47060d0f7de5ee651878eb18dd2d24b5003bdb03ef4f49879f448f05034a21e"
    strings:
        $cfg   = "brbconfig.tmp"                ascii
        $key   = "YnJiYm90"                     ascii
        $fmt   = "%s?i=%s&c=%s&p=%s"            ascii
        $run   = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii
        $sysi  = "ZwQuerySystemInformation"     ascii
        $ua    = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)" ascii
        $host  = { 23 33 23 6F 72 25 34 35 32 6F 23 38 41 00 }
        $type  = "CONFIG"                       ascii
    condition:
        uint16(0) == 0x5A4D and
        pe.number_of_sections == 6 and
        pe.machine == pe.MACHINE_X64 and
        5 of ($cfg, $key, $fmt, $run, $sysi, $host, $type)
}

rule M_Win32_Brbbot_ConfigFile
{
    meta:
        description = "Matches the shipped brbconfig.tmp configuration blob (RC4 ciphertext, 73 bytes). Narrow: it identifies this configuration, not the family."
        author      = "Y2GX64"
        date        = "2026-12-10"
    condition:
        filesize == 73 and
        sha256(0, filesize) == "ee20ec1f9a574280270c0045caa6eda5b35b35d131e7a45db7d0afdaef131e08"
}
```

The first rule deliberately requires five of the seven literal indicators rather than the user-agent string alone, which is shared with unrelated WinINet callers, and rather than `"CONFIG"` alone, which occurs in benign binaries. The second rule is a hash pin for the configuration shipped with this sample; a `conf` command would replace it with different bytes, so file-content hunting should prefer the resource pattern of the first rule.

### File system

- A 73-byte `brbconfig.tmp` sitting next to an executable in a non-standard directory, with the byte pattern of the resource, is not a name any Windows component creates.
- An executable copy in `%APPDATA%` whose last-write time equals that of a file elsewhere on the volume, combined with a `PendingFileRenameOperations` entry for the original path.
- Files named `*brb????.tmp` in the Windows temporary directory, created by `GetTempFileNameA` with the prefix `brb`.
- Absence-of-trace behaviour that is itself detectable: after a reboot the launched file, `brbconfig.tmp` and any dropped temporary file are deleted by the session manager, while the `%APPDATA%` copy and the Run value remain.

### Registry

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` value `brbbot` of type `REG_SZ` pointing at `%APPDATA%\brbbot.exe`, written with `KEY_WOW64_64KEY` access; on a 64-bit system the same sample does not write the Wow6432Node copy, so only the 64-bit view is affected.
- `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations` entries whose second (destination) string is empty for a path in the directory the process was started from.

### Process behaviour

- A GUI-subsystem process that calls no windowing function other than `GetDC(NULL)` and no thread-creation function, yet enumerates every process on the system with `ZwQuerySystemInformation` within the first second after `WSAStartup`.
- A short-lived handle pattern: one WinINet session, connection and request per beacon, all three closed 40–90 ms later, repeated at a fixed 30-second interval with no jitter.

### Network

- HTTP/1.1 `GET` requests whose URI contains `?i=<IPv4>&c=<host name>&p=` followed by three thousand or more hex characters, with `Connection: Close` and `Cache-Control: no-cache`, every 30 seconds to the same host.
- The `p=` value decoded as hex then XORed with a single byte yields a semicolon-separated list of process names, which is a cheap confirmation step for an analyst who has the PCAP but not the configuration.
- The `Host:` header value is the only network indicator that appears in cleartext; the name itself is never a string in the binary, so file-based hunting for it fails.

### Memory

The decoded host string lives in a 14-byte heap allocation that is freed in the same function, so a memory signature should target the encoded blob at `.data` offset `0x115e8`, which stays resident, or the plaintext configuration in the heap buffer allocated by `read_decrypted_config`, which contains the seven `key=value;` pairs before they are split.

## MITRE ATT&CK

Entries marked *(analyst mapping)* are inferences from code behaviour rather than techniques with a detection or runtime observation behind them.

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1106 Native API *(analyst mapping)* | `CreateProcessA` called with the server-supplied command line at `0x140002201` and with the temporary file path at `0x1400032ae`; both paths are code-derived and were not exercised in the evidence |
| Persistence | T1547.001 Registry Run Keys Startup Folder | `RegSetValueExA(HKLM\…\Run, "brbbot", REG_SZ, "%APPDATA%\brbbot.exe")` at `0x14000247a`; recorded in the capture at 1:25:32.3523750 AM with data `C:\Users\w10analysis\AppData\Roaming\brbbot.exe` |
| Persistence | T1543? — not tagged | No service, driver, scheduled task or WMI subscription is created; the binary references the corresponding APIs nowhere |
| Defense Evasion | T1070.004 File Deletion | `MoveFileExA(src, NULL, 4)` for the launched file, `brbconfig.tmp` and the dropped temporary file, at `0x1400024b0`, `0x1400024c3` and `0x1400032c6`; `DeleteFileA` in the removal routine. The two reboot-delete registrations are recorded in the capture |
| Defense Evasion | T1027 Obfuscated Files or Information | RC4 ciphertext configuration in a custom-typed resource; the C2 name stored XOR `0x41`; the process list XOR `0x5b` and hex-encoded; command keywords reversed |
| Defense Evasion | T1140 Deobfuscation Decode Files or Information | `CryptDeriveKey` with `CALG_RC4` followed by `CryptDecrypt` at `0x140002de3`/`0x140002e7a`, observed as the read of the 73-byte file at 1:25:32.3890549 AM |
| Discovery | T1057 Process Discovery | `ZwQuerySystemInformation(5, …)`, resolved with `GetProcAddress` at `0x140003369` and called indirectly at `0x1400033ec`; the resulting list appears in all eight captured beacons, 116 to 122 entries each |
| Discovery | T1033 System Owner/User Discovery | `GetComputerNameA` at `0x140001d75`; the value `DESKTOP-EMBRA04` is sent as the `c=` parameter |
| Discovery | T1016 System Network Configuration Discovery *(analyst mapping)* | `gethostname` and `gethostbyname` at `0x1400017b8`/`0x1400017c3` resolve the local address for the `i=` parameter; no socket is opened, so this is host-address resolution rather than network enumeration |
| Command and Control | T1071.001 Web Protocols | Eight HTTP/1.1 `GET` requests to port 80 with a browser-identifying user agent; `Host: brb.3dtuts.by`, `Connection: Close` |
| Command and Control | T1105 Ingress Tool Transfer *(analyst mapping)* | The `file` handler writes a server-supplied payload to `%TEMP%\brbNNNN.tmp` and starts it in `write_temp_and_execute` (`0x140003100`, `CreateProcessA` at `0x1400032ae`); no such transfer occurred in the evidence |
| Command and Control | T1095? / T1573? — not tagged | No non-application-layer protocol and no encrypted channel: the transport is plaintext HTTP and the certificate-ignoring flags are inert on a non-TLS request |
| Command and Control | T1008? — not tagged | Only one host name is stored, with no fallback, alternate port or name-list; the code has no second channel |
| Collection | T1057 overlap — not tagged separately | The process list is collected and sent in the same call chain already recorded under Discovery; tagging both would double-count one function |
| Exfiltration | T1041 Exfiltration Over C2 Channel *(analyst mapping)* | The beacon carries collected host data to the server in the query string. The data is limited to the computer name, the local address and the process list, and its delivery was observed; the classification as exfiltration is a mapping choice rather than a separate observation |
| Privilege Escalation | — none tagged | The Run key is written under `HKLM`, which requires already-elevated rights, but no escalation technique is attempted: no token, service, driver or abuse-of-privilege code exists |
| Credential Access | — none tagged | No hooking, no credentials or browser storage access, no Local Security Authority Subsystem Service access, no Data Protection API use |
| Impact | — none tagged | No file encryption, deletion of user data, service stop or persistence denial anywhere in the code |

## Confidence and limits

**Observed.** The sample ran once as process identifier 6796 from `C:\binaries\brbbot\brbbot.exe`. It copied itself to `C:\Users\w10analysis\AppData\Roaming\brbbot.exe` (75,776 bytes), wrote `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\brbbot` as `REG_SZ` with that path, flushed the key, added two `PendingFileRenameOperations` entries for the launched file and for `brbconfig.tmp`, wrote `C:\binaries\brbbot\brbconfig.tmp` (73 bytes, identical to the embedded `CONFIG`/101 resource), read it back, created a CryptoAPI key container for the user, resolved `brb.3dtuts.by` (answered by the laboratory sink with `192.168.122.10`) and sent seven HTTP `GET` requests at 30-second intervals whose decoded `p=` fields contain the process list of the guest. Each answer was `HTTP/1.1 200` with a 258-byte INetSim page. No command was executed, no second file was dropped, and no other address was contacted.

**From the code only.** The four command handlers (`exec`, `exit`, `conf`, `file`), the response-grammar parsing, the removal routine, the `%TEMP%\brbNNNN.tmp` naming, the re-encryption of a configuration received in the `conf` argument, and the exact arguments of every call quoted above, including the 60,000 ms timeouts, the request-flag word `0x8404f700`, the XOR constants `0x5b` and `0x41`, and the `WAIT_TIMEOUT` loop condition. Nothing in this category was exercised by anything.

**Inferred.** That the eight additional threads recorded inside the process belong to system libraries rather than to the sample, since the image references no thread-creation function. That the configuration values `cexe`, `tixe`, `fnoc` and `elif` were chosen as reversed forms of the key names, based on the letter-by-letter correspondence visible in the decrypted configuration. That the sample was intended to run on 64-bit Windows with a 32-bit-compatibility branch in the removal routine left from an earlier code base — the system-directory path it deletes is one this binary never creates. That the laboratory's INetSim answers stand in for real name resolution and hosting, so the infrastructure actually used by this variant is unknown.

**Not established.** Whether any C2 server was reachable outside the laboratory, and where it is hosted. Whether the sample is one variant of a larger family, or whether the configuration was ever updated in the wild. What a server would send, because no command was issued during the recording. The identity of parent process 4112 and of anything that ran before the sample. Whether the Run key is read correctly on every Windows release, since no reboot was recorded. Whether the deletion of the `%APPDATA%` copy ever occurs, as the cleanup code does not name that path. No memory image of the running process was available, so nothing about the process state beyond what the log and captures show is claimed. Evidence not analysed for this post: the encrypted archive supplied with the sample, other processes in the guest during the capture window, and the file contents of the two artifacts that were created and then deleted by the operating system's cache manager.

## References

- Malware name and classification convention, Microsoft Defender Threat Intelligence documentation: [Malware naming and classification](https://learn.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description-naming-and-classification)
- `MoveFileExA`, including `MOVEFILE_DELAY_UNTIL_REBOOT`: [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexa)
- `RegSetValueExA` and `KEY_WOW64_64KEY`: [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regsetvalueexa)
- `CryptDeriveKey` and the `CRYPT_DERIVE_MASK` field: [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptderivekey)
- `ZwQuerySystemInformation`, `SYSTEM_PROCESS_INFORMATION` class 5: [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-zwquerysysteminformation)
- `HttpOpenRequestA` and the `INTERNET_FLAG_*` values: [learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/api/wininet/nf-wininet-httpopenrequesta)
- RC4 keystream: [RFC 6229](https://datatracker.ietf.org/doc/html/rfc6229); MD5: [RFC 1321](https://datatracker.ietf.org/doc/html/rfc1321)
- MITRE ATT&CK technique pages: [T1547.001](https://attack.mitre.org/techniques/T1547/001/), [T1070.004](https://attack.mitre.org/techniques/T1070/004/), [T1027](https://attack.mitre.org/techniques/T1027/), [T1140](https://attack.mitre.org/techniques/T1140/), [T1057](https://attack.mitre.org/techniques/T1057/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1016](https://attack.mitre.org/techniques/T1016/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1105](https://attack.mitre.org/techniques/T1105/), [T1041](https://attack.mitre.org/techniques/T1041/), [T1106](https://attack.mitre.org/techniques/T1106/)
- Ghidra reverse-engineering framework, version 12.1.2: [ghidra-sre.org](https://ghidra-sre.org/)
- YARA module reference for the `pe` and `sha256` constructs used above: [yara.readthedocs.io](https://yara.readthedocs.io/en/stable/modules/pe.html)
