---
title: "PWS:Win32/Renpy!exe_SGHL2026(Setup.exe)"
description: "A 4,479,344-byte PE32+ x86-64 Go executable (`Setup.exe`, module path `VertexGrid`, header timestamp 0) packaged in a 146.0 MB archive of 23 binary assets and a `Password 2026.txt` lure. The file carries a 279,040-byte blob in `.rdata`; five byte-wise passes turn it into a 253,440-byte PE32+ x86-64 image with ImageBase 0x140000000, SizeOfImage 0x40000, header timestamp 2026-10-16 20:23:35 UTC (alterable), linker 14.0, no Rich header, and the plain build tag `5a4378fb90db39f09c7b18d1f314e645`."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-10-24
---

*Analysis date: 9 December 2026. Static analysis with GoReSym, Ghidra headless, objdump, pefile and offline re-implementations of the decoding routines; no extracted component was executed. Runtime evidence: Triage sample `261023-sptlkss16k` (Windows 10 `win10v2004-20260911-en` and Windows 11 `win11-20260911-en`, user `Admin`), its memory dumps, and the `win10.pcapng` / `win11.pcapng` captures. No host or URL was contacted from the analysis environment.*

## Summary

`Setup.exe` is a Go loader. It installs a hook that makes `advapi32!GetUserNameA` return the fixed name `e3vcgR`, decodes a 279,040-byte blob from its own `.rdata`, maps the 253,440-byte PE inside it at 0x140000000 with `VirtualAlloc`, applies relocations, resolves imports, registers the exception table and calls the image entry point at RVA 0x20d0. The mapped image is a native x86-64 client with API hashing, direct system calls, three anti-analysis gates, a WinHTTP POST client, and code for browser, Steam and Roblox credential collection.

**In both sandbox runs the mapped client sent one check-in, one multipart upload of about 1.28 KB and one ping to `134.122.94.188:8312`, all with the `Host` header set to `github.com` and the URI `/categories`; the server answered every POST with `405 Not Allowed`, so no tasking, collection output or persistence was observed.**

The process tree is short: Explorer opens the archive, `rundll32.exe` handles the shell extraction request, `7zG.exe` unpacks `SGHL2026.zip`, and `Setup.exe` runs as the terminal process. The first C2 candidate, `orbixt.click` → `178.105.61.106:7682`, received five connection attempts and no SYN-ACK before the client moved to `darcy19.my` → `134.122.94.188`. The capture contains no DNS query for the Ethereum RPC host named in the code, and no file was written to disk by the sample.

| | |
|---|---|
| Sample | `SGHL2026.zip` (146.0 MB; SHA-256 `810de9245e0594c2ed0b3ed7e8061c7e578c86852b42d4699311f36812c31e7e`), containing `Setup\Setup.exe` and 24 accompanying files |
| SHA-256 | Loader `f917057ccc62fdc30725a7c036c00a85909b49aa6f249703add11a00579bf0e6`; decoded 279,040-byte buffer `e97758da81de1440ae50ff2ac945da685152997b004a55544a8bcb2de7d7a6da`; 253,440-byte PE `b2fa6c0072079665eecfe035aeddafb389afe4b6057a493ce7ba866d010f69ad` |
| Detection-style name | `PWS:Win32/Renpy.SGHL2026`, converted from the case label `PWS_Win32Renpy!exe_SGHL2026`; not checked against a vendor detection feed. The platform matches: both files are native x86-64 PE32+, with no .NET metadata. The name `Renpy` appears only in the case label; the files do not use it internally. |
| Header timestamp | Loader 0 (Go linker default); stage-2 PE `0x6AD287C7` = 2026-10-16 20:23:35 UTC (a header field and alterable) |
| Environment | Triage Windows 10 `win10v2004-20260911-en` and Windows 11 `win11-20260911-en`, user `Admin`; 350 s / 329 s and 354 s / 333 s kernel/network limits |
| Evidence | Triage report `261023-sptlkss16k` and memory dumps `668-52-0x0000000140000000-0x0000000140040000-memory.dmp`, `1436-52/53/54-…`; `win10.pcapng` (1,316 frames) and `win11.pcapng` (282 frames); static disassembly and decoded strings |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **Manual PE mapping.** The loader does not call `LoadLibrary` on the payload. It allocates memory at the payload's preferred base, copies headers and sections, applies base relocations to the actual load address, fills the import address table with `GetProcAddress` results, registers the exception directory with `RtlAddFunctionTable`, and jumps to the entry point.
- **API hashing.** Instead of storing function names, the mapped client stores 32-bit CRC-32 values and walks the PEB loader list and each module's export directory to find the matching export. The variant here uses reflected polynomial 0xEDB88320, seed 0x96577E78 and a final bitwise NOT; module names are lower-cased before hashing.
- **Direct system calls.** The client parses the ntdll export table, records the system service number (SSN) of each `Nt*`/`Zw*` function it needs, and executes the `syscall` instruction itself. The calls therefore do not pass through the ntdll user-mode stubs where userland hooks commonly sit.
- **Dead-drop resolver.** A blockchain JSON-RPC `eth_call` can read a contract's stored string without a conventional server. The code contains such a request, but no lookup of the RPC host appears in either capture.
- **HTTP host-header mismatch.** The TCP connection goes to `134.122.94.188:8312`, while the request carries `Host: github.com`. A network log that records only the header sees a GitHub host name; a flow record sees the actual address.
- **Analysis gates.** Before its main loop, the client checks for DLLs associated with sandbox and VM tooling, looks for a decoy mailbox file, clears any process instrumentation callback, and builds a hard-error message box that asks the user to cancel the run.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">Execution chain</div><div class="fig-sub">Six stages from the archive to the code-only collection routines; dashed boxes were not observed at runtime</div></div><div class="fig-draw"><svg viewBox="0 0 760 330" role="img" aria-label="Chain: SGHL2026.zip is unpacked by 7-Zip and Setup.exe starts; the Go loader hooks GetUserNameA and decodes a blob; the blob is mapped at 0x140000000 and its entry point is called; stage-2 gates check modules, a PST file and show a warning; the client posts check-in, upload and ping to 134.122.94.188:8312 with Host github.com; collection and tasking remain code only" xmlns="http://www.w3.org/2000/svg" font-family="inherit" font-size="12">
<defs><marker id="rpa" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="var(--ink-3)"/></marker></defs>
<g fill="var(--bg)" stroke="var(--ink-3)" stroke-width="1.2">
<rect x="10" y="20" width="220" height="74" rx="3"/>
<rect x="270" y="20" width="220" height="74" rx="3" stroke-dasharray="4 3"/>
<rect x="530" y="20" width="220" height="74" rx="3" stroke-dasharray="4 3"/>
<rect x="530" y="130" width="220" height="74" rx="3" stroke-dasharray="4 3"/>
<rect x="270" y="130" width="220" height="74" rx="3" stroke="var(--accent)"/>
<rect x="10" y="130" width="220" height="74" rx="3" stroke-dasharray="4 3"/>
</g>
<g fill="var(--ink)">
<text x="20" y="42" font-weight="600">1. Delivery</text><text x="20" y="60">SGHL2026.zip → 7-Zip</text><text x="20" y="75">Setup.exe starts</text><text x="20" y="89">observed: process tree</text>
<text x="280" y="42" font-weight="600">2. Loader and hook</text><text x="280" y="60">GetUserNameA → e3vcgR</text><text x="280" y="75">blob at .rdata 0x706628</text><text x="280" y="89">code only</text>
<text x="540" y="42" font-weight="600">3. Decode and map</text><text x="540" y="60">5 passes → 253,440 B PE</text><text x="540" y="75">VirtualAlloc 0x140000000</text><text x="540" y="89">code only; dump range fits</text>
<text x="540" y="152" font-weight="600">4. Gates</text><text x="540" y="170">18 module hashes, *.pst</text><text x="540" y="185">NtRaiseHardError warning</text><text x="540" y="199">code only</text>
<text x="280" y="152" font-weight="600" fill="var(--accent)">5. C2 exchange</text><text x="280" y="170">check-in 89 B → upload 1.28 KB</text><text x="280" y="185">ping 23 B; all replies 405</text><text x="280" y="199">observed: frames</text>
<text x="20" y="152" font-weight="600">6. Collection and tasking</text><text x="20" y="170">eth_call resolver, browser,</text><text x="20" y="185">Steam, Roblox; run_payload</text><text x="20" y="199">code only</text>
</g>
<g stroke="var(--ink-3)" stroke-width="1.2" fill="none" marker-end="url(#rpa)">
<path d="M230,57 L268,57"/><path d="M490,57 L528,57"/><path d="M640,94 L640,128"/><path d="M530,167 L492,167"/><path d="M270,167 L232,167"/>
</g>
<g fill="var(--ink-3)" font-size="11"><text x="10" y="238">Solid: runtime evidence (process list, capture frames, memory-dump range).</text><text x="10" y="254">Dashed: read from the files only; no runtime interaction recorded.</text><text x="10" y="282" font-weight="600" fill="var(--ink)">Endpoint reached in both runs</text><text x="10" y="299">134.122.94.188:8312 · POST /categories · Host: github.com</text><text x="10" y="314">Chrome/117.0.0.0 · 405 Not Allowed for all three POSTs</text></g>
</svg></div><figcaption>The archive and process start are observed; so is the HTTP exchange. The hook, the in-memory mapping, the three gates and the collection code are read from the files. The Triage memory dumps cover exactly the mapped image range, but they were not compared byte by byte.</figcaption></figure>

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Three-stage view from the case folder</div><div class="fig-sub">Archive extraction, Setup.exe start, connection to darcy19.my</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Renpy!exe_SGHL2026/analyst-flow.png" alt="Flow chart with three nodes: user extracts content of the archive, Setup.exe runs, Setup.exe connects back to the C2 server darcy19.my" width="162" height="322" loading="lazy" /></div><figcaption>The three nodes follow the runtime sequence. The chart shows only the outer chain; the loader and stage-2 internals are expanded in the sections below.</figcaption></figure>

## Indicators of compromise

### Files

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\Users\Admin\AppData\Local\Temp\SGHL2026.zip` | Pre-existing | `810de9245e0594c2ed0b3ed7e8061c7e578c86852b42d4699311f36812c31e7e` | Submitted archive (146.0 MB), opened by Explorer in both runs |
| `C:\Users\Admin\AppData\Local\Temp\SGHL2026\Setup\Setup.exe` | Pre-existing | `f917057ccc62fdc30725a7c036c00a85909b49aa6f249703add11a00579bf0e6` (MD5 `405e4e43cd818025dd0ef40ff4a25cbf`) | Go loader, terminal process in both runs |

The same folder holds `Password 2026.txt` and 23 binary files (`.dll`, `.pak`, `.wem`, `.res`, `.sys`, `.bin`, `.cfg`, `.ini`, `.md5`, `.lic`, `.key`, `.umap`, `.dat`, `.bank`, `.bnk`). The 23 binary files were left out of the table because `Setup.exe` contains no reference to their names, each measures 8.0 bits per byte of entropy, and none was read. The archive and its contents were already on disk when the sample started; no file was created by `Setup.exe` or by the mapped client in either run, and Triage lists no dropped file. No exfiltration bundle was observed.

Triage also lists memory dumps under `memory/` (`668-52-0x0000000140000000-0x0000000140040000-memory.dmp` on Windows 10; `1436-52`, `1436-53` and `1436-54-0x0000000140000000-0x0000000140040000-memory.dmp` on Windows 11). These are sandbox captures of the mapped image range, not files written by the sample.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Triage process list, Windows 10 run</div><div class="fig-sub">Explorer, rundll32, 7-Zip and Setup.exe</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Renpy!exe_SGHL2026/triage-win10-processes.png" alt="Triage Processes section listing C:\Windows\Explorer.exe with the SGHL2026.zip idlist command, rundll32.exe with the shell32 SHCreateLocalServerRunDll command, 7zG.exe extracting SGHL2026, and the terminal Setup.exe process" width="909" height="1287" loading="lazy" /></div><figcaption>The extraction and start commands are reproduced in the Command lines section. No child process is attributed to Setup.exe.</figcaption></figure>

### Registry

| Key | Value | Purpose |
|---|---|---|
| `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Hostname` | queried by `Setup.exe` | Read the configured host name |
| `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Domain` | queried by `Setup.exe` | Read the configured domain name |

Only reads are recorded; no registry write is attributed to the sample. The host and domain values are consistent with the `hostname`, `domain`, `computer-name` and `netbios` fields in the stage-2 host-profile builder. The stage-2 code also contains generic registry enumeration helpers and a current-user handle, but no key or value written by the sample was observed.

### Mutexes

None observed. The mapped client creates a named semaphore, not a mutex: `\BaseNamedObjects\5a4378fb90db39f09c7b18d1f314e645` (the build tag appended to `\BaseNamedObjects\`), with initial count 0 and maximum count 1, through a direct `NtCreateSemaphore`. The name is read from the code; Triage does not list kernel objects, so the semaphore is not independently confirmed.

### Command lines

```text
C:\Windows\Explorer.exe /idlist,,C:\Users\Admin\AppData\Local\Temp\SGHL2026.zip
C:\Windows\System32\rundll32.exe C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {9aa46009-3ce0-458a-a354-715610a075e6} -Embedding
"C:\Program Files\7-Zip\7zG.exe" x -o"C:\Users\Admin\AppData\Local\Temp\SGHL2026\" -spe -an -ai#7zMap10696:96:7zEvent24722
"C:\Users\Admin\AppData\Local\Temp\SGHL2026\Setup\Setup.exe"
```

The Windows 11 run used the same Explorer, rundll32 and Setup.exe lines and `7zG.exe x -o"C:\Users\Admin\AppData\Local\Temp\SGHL2026\" -spe -an -ai#7zMap4990:96:7zEvent14688` (the `7zMap`/`7zEvent` tokens differ between runs). The mapped client does not create a process in either capture; `run_payload` exists in the code but was not reached.

### Network

| Indicator | Role |
|---|---|
| `orbixt.click` → `178.105.61.106:7682/TCP` | First C2 candidate. Five connection attempts in each run, each with five SYN retransmissions, no SYN-ACK. The host name is in the captures but in no decoded string. |
| `darcy19.my` → `134.122.94.188:8312/TCP` | C2 endpoint that accepted the connection in both runs. `POST /categories` with `Host: github.com`; check-in, multipart upload and ping. |
| `134.122.94.188` | Address of the reached endpoint. Not present in decoded strings. |
| `https://rpc.mevblocker.io` | Ethereum JSON-RPC endpoint used by the code-only resolver. No DNS query or connection in either capture. |
| `0x999941b74F6bbc921D5174A5b29911562cd2D7CF`, selector `0xc2fb26a6` | Contract and call data in the `eth_call` body. Not contacted; reply unknown. |
| `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36` | User-Agent on all three POSTs. |
| `github.com` in the `Host` header | Header value only. No connection to a GitHub address was made; the TCP destination is `134.122.94.188`. |

Not indicators: `8.8.8.8:53` (the sandbox resolver), `c.pki.goog`, `login.live.com`, `ctldl.windowsupdate.com`, `oneocsp.microsoft.com`, `dl.delivery.mp.microsoft.com`, `self.events.data.microsoft.com` and the other Windows telemetry hosts in both captures.

### Packet correlation

Windows 10 capture (`10.127.0.23`, first frame 2026-10-23 15:19:28.388 UTC):

| Frames | Time (UTC) | Flow | Content |
|---|---|---|---|
| 1160–1161 | 15:21:30.883 | `10.127.0.23` → `8.8.8.8`, reply | DNS `orbixt.click` → `178.105.61.106` |
| 1162–1222 | 15:21:31.1–15:23:30.3 | `10.127.0.23:49901–49905` → `178.105.61.106:7682` | 25 SYNs (five ports, five each), no SYN-ACK |
| 1223–1224 | 15:23:41.358 | `10.127.0.23` → `8.8.8.8`, reply | DNS `darcy19.my` → `134.122.94.188` |
| 1225–1250 | 15:23:41.41–15:23:42.62 | `10.127.0.23:49906` ↔ `134.122.94.188:8312` | Check-in 89 B (1228/1229), 405 (1232/1233), upload 1,577 B (1235–1244), 405 (1244), ping 23 B (1245/1246), 405 with 62-byte body (1249) |

Windows 11 capture (`10.127.1.138`, first frame 2026-10-23 15:19:28.124 UTC):

| Frames | Time (UTC) | Flow | Content |
|---|---|---|---|
| 94–95 | 15:22:42.338 | `10.127.1.138` → `8.8.8.8`, reply | DNS `orbixt.click` → `178.105.61.106` |
| 96–136 | 15:22:42.5–15:24:41.8 | `10.127.1.138:49978–49983` → `178.105.61.106:7682` | 25 SYNs (five ports, five each), no SYN-ACK |
| 179–180 | 15:24:52.789 | `10.127.1.138` → `8.8.8.8`, reply | DNS `darcy19.my` → `134.122.94.188` |
| 181–207 | 15:24:52.98–15:24:54.40 | `10.127.1.138:49985` ↔ `134.122.94.188:8312` | Check-in 89 B (185), 405 (189), upload 1,568 B (191–201), 405 (201), ping 23 B (202/203), 405 with 62-byte body (206) |

Each connection carries `POST /categories HTTP/1.1`, `Cache-Control: no-cache`, `Pragma: no-cache`, `Connection: Keep-Alive`, the Chrome/117 User-Agent and `Host: github.com`. The server identifies itself as nginx and returns `HTTP/1.1 405 Not Allowed`, `Content-Type: text/html; charset=utf-8`, `Content-Length: 150`, `Allow: GET, HEAD`. The final 405 in each session has a 62-byte body in place of the 150-byte nginx page.

<figure class="art-fig"><div class="fig-head"><div class="fig-title">Triage network and file list, Windows 10 run</div><div class="fig-sub">DNS for orbixt.click and darcy19.my, both endpoints, and the memory dump</div></div><div class="fig-draw"><img src="/shared/img/PWSWin32Renpy!exe_SGHL2026/triage-win10-network-files.png" alt="Triage Network section rows for c.pki.goog, orbixt.click and darcy19.my with destination addresses, followed by the Files section listing Setup.exe with its three hashes and a 0x140000000 memory dump" width="909" height="1287" loading="lazy" /></div><figcaption>The report lists five TCP attempts to `178.105.61.106:7682` and one TCP connection to `134.122.94.188:8312`. The packet capture shows that the second endpoint carried the three POSTs.</figcaption></figure>

### Cross-run consistency

| Item | Windows 10 | Windows 11 |
|---|---|---|
| Check-in body | `tag=5a4378fb90db39f09c7b18d1f314e645&exp=1792144691&hwid=61065ea193b62d39077040f1620db9bf` (89 B) | Same `tag` and `hwid`; `exp=1792160188` (89 B) |
| Upload | 1,577 B, boundary `7aRq6yPH8Za2qyTq`, file part 1,282 B | 1,568 B, boundary `4yeqToq95L96B2`, file part 1,281 B |
| Ping | 23 B, `access_token=&type=ping` | 23 B, same body |
| C2 order | `orbixt.click` attempts, then `darcy19.my` | Same |
| C2 replies | Three 405s, final one 62 B | Three 405s, final one 62 B |
| User-Agent / Host / path / port | Chrome/117, `github.com`, `/categories`, 8312 | Same |
| `exp` | 1792144691 = 2026-10-16 09:58:11 UTC | 1792160188 = 2026-10-16 14:16:28 UTC |

The two `exp` values differ by 15,497 s (4 h 18 min 17 s), while the `hwid` is identical. Both are earlier than the 2026-10-23 capture time. The upload size differs by one byte and the multipart boundary differs, which is consistent with a random boundary and run-specific content. The order of exchanges and the reply pattern are identical.

### Other indicators

- Build tag `5a4378fb90db39f09c7b18d1f314e645`, also the semaphore suffix and the `tag` form field.
- Stage-2 build date string `16.10.2026` at VA 0x1400366e0 and the tag at 0x140036c90.
- Uploaded file part: 1,282 / 1,281 bytes, entropy 7.86 bits per byte; no header or magic identified, and the encoding was not determined.
- Authenticode signer of `Setup.exe`: subject and issuer `C=US, O=Vertex Grid, CN=Vertex Grid` (self-issued), with a DigiCert timestamp chain. The file carries the signature; no trust decision is made from it.
- The three `NtRaiseHardError` strings: `CANCEL THE RUN TO PREVENT MALWARE FROM EXECUTING` and `WARNING` (code only; no dialog appears in either capture).
- In-memory image range: 0x140000000–0x140040000, SizeOfImage 0x40000, entry RVA 0x20d0.

## Execution flow

### 1. Archive extraction and loader start

Observed (both runs). Explorer opens `C:\Users\Admin\AppData\Local\Temp\SGHL2026.zip` through `rundll32.exe C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {9aa46009-…} -Embedding`; `7zG.exe` extracts the archive to `C:\Users\Admin\AppData\Local\Temp\SGHL2026\`; `"C:\Users\Admin\AppData\Local\Temp\SGHL2026\Setup\Setup.exe"` starts as the terminal process. The archive contains 24 accompanying files; the 23 binary files were not opened by the sample. Network activity: none attributed to this step.

### 2. Loader initialisation and the GetUserNameA hook

From the code only. `main.main` (0x5310e0) calls `main.MRa24t` (0x68a860). That routine loads `advapi32.dll`, resolves `GetUserNameA`, creates a callback (`main.MRa24t.func1`, 0x694420) that captures the Go string `e3vcgR`, makes the first 14 bytes of `GetUserNameA` writable with `VirtualProtect(…, 0xe, PAGE_EXECUTE_READWRITE, …)`, and writes `FF 25 00 00 00 00` followed by the callback address. The bytes form an absolute `jmp [rip+0]`, so later calls to `GetUserNameA` in the process return `e3vcgR` and a length of 7. The stage-2 client imports `GetUserNameA`, so its user-name field is the fixed value. Network activity: none.

### 3. Payload decode and in-memory mapping

From the code only, with the memory-dump range as supporting evidence. `main.zj9sepH` (0x67f6a0) copies 0x44200 bytes from `.rdata` 0x706628 and applies five passes in order: subtract `(31*i)+3` from each byte, reverse the buffer, subtract `(13*i)−0x18` (mod 256), swap each byte pair, subtract `(7*i)+3`. The result is a 253,440-byte PE followed by 25,600 bytes of ASCII-letter padding. The loader parses the headers, calls `VirtualAlloc(0x140000000, 0x40000, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)` (0x55bb00), copies headers and sections, applies DIR64 relocations (0x653780), resolves imports (0x63e500) and delay imports (0x648da0, a no-op here), calls `RtlAddFunctionTable` (0x5a8340), rewrites the command line through the PEB (0x579560, 0x57e820), handles TLS (0x5e5ca0, a no-op here), sets an activation context (0x631ae0) and calls `SyscallN(imageBase + 0x20d0)` (0x546225). Network activity: none. The Triage dumps cover 0x140000000–0x140040000 in the Setup.exe process, which matches the allocation; the dumps were not compared byte for byte.

### 4. Stage-2 entry and analysis gates

From the code only. Entry 0x1400020d0 hashes `ntdll.dll` (0x42DA7519) and `kernel32.dll` (0x82998EE8), resolves `LoadLibraryExW` (0xA1E54897) and loads `winhttp.dll` with `LOAD_LIBRARY_SEARCH_SYSTEM32`, then runs three gates:

- 0x1400314b0 builds a hash→SSN table from the ntdll export directory and calls `NtSetInformationProcess(-1, ProcessInstrumentationCallback (0x28), &{0,0}, 0x10)` to clear any instrumentation callback.
- 0x14002e450 compares 18 dword hashes against the loaded module list, covering `api_log.dll`, `avghookx.dll`, `avghooka.dll`, `cmdvrt32.dll`, `cmdvrt64.dll`, `dir_watch.dll`, `pstorec.dll`, `sbiedll.dll`, `snxhk.dll`, `vmcheck.dll` and `wpespy.dll` among others, then expands `%UserProfile%\Documents\Outlook Files` and looks for `honey@pot.com.pst`. A match stops the run.
- 0x14002cb00 builds the hard-error strings `CANCEL THE RUN TO PREVENT MALWARE FROM EXECUTING` and `WARNING` and calls `NtRaiseHardError`. The status code and the branch on the user's response were not decoded. No dialog is recorded in either run.

Network activity: none before the check-in. The gates are the reason a capture alone cannot show the full path: a match, or a response to the warning box, would end execution before any request.

### 5. C2 candidate selection

Observed at the network level. Both runs resolve `orbixt.click` to `178.105.61.106` and make five connection attempts to port 7682, each with five SYNs and no SYN-ACK (Windows 10 frames 1162–1222; Windows 11 frames 96–136). The client then resolves `darcy19.my` to `134.122.94.188` and connects to port 8312 (Windows 10 frames 1225–1227; Windows 11 frames 181–184). The decoded strings do not contain either host name. The code has a URL table at 0x14003dda0, filled by the contract parser, and a five-attempt loop in 0x1400058c0; whether `orbixt.click` came from that table, from the contract, or from a branch not followed is not established. Network activity: DNS and 25 unanswered SYNs per run.

### 6. Check-in, upload and ping

Observed. The first POST is an 89-byte form body: `tag=5a4378fb90db39f09c7b18d1f314e645&exp=<unix time>&hwid=61065ea193b62d39077040f1620db9bf` (Windows 10 frames 1228/1229; Windows 11 frame 185). The server replies `405 Not Allowed` (frames 1232/1233 and 189). The second POST is `multipart/form-data` with fields `access_token` (empty), `type` (`0`) and a file part `filename="data"` of 1,282 bytes (Windows 10) or 1,281 bytes (Windows 11), `Content-Type: application/octet-stream` (frames 1235–1244 and 191–201). The server replies 405. The third POST is `access_token=&type=ping`, 23 bytes (frames 1245/1246 and 202/203); the reply is 405 with a 62-byte body instead of the nginx page (frames 1249 and 206). All requests use `POST /categories`, `Host: github.com`, the Chrome/117 User-Agent and no TLS. Network activity per exchange: one connection, three POSTs, three 405 replies, no server-supplied path or task.

### 7. Collection and tasking code (not reached)

From the code only. Before the network calls, the resolver 0x140005f70 can enter a state that decodes `Content-Type: application/json`, the body `{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x999941b74F6bbc921D5174A5b29911562cd2D7CF","data":"0xc2fb26a6"},"latest"]}` and the URL `https://rpc.mevblocker.io`, and parses a hex `result` string into up to 0x40 wide characters per C2 entry. The collection code includes Chromium master-key and app-bound-key paths, cookie and Login Data handling, Firefox storage, Roblox cookie decryption, Steam JWT and config parsing, clipboard and screenshot helpers, file searches (`.lnk`, `*.exe`, `*.dll`, `*.msi`, `*.sys`), handle duplication for locked files, WMI queries and a YAML host profile. `run_payload` (0x140019390) can write and start `.exe`, `.dll`, `.ps1` and `.msi` content with `CreateProcessW`, `rundll32`, `LoadLibraryW` or `RunAsInvoker`. Network activity: not established. No task, collection output or process creation was observed because all three POSTs were answered 405.

### Sandbox tags and heuristics reviewed

Triage behavioral1 (Windows 10) score 7/10, tag `discovery`; behavioral2 (Windows 11) has the same signatures and the same process tree.

- **Executes dropped EXE.** Supported. `Setup.exe` is the dropped file and the terminal process; the signature names its full temporary path.
- **Reads the TCP/IP host and domain name from the registry.** Supported and attributed to `Setup.exe`: the `Hostname` and `Domain` values under `ControlSet001\Services\Tcpip\Parameters` are read. No write is recorded.
- **Checks installed software on the system.** The signature is listed without a process or key row. The stage-2 code contains an installed-software routine (0x14001dfb0, `DisplayName`, `vmware tools`, `qemu guest`, `virtio`, `Software.txt`), but no such query is attributed to `Setup.exe` in the report, so runtime support is not established.
- **Suspicious use of AdjustPrivilegeToken.** Attributed to `C:\Program Files\7-Zip\7zG.exe`, not to the sample. The tokens (`SeRestorePrivilege`, `SeSecurityPrivilege`) match the extractor's operation on the archive.
- **Suspicious use of FindShellTrayWindow.** Also attributed to `7zG.exe`; not present in the analysed code.
- **MITRE matrix T1012 (Query Registry) and T1016 (System Network Configuration Discovery).** Supported for the two registry reads. The remaining techniques in this post are analyst mappings and are marked in the MITRE table.
- **Network background.** `c.pki.goog`, `login.live.com`, Windows Update, OCSP and telemetry traffic appears before and after the run; only the `orbixt.click`/`darcy19.my` flows match the sample's endpoints and timing.

## Reverse engineering notes

### Loader file and metadata

| Item | Value |
|---|---|
| Size / format | 4,479,344 bytes; PE32+ GUI x86-64; ImageBase 0x400000; entry RVA 0x6f460 (`_rt0_amd64_windows`) |
| Header timestamp | 0 (Go linker default) |
| Sections | `.text .rdata .data .pdata .xdata .idata .reloc .symtab`; no TLS, exports or resources of interest |
| Go build | Go 1.23.1, `-trimpath`, CGO disabled, module `VertexGrid`; build ID `hHsgeNMim3jtYQlORcQX/w7RmECnKm-wATiZWcp4B/A1AbULcMpDu5GmN06k0i/kwh0DMHpaiMzxd9amzDm` |
| Function names | Randomised Go names (`main.MRa24t`, `main.zj9sepH`); package and type names retained |
| Junk code | Thousands of `runtime.printlock`/`printunlock` blocks writing numbers to stderr, plus a min-cost-flow solver with strings `invalid constraint bounds` and `no solution` |
| Signature | `WIN_CERTIFICATE` at file offset 0x443a00, length 8,048, revision 0x0200, type 2; PKCS#7 subject/issuer `C=US, O=Vertex Grid, CN=Vertex Grid`, DigiCert timestamp |

### Loader obfuscation observed

- Function names are randomised (garble-style): `main.MRa24t`, `main.zj9sepH` and similar. Package path and type names are kept.
- Go string literals are stored in plaintext in `.rdata` (`go:string.*`), without NUL terminators. Lengths come from the `lea`/`mov ebx,len` pairs.
- Junk code: every `main.*` function carries thousands of `runtime.printlock` … `runtime.printunlock` blocks writing numbers to stderr, plus decoy supply/flow solver routines (strings `no solution`, `invalid constraint bounds`, `PAGE  ID   SUPPLY…`). With a GUI subsystem these prints go nowhere visible. This junk makes up most of the 46 `main.*` functions.
- The payload is a 0x44200-byte blob in `.rdata`, transformed by five byte-wise passes (see `main.zj9sepH` below).

### Loader functions

| Address | Name (assigned) | Actions | Callers → callees |
|---|---|---|---|
| 0x4d96c0 | `init_lazy_procs` | Copies kernel32/ntdll LazyDLL pointers into each LazyProc | runtime doInit |
| 0x5310e0 | `loader_main` | Calls the hook, heap/TLS setup, decode, parse, alloc, copy, relocations, imports, unwind, PEB command line, TLS, ActCtx, then the entry point | runtime.main |
| 0x68a860 | `hook_GetUserNameA` | Resolves `GetUserNameA` and `VirtualProtect`, creates callback 0x694420 capturing `e3vcgR`, writes the 14-byte jump | main.main → LazyProc Addr/Call, NewCallback |
| 0x694420 | `hook_callback` | Copies `e3vcgR`, NUL-terminates, sets `*pcbBuffer=7`, returns 1 | callback trampoline |
| 0x678b80 | `get_own_path` | `GetModuleFileNameW` on the current module | main.main |
| 0x67f6a0 | `decode_payload` | 0x44200-byte five-pass transform (see below) | main.main |
| 0x65a420 | `parse_pe` | Validates MZ/PE, fills ImageBase, SizeOfImage, SizeOfHeaders, entry, section slice, data directories | main.main → 0x560e80, 0x565540 |
| 0x55bb00 | `alloc_image` | `VirtualAlloc(ImageBase, SizeOfImage, 0x3000, 0x40)`; retries at address 0 on failure | main.main, 0x57e820 |
| 0x653780 | `apply_relocations` | Walks `IMAGE_BASE_RELOCATION` blocks, applies DIR64 delta | main.main |
| 0x63e500 | `resolve_imports` | `LoadLibrary` per descriptor, resolves by name/ordinal through `GetProcAddress` | main.main → 0x568480, 0x56e380 |
| 0x648da0 | `resolve_delay_imports` | Delay-import directory (+0x98); no delay imports in this payload | main.main |
| 0x5a8340 | `register_unwind` | `RtlAddFunctionTable(base+exception VA, size/12, base)` | main.main |
| 0x574260 | `get_teb` | `GetCurrentThread`, `NtQueryInformationThread(ThreadBasicInformation)` | 0x579560, 0x57e820 |
| 0x579560 | `teb_probe` | Calls `get_teb`; consumer not isolated | main.main |
| 0x57e820 | `set_command_line` | Reads PEB at TEB+0x60, builds `"<own path>"`, allocates `len*2+2` bytes and writes the command line | main.main → 0x574260, 0x55bb00 |
| 0x5e5ca0 | `setup_tls` | TLS directory +0x78; allocates TLS block and sets TLS values; no TLS directory here | main.main |
| 0x631ae0 | `activate_manifest_context` | Fills `CreateActCtxW`/`ActivateActCtx` structures; stage 2 has no resources | main.main |
| 0x5b8860 | `post_map_state` | Reads a global written by the TLS helper; no API call | main.main |

The loader's post-entry decoy routines (`main.pNhzxqBj`, `main.dR98aJ3N1BAo7F`, `main.xVreTIA`, `main.bK0tr`, `main.vHYUk8w1peJFB`) run a supply/demand solver and print tables. They are not reached when stage 2 returns through `ExitProcess(0)`.

### Loader API surface and entry points

`syscall.NewLazyDLL` objects: `kernel32.dll` (0x811300), `ntdll.dll` (0x811320). An `advapi32.dll` LazyDLL is created at run time inside `main.MRa24t`.

LazyProc structures (0x8113a0, stride 0x40). The name strings are verbatim from the structs. The "Used" column shows whether a `main.*` pointer global (0x810768–0x8107c8) references the proc:

| Proc | Used by main | Proc | Used by main |
|---|---|---|---|
| GetProcAddress | yes | HeapAlloc | yes |
| GetCurrentThread | yes | GetTickCount64 | no |
| NtQueryInformationThread | yes | GetCurrentProcessId | no |
| RtlAddFunctionTable | yes | GetCurrentThreadId | no |
| TlsAlloc | yes | AddVectoredExceptionHandler | no |
| TlsGetValue | no | SetEnvironmentVariableW | no |
| TlsSetValue | yes | CreateActCtxW | yes |
| VirtualProtect | no (see `main.MRa24t`, which uses its own LazyProc) | ActivateActCtx | yes |
| VirtualAlloc | yes | GetProcessHeap | yes |

The procs marked "no" are declared but have no reference from the `main` package, so they are never called.

Entry points:

1. PE entry 0x46f460 → Go runtime → `main.init` (0x4d96c0) → `main.main` (0x5310e0).
2. Callbacks created with `syscall.NewCallback`: `main.MRa24t.func1` (0x694420), reachable when the hooked `advapi32!GetUserNameA` is called.
3. No exports, no TLS callbacks.

### Loader function detail

#### 0x4d96c0 `main.init` — `init_lazy_procs`

Copies the `kernel32.dll`/`ntdll.dll` LazyDLL pointers into each LazyProc's `l` field (loads from 0x8113b8, 0x8113f8 … 0x8117f8). Callers: Go runtime `runtime.doInit`. No callees of interest.

#### 0x5310e0 `main.main` — `loader_main`

Calls, in this order (every step is a direct call or an inlined sequence in `main.main`):

1. `main.MRa24t` (0x68a860), the GetUserNameA hook.
2. `GetProcessHeap` via LazyProc `Call`; the result is stored in global `main.fF5TC`.
3. `TlsAlloc` via LazyProc `Call`; the index is stored in global `main.eFvXHQNvBr3ZI`.
4. `main.tw5aA9RR` (0x678b80), which returns its own path.
5. `main.zj9sepH` (0x67f6a0), which decodes the payload.
6. `main.cskh6fPCkkC` (0x65a420), which parses the PE.
7. `main.kpgSOA` (0x55bb00), which allocates the image.
8. Copies the headers (`runtime.memmove`), then the section copy loop at 0x53b888.
9. `main.p19co22` (0x653780) applies base relocations; a non-zero return takes the error path.
10. `main.xI0gfEw` (0x63e500) resolves imports.
11. `main.ou61NyS5` (0x648da0) resolves delay imports.
12. `main.v9gHwtm` (0x5a8340) registers exception data.
13. `main.cXmFxEIl` (0x579560), then `main.piILhEC` (0x57e820), which rewrites the command line.
14. `main.vv16V2tfcB` (0x5e5ca0) handles TLS.
15. `main.z4btQ3ir` (0x631ae0) sets up the activation context.
16. `main.l3OY5yGI` (0x5b8860).
17. `syscall.SyscallN(imageBase + AddressOfEntryPoint)` with 0 arguments, at 0x546225.
18. Decoy solver calls: `main.pNhzxqBj`, `main.dR98aJ3N1BAo7F`, `main.xVreTIA`, `main.bK0tr`, `main.vHYUk8w1peJFB`; the last writes to `os.Stdout`/`os.Stderr`.

Callers: `runtime.main`.

#### 0x68a860 `main.MRa24t` — `hook_GetUserNameA`

1. `syscall.NewLazyDLL("advapi32.dll")`, then `.NewProc("GetUserNameA")`, then `.Find()`/`.Addr()`.
2. `syscall.NewLazyDLL("kernel32.dll").NewProc("VirtualProtect")`.
3. `syscall.NewCallback(main.MRa24t.func1)`; the closure captures the Go string `"e3vcgR"` (length 6).
4. `VirtualProtect(GetUserNameA, 0xe, PAGE_EXECUTE_READWRITE (0x40), &old)`.
5. Writes 14 bytes at the function start, one at a time: `FF 25 00 00 00 00` followed by the 8-byte callback address. This is an absolute `jmp [rip+0]`.

Effect: any later call to `advapi32!GetUserNameA` in this process returns `"e3vcgR"`. Stage 2 imports `GetUserNameA`, so its user-name field becomes the fixed value rather than the real account name. Callers: `main.main`. Callees: `syscall.(*LazyProc).Addr`, `syscall.NewCallback`, `syscall.(*LazyProc).Call`.

#### 0x694420 `main.MRa24t.func1` — `hook_callback`

Arguments `(lpBuffer, pcbBuffer)`. Copies the captured string to `lpBuffer`, writes a terminating NUL, sets `*pcbBuffer = len+1` and returns 1 (TRUE). Callers: Go callback trampoline (the hooked API). No callees.

#### 0x678b80 `main.tw5aA9RR` — `get_own_path`

`syscall.LoadLibrary("kernel32.dll")`, `syscall.GetProcAddress(h, "GetModuleFileNameW")`, `syscall.SyscallN(proc, 0, buf, len)` and `syscall.UTF16ToString`. Returns the full path of `Setup.exe`. Callers: `main.main`.

#### 0x67f6a0 `main.zj9sepH` — `decode_payload`

1. `runtime.makeslice(0x44200)` and copies 0x44200 bytes from `.rdata` 0x706628.
2. Pass 1 (loop at 0x685719): `b[i] = b[i] - (31*i) - 3`.
3. Pass 2 (0x686107): reverses the buffer.
4. Pass 3 (0x686af6): `b[i] = b[i] - (13*i) + 0x18`.
5. Pass 4 (0x6874c2): swaps each byte pair (`b[i] <-> b[i+1]`, step 2).
6. Pass 5 (0x687e82): `b[i] = b[i] - (7*i) - 3`. All arithmetic is mod 256.

Output: a PE image (0x3de00 bytes) followed by 25,600 bytes of ASCII-letter padding. Re-implemented in `_re_scripts/decode_stage2.py`. The result's SHA-256 is `e97758da81de1440ae50ff2ac945da685152997b004a55544a8bcb2de7d7a6da` for the full 279,040-byte buffer and `b2fa6c0072079665eecfe035aeddafb389afe4b6057a493ce7ba866d010f69ad` for the 253,440-byte PE alone. Callers: `main.main`.

#### 0x65a420 `main.cskh6fPCkkC` — `parse_pe`

Calls `main.HNr9dPSP` (0x560e80) and `main.V6Z4KDe7qs0tKr` (0x565540) to validate `MZ`/`PE` and read the optional header. It fills a context struct:

| Offset | Field |
|---|---|
| +0x00 | ImageBase |
| +0x08 | SizeOfImage |
| +0x0c | SizeOfHeaders |
| +0x10 | AddressOfEntryPoint |
| +0x18/+0x20 | section header slice, stride 0x28 |
| +0x30 onward | data directories: +0x38 import, +0x48 exception, +0x58 base relocation, +0x78 TLS, +0x98 delay import |
| +0xb0 | flag byte |

Callers: `main.main`.

#### 0x55bb00 `main.kpgSOA` — `alloc_image`

`VirtualAlloc(ImageBase, SizeOfImage, MEM_COMMIT|MEM_RESERVE (0x3000), PAGE_EXECUTE_READWRITE (0x40))`. If that fails, the fallback at 0x54e7b5 repeats the call with address 0, so relocation is applied. For this payload: ImageBase 0x140000000, SizeOfImage 0x40000. The Triage memory dump `668-52-0x0000000140000000-0x0000000140040000-memory.dmp` covers exactly this range in process 668 (Setup.exe). Callers: `main.main`, `main.piILhEC`.

#### 0x653780 `main.p19co22` — `apply_relocations`

Walks `IMAGE_BASE_RELOCATION` blocks and applies DIR64 fixups by the delta (new base − ImageBase). Returns non-zero on a malformed block. Callers: `main.main`.

#### 0x63e500 `main.xI0gfEw` — `resolve_imports`

For each import descriptor: `syscall.LoadLibrary(name)`, then for each thunk resolves by ordinal or by name. Names are copied with `main.gPDNs9cm` (0x568480, wraps `runtime.slicebytetostring`). Resolution goes through `main.fNU06OIk` (0x56e380), which calls the `GetProcAddress` LazyProc via `SyscallN`. The result is written to the IAT. Callers: `main.main`. Callees: `main.gPDNs9cm`, `main.fNU06OIk`.

#### 0x648da0 `main.ou61NyS5` — `resolve_delay_imports`

Same logic over the delay-import directory (+0x98). The stage-2 payload has no delay imports, so for this sample it is a no-op path. Callers: `main.main`. Callees: `main.gPDNs9cm`, `main.fNU06OIk`.

#### 0x5a8340 `main.v9gHwtm` — `register_unwind`

Calls `RtlAddFunctionTable(base + exceptionDir.VA, size/12, base)` through the LazyProc. It also calls `main.a9X1h87pne4Hc` → `main.isomZ7Cjqh` (0x590580), which does `syscall.LoadLibrary("ntdll.dll")`. Callers: `main.main`.

#### 0x574260 `main.j6NMw` — `get_teb`

`GetCurrentThread()`, then `NtQueryInformationThread(h, ThreadBasicInformation (0), buf, 0x30, 0)`. Returns `TebBaseAddress` from the THREAD_BASIC_INFORMATION buffer. Callers: `main.cXmFxEIl`, `main.piILhEC`.

#### 0x579560 `main.cXmFxEIl` — `teb_probe`

Calls `main.j6NMw`. No other API calls were found among the junk blocks. The consumer of its result was not isolated. Callers: `main.main`.

#### 0x57e820 `main.piILhEC` — `set_command_line`

1. `main.j6NMw` returns the TEB. `lea rcx,[rax+0x60]` at 0x587dbe reads `TEB+0x60`, the PEB pointer.
2. `runtime.concatstring3` at 0x583ea0 builds `"` + own path + `"` (the quote byte read from 0x6fd8e8).
3. `syscall.UTF16FromString` at 0x584866.
4. `main.kpgSOA` at 0x58525a allocates a buffer of `len*2+2` bytes.

The copy into that buffer and the following pointer write were located. The exact PEB field (`ProcessParameters->CommandLine`, at PEB+0x20 → +0x70 by the x64 layout) was not confirmed instruction by instruction. The purpose is inferred: give the mapped image a command line that matches a normal launch of its own path. Callers: `main.main`.

#### 0x5e5ca0 `main.vv16V2tfcB` — `setup_tls`

Reads TLS directory +0x78 of the context. Allocates the TLS block with `main.cNUqK7SW` (HeapAlloc via `main.fF5TC`/`main.nIqlyG`). Stores it with `TlsSetValue(main.eFvXHQNvBr3ZI, …)`. Writes `main.nqDFl1` and calls the TLS callbacks through `main.rZfwBqEN`/`main.nM47TAjjK`. The stage-2 payload has no TLS directory, so this path does nothing for this sample. Callers: `main.main`. Callees: `main.ogSiT`, `main.cNUqK7SW`, `main.pSjEXAsMD9f`, `main.rZfwBqEN`, `main.nM47TAjjK` (→ `main.n1WU3UAutM`, `main.bGwvZg`, `main.isomZ7Cjqh`).

#### 0x631ae0 `main.z4btQ3ir` — `activate_manifest_context`

Fills a structure for `CreateActCtxW` (a 0x88 value written at 0x635ebe; fields set to 1 and 2 at 0x63721e and 0x638f7e; the field layout was not mapped against `ACTCTXW`), then calls `CreateActCtxW` and `ActivateActCtx` through the LazyProcs. The manifest source passed was not traced. Stage 2 has no resource directory, so activation is expected to fail harmlessly. The return code handling was not traced. Callers: `main.main`.

#### 0x5b8860 `main.l3OY5yGI` — `post_map_state`

Reads `main.hS7Ucwt3MzC` (written by `main.nM47TAjjK`). No API call besides Go runtime helpers was identified. Callers: `main.main`.

#### 0x546225 (inside `main.main`) — `call_entry`

`syscall.SyscallN(base + 0x20d0)` with no arguments. Control passes to stage 2 on the calling goroutine's OS thread. Stage 2 ends with `ExitProcess(0)`, so the decoy routines after this call do not run when stage 2 completes normally.

### Decode passes and output verification

| Pass | Address | Operation (mod 256) |
|---|---|---|
| 1 | 0x685719 | `b[i] = b[i] − (31*i) − 3` |
| 2 | 0x686107 | Reverse the 279,040-byte buffer |
| 3 | 0x686af6 | `b[i] = b[i] − (13*i) + 0x18` |
| 4 | 0x6874c2 | Swap `b[i]` and `b[i+1]` for even `i` |
| 5 | 0x687e82 | `b[i] = b[i] − (7*i) − 3` |

The decoded buffer is 279,040 bytes (`e97758da…d7a6da`, MD5 `e3b3e3be9190acee9f835a37f66d2837`). The first 253,440 bytes are the PE (`b2fa6c00…f69ad`, MD5 `450e407957e448857528344c0fa941a1`); the last 25,600 bytes are ASCII-letter padding and are not mapped.

| Stage-2 field | Value |
|---|---|
| Origin | `Setup.exe` `.rdata` 0x706628, 0x44200 bytes, five decode passes |
| Format | PE32+ GUI x86-64; ImageBase 0x140000000; SizeOfImage 0x40000; entry RVA 0x20d0 |
| Header | TimeDateStamp 0x6AD287C7; linker 14.0; no Rich header |
| Sections | `.text` (0x1000), `.rdata` (0x35000), `.data` (0x38000), `.reloc` (0x3e000) |
| Directories | no TLS, exports, resources or delay imports |
| Imports | KERNEL32: ExitProcess, GetCommandLineW, GetComputerNameA, GetComputerNameExA, GlobalLock, GlobalUnlock, LocalFree. ole32: CoCreateInstance, CoInitialize, CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize. USER32: CloseDesktop, CreateDesktopW, EnumDisplaySettingsW, GetClientRect, GetDC, GetKeyboardLayout, GetSystemMetrics, GetWindowDC, GetWindowRect, OpenDesktopW, ReleaseDC. ADVAPI32: GetUserNameA, LookupPrivilegeValueW. GDI32: BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetCurrentObject, GetDIBits, GetObjectW, SelectObject. OLEAUT32. |
| Plain strings | build tag `5a4378fb90db39f09c7b18d1f314e645` at 0x140036c90; `16.10.2026` at 0x1400366e0 |

### Stage-2 metadata and obfuscation

| Technique | Detail |
|---|---|
| Stack strings | XOR per element with key `(i+1)*K`, byte, word or dword; some keys and increments are hidden by mixed boolean-arithmetic identities (`(c|K)*(c&K)+((c&K)^K)*(c&~K)` = `c*K`; `(x^1)+2*(x&1)` = `x+1`). 162 strings decode with a linear tracker; buffers filled through helper calls in the dispatcher did not |
| Control-flow flattening | Conditional `jmp [table+cond*8]` through `.data` jump tables; opaque predicates on `.data` bytes 0x140038010 = 0x70 and 0x140038011 = 0x30; dummy loops that increment a stack slot |
| API hashing | 0x140031ac0 (module by hash) and 0x140032150 (export by hash) walk PEB→Ldr and export tables; CRC-32 reflected 0xEDB88320, seed 0x96577E78, final NOT; module names lower-cased. 79 hashes resolve against System32 exports |
| Direct syscalls | 0x140031580 builds a table at 0x14003de28 (count at 0x14003de20) of `{hash, SSN}` pairs from ntdll `Nt*`/`Zw*` exports; 0x140031470 issues the `syscall`. 48 `Nt*` functions are called this way |
| Hashing check | `LoadLibraryExW` 0xA1E54897, `NtSetInformationProcess` 0x020A5284, `ntdll.dll` 0x42DA7519, `kernel32.dll` 0x82998EE8, `NtCreateSemaphore` 0x0A8FF4E4, `NtRaiseHardError` 0xF765DB0B |
| Sandbox module hashes | 18 dwords at 0x140036b30; 11 resolve to `api_log.dll`, `avghookx.dll`, `avghooka.dll`, `cmdvrt32.dll`, `cmdvrt64.dll`, `dir_watch.dll`, `pstorec.dll`, `sbiedll.dll`, `snxhk.dll`, `vmcheck.dll`, `wpespy.dll`; 7 unresolved (`0xe2f7fad3`, `0xa23dc8c3`, `0xf8ecf22b`, `0x228e7355`, `0xbf3ae5d4`, `0x8f5df816`, `0x22ed877f`) |

### Stage-2 entry points and gates

| Address | Name (assigned) | Actions | Callers → callees |
|---|---|---|---|
| 0x1400020d0 | `stage2_entry` | Hashes ntdll/kernel32, loads `winhttp.dll`, runs the three gates, calls main, then `ExitProcess(0)` | Setup.exe `SyscallN` → 0x140031ac0, 0x140032150, 0x1400314b0, 0x14002e450, 0x14002cb00, 0x1400076a0 |
| 0x1400314b0 | `init_syscalls_clear_callback` | Builds the SSN table; `NtSetInformationProcess(-1, 0x28, {0,0}, 0x10)` | entry → 0x140031470, 0x140031580, 0x140030360 |
| 0x14002e450 | `sandbox_check` | 18 module hashes over PEB→Ldr (UTF-16 CRC-32, seed 0xE585BD66); expands `%UserProfile%\Documents\Outlook Files`; enumerates `*.pst` and compares `honey@pot.com.pst` | entry → 0x140031a50, 0x14002e780, 0x140033780, 0x140017400, 0x140030290 |
| 0x14002cb00 | `warning_dialog_gate` | Flattened state machine; decodes the warning caption/body; builds UNICODE_STRINGs and calls `NtRaiseHardError` | entry → 0x140007690, 0x14002e0e0, 0x14002e130 |
| 0x1400076a0 | `stage2_main` | Named semaphore `\BaseNamedObjects\5a43…`; builds `tag`, `exp`, `hwid`, `vm`, `ss`; starts worker threads | entry → jump tables 0x140038bc8, 0x140038eb8 |
| 0x140008cd0 | `worker_dispatch` | Check-in, collection/upload, task handler, screenshot/clipboard helpers, `NtDelayExecution` between rounds | thread start |

### Stage-2 entry and gate detail

#### 0x1400020d0 `entry` — `stage2_entry`

1. 0x140031ac0(0x42DA7519) returns the `ntdll.dll` base, stored at 0x14003dd08.
2. 0x140031ac0(0x82998EE8) returns the `kernel32.dll` base, stored at 0x14003dd10.
3. 0x140032150(kernel32, 0xA1E54897 = `LoadLibraryExW`)("winhttp.dll", 0, 0x800 = `LOAD_LIBRARY_SEARCH_SYSTEM32`). The handle is stored at 0x14003dd18.
4. `if (!0x1400314b0()) exit`. `if (0x14002e450()) exit`. `if (!0x14002cb00()) exit`.
5. 0x1400076a0 (main), then `ExitProcess(0)`.

Callers: called by `Setup.exe` via `SyscallN`. Callees: 0x140031ac0, 0x140032150, 0x1400314b0, 0x14002e450, 0x14002cb00, 0x1400076a0.

#### 0x1400314b0 — `init_syscalls_and_clear_instrumentation_callback`

1. 0x140031580(ntdll base) parses the ntdll export directory (`PE` check, export dir +0x88/+0x8c, names/ordinals/functions at +0x20/+0x24/+0x1c) and fills the hash→SSN table.
2. It looks up hash 0x020A5284 (`NtSetInformationProcess`) and calls it directly: `NtSetInformationProcess(-1, 0x28 = ProcessInstrumentationCallback, &{0,0}, 0x10)`. This removes any instrumentation callback installed on the process.
3. Returns 1 on success.

Callers: entry. Callees: 0x140031470, 0x140031580, 0x140030360.

#### 0x14002e450 — `sandbox_check` (returns 1 = stop)

1. Copies 18 dword hashes from 0x140036b30.
2. 0x140031a50 returns the PEB. The function walks `Ldr` → `InMemoryOrderModuleList`. For each `BaseDllName` it computes 0x14002e780: CRC-32 over UTF-16 code units with seed `0x3619F2DF ^ 0xD39C4FB9` = `0xE585BD66`. A match returns 1. The resolved hashes cover `api_log.dll`, `avghookx.dll`, `avghooka.dll`, `cmdvrt32.dll`, `cmdvrt64.dll`, `dir_watch.dll`, `pstorec.dll`, `sbiedll.dll`, `snxhk.dll`, `vmcheck.dll` and `wpespy.dll`; seven remain unresolved (`0xe2f7fad3`, `0xa23dc8c3`, `0xf8ecf22b`, `0x228e7355`, `0xbf3ae5d4`, `0x8f5df816`, `0x22ed877f`).
3. If no module matches, it decodes `%UserProfile%\Documents\Outlook Files` (0x26 words, key `-(i+1)*0x52EE`) and expands it with 0x140033780 (environment expansion; it compares the first status with `0xD00B4338 ^ 0x100B431B = 0xC0000023` STATUS_BUFFER_TOO_SMALL and calls again with a buffer).
4. Decodes `*.pst` (6 words, MBA key with 0x1954/0xE6AB). Enumerates the folder with 0x140017400 (`NtQueryDirectoryFile`) and the callback at 0x140030290, which compares entries with `honey@pot.com.pst` (string decoded at 0x140030260's range).
5. Returns the callback result. A decoy mailbox file of that name stops the run.

Callers: entry. Callees: 0x140031a50, 0x14002e780, 0x14002e850/0x14002e8a0 (constant providers), 0x14002e860/0x14002e8b0 (buffer fillers), 0x140033780, 0x140017400, 0x140030360, 0x1400303a0.

#### 0x14002cb00 — `warning_dialog_gate`

A flattened state machine (table at 0x14003cfd0). The code reached through it at 0x14002cf68–0x14002d1a3 does the following:

- Decodes the message `CANCEL THE RUN TO PREVENT MALWARE FROM EXECUTING` (0x31 words, key `(i+1)*0x6854`, source 0x140036b78) and the caption `WARNING` (8 words, key `(i+1)*0x1E73`, source 0x140036bda).
- Builds two UNICODE_STRINGs (lengths 0x60/0x62 and 0x0E/0x10) and calls `NtRaiseHardError` directly (hash 0xF765DB0B, sites 0x14002d132 and 0x14002dc5a).
- The hard-error parameters are built from a dword array decoded with key `(i+1)*0x78F5E2A8`. The status code, response option and the branch on the user's response were not decoded.

Effect from the code: a system message box that asks the person running the file to cancel. Whether the box appears on every run, and which button continues execution, is not established. Neither sandbox run records a dialog. Callers: entry. Callees: 0x140007690 (opaque no-op), 0x14002e0e0, 0x14002e130.

#### 0x1400076a0 — `stage2_main`

1. Decodes `\BaseNamedObjects\` (0x13 words, key `-(i+1)*0x5470`) and appends the build tag `5a4378fb90db39f09c7b18d1f314e645`. The tag must be non-empty, checked at 0x140007774.
2. Builds OBJECT_ATTRIBUTES (Length 0x30, Attributes 0x80 = OBJ_OPENIF) and calls `NtCreateSemaphore(&h, 0x1F0003, &oa, 0, 1)` directly (hash 0x0A8FF4E4). The full object name is `\BaseNamedObjects\5a4378fb90db39f09c7b18d1f314e645`. A named semaphore with maximum count 1 acts as a single-instance marker. The handling of an existing object was not traced.
3. Later in the same flattened routine it uses `NtWaitForSingleObject` (0x226B456C), `NtWaitForMultipleObjects`, `NtReleaseSemaphore`, `CreateThread` (resolved by hash) and `NtClose`. The worker threads start the collection and network routines below.
4. Builds the check-in fields `tag=`, `&exp=`, `&hwid=` and the flags `vm`, `ss`. The two 13-byte buffers decoded with key `(i+1)*0x4D` at 0x140007f88/0x140007fe7 are compared against list entries via 0x1400020a0. Their source bytes come from registers and were not recovered.

Callers: entry. Callees: through jump tables (0x140038bc8, 0x140038eb8 …).

#### 0x140008cd0 — `worker_dispatch`

Calls the check-in (0x140008b30), the collection/upload sequence (0x14000a910, 0x140003ab0), the task handler (0x14000bdc0), the screenshot/clipboard helpers (0x14002b4d0) and `NtDelayExecution` between rounds. `NtWaitForMultipleObjects` is used for thread joins. Callers: thread start (indirect). Callees: see `funcmap.txt`.

### Stage-2 network functions

| Address | Name (assigned) | Actions | Evidence |
|---|---|---|---|
| 0x140004980 | `http_request` | `WinHttpCrackUrl`, UA, `WinHttpOpen`, 150 s timeouts, `WinHttpConnect`, `WinHttpOpenRequest` (`WINHTTP_FLAG_SECURE` only for HTTPS), headers, send, chunked write, receive, read, close | Imports and frame bodies |
| 0x1400058c0 | `post_to_c2_list` | Up to five attempts over the table at 0x14003dda0; calls the resolver first; builds `POST` | 25 SYNs to 7682, then 8312 |
| 0x140005f70 | `resolve_c2_list` | State machine on 0x140038010; state 3 sends the Ethereum `eth_call` and parses the `result` hex into up to 0x40 wide characters per entry | Strings verified at offsets 0x34b90, 0x34b52, 0x34c24; no DNS for the host |
| 0x140008b30 | `checkin` | Form body from `tag`, `exp`, `hwid` | 89-byte body in both captures |
| 0x140003ab0 / 0x1400034d0 / 0x140003730 | `multipart_upload` | Random boundary; fields `access_token`, `type`, `data`; file part `name="file"; filename="data"` | 1,577/1,568-byte bodies; file parts 1,282/1,281 bytes |
| 0x140006d00 | `ping_body` | `access_token=&type=ping`; optional hex `&debug=` field XOR-ed with a 32-bit value from 0x1400030d0 | 23-byte body; 62-byte reply not decoded |

The resolver body, URL and header were re-encoded from the recorded key schedules and matched the decoded image exactly: JSON at decoded offset 0x34b90 (ASCII, key `(i+1)*0x34`), header at 0x34b52 (UTF-16, key `−(i+1)*0x90D`), URL at 0x34c24 (UTF-16, key `(i+1)*0x6331`). The initial state byte leads to a branch at 0x140006272 that was not followed, so whether the query ran on a later call, and what the contract would return, is not established.

### Stage-2 network detail

#### 0x140004980 — `http_request` (WinHTTP)

1. `WinHttpCrackUrl(url, len, 0, &components)`. The URL_COMPONENTS size is 0x68. Host name length −1, URL path length −1.
2. Decodes the User-Agent (0x70 words, MBA key around 0x8594/0x7A6B): `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36`.
3. `WinHttpOpen(UA, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY (1), 0, 0, 0)`.
4. `WinHttpSetTimeouts(h, 0, 150000, 150000, 150000)` (0x249F0 ms).
5. `WinHttpConnect(h, host, port, 0)`.
6. `WinHttpOpenRequest(…, method, path, …, flags)`. `WINHTTP_FLAG_SECURE (0x100)` is OR-ed in when the scheme is HTTPS (`nScheme == 2`).
7. `WinHttpAddRequestHeaders`, `WinHttpSetOption`, `WinHttpSendRequest`, `WinHttpWriteData` (0x1400048e0). In chunked mode it sends `Transfer-Encoding: chunked`, chunk lines and the terminator `0\r\n\r\n`.
8. `WinHttpReceiveResponse`, `WinHttpQueryHeaders`, `WinHttpQueryDataAvailable`, `WinHttpReadData`, `WinHttpCloseHandle`.

Callers: 0x1400058c0, 0x140005f70, 0x140006d00, 0x1400071d7 site, 0x14000c2cc site.

#### 0x1400058c0 — `post_to_c2_list`

Iterates up to 5 attempts (`dil` 0–4, `NtDelayExecution` between attempts) over the C2 URL table at 0x14003dda0. Builds the request with method `POST` (5 words, key `(i+1)*0x3694`, MBA increment) and the caller's headers, then calls 0x140004980. Its first action (0x14000591a) is a call to 0x140005f70; if that returns 0, no request is sent. Callers: 0x140003ab0, 0x140008b30. Callees: 0x140005f70, 0x140031470, 0x140005830, 0x140006d00, 0x140004980.

#### 0x140005f70 — `resolve_c2_list`

A state machine keyed on the `.data` byte 0x140038010.

- The value computed from the initial byte (0x70) is 0. That is below 3, so the first call takes the branch at 0x140006272, which was not followed.
- State 3 runs the Ethereum contract query below.
- Other values rewrite 0x140038011 and leave through the table at 0x140038400.

The contract query therefore runs only in one state and not on every call. That fits the captures, which show no lookup of the RPC host.

State 3:

1. Decodes the header `Content-Type: application/json` (0x1F words, key `-(i+1)*0x90D`).
2. Decodes the JSON-RPC body (0x89 bytes, key `sar((i+1)*0x34000000, 24)`): `{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x999941b74F6bbc921D5174A5b29911562cd2D7CF","data":"0xc2fb26a6"},"latest"]}`.
3. Decodes the method `POST` (5 words, MBA key 0x1954/0xE6AB) and the URL `https://rpc.mevblocker.io` (0x1A words, key `(i+1)*0x6331`).
4. 0x140004980 sends the POST. A flattened parser then reads the `result` hex string ('0'–'9', 'a'–'f' range checks at 0x1400065f3, offset subtraction 0x57/0x30). It decodes the ABI string and copies up to 0x40 wide characters per entry into 0x14003dda0 with 0x140007280.

The contract's reply was not obtained (no host contacted), so the C2 values it holds are unknown. Neither packet capture contains a DNS query for `rpc.mevblocker.io`. Callers: 0x1400058c0. Callees: 0x140007690, 0x1400075a0, 0x140007560, 0x140007530, 0x140007580, 0x140004980.

#### 0x140008b30 — `checkin`

Decodes `Content-Type: application/x-www-form-urlencoded\r\n` (0x32 words, key `(i+1)*0x1E73`). Sends the body built from `tag=`, `&exp=`, `&hwid=` through 0x1400058c0. Packet match: Windows 10 frames 1228/1229 with `POST /categories` and body `tag=5a4378fb90db39f09c7b18d1f314e645&exp=1792144691&hwid=61065ea193b62d39077040f1620db9bf`.

#### 0x140003ab0 / 0x1400034d0 / 0x140003730 — `multipart_upload`

Generates a random boundary and writes `Content-Type: multipart/form-data; boundary=`. Writes form fields `access_token`, `type`, `data` with `\r\nContent-Disposition: form-data; name="` … and a file part `name="file"; filename="` with `Content-Type: application/octet-stream`. Packet match: Windows 10 frames 1235–1242, boundary `7aRq6yPH8Za2qyTq`, `access_token` empty, `type=0`, file `data` of 1,282 bytes (entropy 7.86). The encryption of the file part was not identified.

#### 0x140006d00 — `ping_body`

When the global at 0x14003dd30 is non-empty, it builds a hex `&debug=` field. Each byte is XOR-ed with a byte of a 32-bit value from 0x1400030d0(0x14003dd20) and the value is prefixed in hex. Otherwise it sends `access_token=` plus the type. Packet match: Windows 10 frames 1245/1246, `access_token=&type=ping`. The 62-byte binary reply in frame 1249 was not decoded.

### Stage-2 constant verification

The three state-3 constants were re-encoded from the keys recorded above and searched in the 279,040-byte decoded buffer:

| Item | Offset in decoded buffer | Encoding | Key | Result |
|---|---|---|---|---|
| JSON-RPC body (0x89 bytes) | 0x34b90 | ASCII | `(i+1)*0x34` (`sar((i+1)*0x34000000,24)`) | Exact match |
| `Content-Type: application/json` | 0x34b52 | UTF-16LE | `-(i+1)*0x90D` | Exact match |
| `https://rpc.mevblocker.io` | 0x34c24 | UTF-16LE | `(i+1)*0x6331` | Exact match |

The body is exactly `{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x999941b74F6bbc921D5174A5b29911562cd2D7CF","data":"0xc2fb26a6"},"latest"]}`. This confirms the constants. It does not show that the query ran: neither capture contains a DNS query for `rpc.mevblocker.io`, and the initial state byte (0x70 → 0) leads into the branch at 0x140006272 that was not followed.

### Stage-2 collection and task code

| Address | Name (assigned) | Actions |
|---|---|---|
| 0x14000d7e0 | `chromium_master_key` | `encrypted_key`, `app_bound_encrypted_key`, `/Key`, `\Last Version`, `/Version.txt`, `profile`, `info_cache`, `Default`; `CryptUnprotectData` |
| 0x14000ea60 | `chromium_app_bound_key` | `ncrypt.dll`, `Microsoft Software Key Storage Provider`, `Google Chromekey1`, `/AppKey`; `NCryptOpenStorageProvider`, `NCryptOpenKey`, `NCryptDecrypt`; `CreateProcessW`, `NtSetInformationThread` |
| 0x140011750 | `impersonation_check` | `SeImpersonatePrivilege`; `NtOpenThreadToken`, `NtQueryInformationToken` |
| 0x140011a00 | `browser_process_injection` | `NtOpenProcess`, `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`; code bytes assembled on the stack (`mov rbx,rdi; mov rcx,rdx; rep movsb; … jmp rax`); target not traced |
| 0x140012f10 | `browser_paths` | `\Last Browser`, `%ProgramFiles%\`, `%ProgramW6432%\`, `\Application\` |
| 0x140013fb0 | `cookie_db_unlock` | `\Network\Cookies`, `\Web Data`; `CryptUnprotectMemory` |
| 0x14002ee80 | `handle_dup` | `NtQuerySystemInformation`, `NtDuplicateObject`, `NtQueryInformationFile`; duplicates file handles for locked SQLite files |
| 0x140010590 / 0x140010e80 | `chromium_profile_files` | `Login Data`, `Web Data`, `\Local Storage\leveldb`, `Network\Cookies`, `/LevelDB`, `!LOCK`, `\IndexedDB\chrome-extension_`, `\Sync Extension Settings\` |
| 0x140016810 | `firefox_storage` | `\storage\default`, `^userContextId=4294967295\idb` |
| 0x14001f5e0 | `roblox_cookies` | `%LocalAppData%\Roblox\LocalStorage\RobloxCookies.dat`, `CookiesData`, `CryptUnprotectData` |
| 0x14001fc00 / 0x140020410 | `steam` | `steam.exe`, JWT header (`{ "typ": "JWT", "alg": "EdDSA" }`), `sub`, `Applications/Steam/Tokens.txt`, `"ConnectCache"`, `\config\config.vdf`, `%LocalAppData%\Steam\local.vdf`, `InstallPath` |
| 0x14001dfb0 | `installed_software_and_vm_flag` | `DisplayName`, `vmware tools`, `qemu guest`, `virtio`, `Software.txt` |
| 0x140021d70 | `host_profile` | YAML keys `netbios`, `user-name`, `product`, `motherboard`, `ram`, `cpu`, `core enabled`, `thread count`, `local-date`, `language`, `computer-name`, `anti-virus`, `gpu`, `domain`, `hostname`, `elevated`, `version`, `x32`, `tag: … path:` |
| 0x14002c360–0x14002c950 | `wmi_queries` | `ROOT\CIMV2`, `SELECT * FROM Win32_OperatingSystem`, `SELECT * FROM Win32_VideoController`, `ROOT\SecurityCenter2`, `WQL` |
| 0x14002b4d0 | `clipboard` | `OpenClipboard`, `GetClipboardData`, `CloseClipboard` |
| imports only | `screenshot` | `GetDC`, `GetWindowDC`, `CreateCompatibleDC`, `CreateCompatibleBitmap`, `BitBlt`, `GetDIBits`, `GetSystemMetrics`, `EnumDisplaySettingsW` |
| 0x140017400 / 0x140017b60 / 0x14002f740 | `file_search` | `NtQueryDirectoryFile`; `.lnk`, `*.exe`, `*.dll`, `*.msi`, `*.sys`, drive roots |
| 0x14000ca50 | `map_file` | `NtCreateSection`, `NtMapViewOfSection`, `NtUnmapViewOfSection` |
| 0x14000a430 | `user_registry` | `RtlOpenCurrentUser`, `NtOpenKeyEx`, `NtEnumerateKey`, `NtQueryKey`, `NtQueryValueKey` |
| 0x140019390 | `run_payload` | `.exe`, `.ps1`, `.dll`, `.msi`; `CreateProcessW`, `LoadLibraryW`, `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`; `__COMPAT_LAYER=RunAsInvoker`; file writes through `NtCreateFile`/`NtWriteFile` |

The collection routines are present as code. No collection output was observed, no task was received, and no child process was created. The `browser_process_injection` target process and the value it recovers were not traced. The `hwid` (identical in both runs) and the `exp` derivation were not decoded.

Additional collection evidence:

- `chromium_app_bound_key` status strings `A-FAIL-CR` and `A-NO-PATH`, and `NCryptFreeObject`.
- `browser_process_injection` status codes `A-ENUM`, `A-NO-ADDR`, `A-NO-ID`, `A-FAIL-OPEN`, `A-NO-ARCH`, `A-ITER`, `A-NO-TABLE`, `A-NO-INSTANCE`, `A-FAIL-ITER`, `A-NO-RING`, `A-WAIT`, `A-FAIL-START`, `A-FAIL-WAIT` and `A-FAIL-RES`; stack-assembled stub at 0x1400124eb–0x1400126b5; `NtReadVirtualMemory`, `NtQueryInformationProcess` and `IsWow64Process`.
- `browser_paths` uses `NtOpenProcessToken` and `NtDuplicateToken`.
- `cookie_db_unlock` uses `NtQuerySystemInformation` as well as `CryptUnprotectMemory`.
- `installed_software_and_vm_flag` matches VM names against uninstall `DisplayName` values; no process-termination call was found, and the `vm` flag in main is the likely consumer (inferred).
- `host_profile` uses `GetUserDefaultLocaleName` and `NtQuerySystemInformation`.
- `wmi_queries` uses the COM imports `CoCreateInstance` and `CoSetProxyBlanket`.
- `clipboard` calls `user32` functions by hash and imports `GlobalLock`/`GlobalUnlock`; the `ss` flag sits next to `vm` in main.
- `file_search` uses `NtQueryDirectoryFile` over drive roots `:\`; `map_file` also uses `NtQueryInformationFile`.
- `user_registry` helpers are at 0x140033940–0x140034020.
- The honeypot path is `%UserProfile%\Documents\Outlook Files\*.pst` matched against `honey@pot.com.pst`.

### Stage-2 task and helper detail

#### 0x140019390 — `run_payload`

Called from 0x14000bdc0 (the task handler, which also calls 0x140004980 to fetch content). Decodes `.exe`, `.ps1`, `.dll`, `.msi`, `"`, `rundll32 "`, and the environment string `__COMPAT_LAYER=RunAsInvoker`.

APIs: `CreateProcessW`, `LoadLibraryW`, `GetProcAddress`, `CreateThread`, `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtFreeVirtualMemory`, and file writes through 0x1400342e0 (`NtCreateFile`) and 0x140034d00 (`NtWriteFile`).

Code paths: write the file and start it; for DLLs, either `rundll32 "<path>"…` or an in-process `LoadLibraryW` + `GetProcAddress` + `CreateThread`; `RunAsInvoker` suppresses the elevation prompt. The `.ps1` and `.msi` launch command lines were not decoded. No task was received in either sandbox run (all replies were HTTP 405).

| Address | Role |
|---|---|
| 0x140031470 | direct-syscall stub (SSN in ecx/eax, arguments shifted) |
| 0x140031580 | builds the SSN table from ntdll exports |
| 0x140031a50 | returns the PEB: `mov rax, gs:[rax]` with the offset computed through an opaque sequence; callers use +0x18 (Ldr) and +0x30 (ProcessHeap), which matches the x64 PEB |
| 0x140031ac0 / 0x140032150 | module / export lookup by CRC-32 hash |
| 0x14002dfa0 | standard CRC-32 (data) |
| 0x140030360 / 0x1400303a0 / 0x140030400 | heap alloc / free / realloc (`RtlAllocateHeap`, `RtlFreeHeap`, `RtlReAllocateHeap`) on PEB→ProcessHeap |
| 0x1400342e0, 0x1400345c0, 0x140034800, 0x140034a00, 0x140034af0, 0x140034d00 | `NtCreateFile`, `NtOpenFile` (prefix `\??\`), `NtQueryAttributesFile`, `NtQueryInformationFile`, `NtReadFile`, `NtWriteFile` wrappers |
| 0x140032460–0x140032ff0 | process helpers: `NtQuerySystemInformation` (process list), `IsWow64Process`, `NtOpenProcess`, `NtTerminateProcess`, `NtQueryVirtualMemory`, `NtReadVirtualMemory`, `NtQueryInformationProcess` |
| 0x140007690 | opaque no-op used inside predicates |

### Network and configuration details

| Item | Value |
|---|---|
| User-Agent | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36` |
| Request headers | `Cache-Control: no-cache`, `Pragma: no-cache`, `Connection: Keep-Alive`, `Host: github.com` |
| Path | `/categories` (not present in decoded strings) |
| Timeouts | `WinHttpSetTimeouts(0, 150000, 150000, 150000)` |
| C2 table | 0x14003dda0, up to 0x40 wide characters per entry, filled by the resolver parser |
| First candidate | `orbixt.click:7682` (in captures, not in decoded strings) |
| Reached endpoint | `darcy19.my:8312` → 134.122.94.188 (in captures, not in decoded strings) |
| Ethereum request | `POST` to `https://rpc.mevblocker.io`, `Content-Type: application/json`, body with `eth_call`, contract `0x999941b74F6bbc921D5174A5b29911562cd2D7CF`, data `0xc2fb26a6` |
| Semaphore | `\BaseNamedObjects\5a4378fb90db39f09c7b18d1f314e645`, max count 1 |
| Warning strings | `CANCEL THE RUN TO PREVENT MALWARE FROM EXECUTING`, `WARNING` |
| Honeypot | `%UserProfile%\Documents\Outlook Files\*.pst` matched against `honey@pot.com.pst` |

### YARA-relevant features

- Go PE with the build ID above, the module path `VertexGrid/main.go`, the strings `e3vcgR`, `GetUserNameA`, `advapi32.dll`, and the decoy solver strings `invalid constraint bounds` and `no solution`.
- Stage-2 PE with the build tag `5a4378fb90db39f09c7b18d1f314e645`, the date `16.10.2026`, the sandbox module name list, the honeypot string and the Ethereum request.
- HTTP traffic with `POST /categories`, `Host: github.com` and the Chrome/117 User-Agent.
- The upload body has no stable magic; the multipart boundary is random and the file part is high-entropy, so the rule uses the HTTP headers and the form fields instead.
- The endpoint names appear only in DNS traffic. A raw-bytes rule for `darcy19.my` does not match a packet capture because of DNS wire encoding.

### Not analysed, with reasons

- **Loader junk code.** The bodies of the thousands of `runtime.print*` blocks per function were filtered out, not read one by one. Spot checks showed only numeric prints.
- **Command-line write and TEB probe.** The exact PEB field write in `main.piILhEC` (0x57e820) and the consumer of the TEB value in `main.cXmFxEIl` (0x579560). Unsafe-pointer arithmetic is interleaved with junk, and the Ghidra decompilation of these functions took more than a minute each and was not completed.
- **Activation context and post-map state.** The activation-context return path in `main.z4btQ3ir` (0x631ae0) and the role of `main.hS7Ucwt3MzC` in `main.l3OY5yGI` (0x5b8860).
- **Archive contents.** The 23 filler files next to `Setup.exe` (plus the `Password 2026.txt` lure). Each binary filler measures 8.0 bits/byte of entropy; `Setup.exe` contains no reference to any of their names, and none was read.
- **Padding and memory dumps.** The 25,600 bytes of ASCII padding after the PE; the Triage memory dumps beyond the 0x140000000–0x140040000 range. The dump contents were not compared byte by byte with the decoded image.
- **C2 host list.** `orbixt.click`:7682 and `darcy19.my`:8312 appear in the captures but in no decoded string. Brute-force searches for XOR/additive affine keys over `.rdata`/`.data` (byte and word, any start index) found no match. The code path that fills 0x14003dda0 from the `eth_call` result was located; the initial state of the flattened routine (opaque bytes 0x70/0x30) leads into a branch at 0x140006272 that was not followed to its end. Whether an embedded list exists, or the hosts came only from the contract, is not established.
- **Upload and reply encoding.** The encryption of the uploaded `data` part and any compression; the `/categories` path (not among the decoded strings); the 62-byte ping reply.
- **Command dispatcher and task handler decode loops.** About 70 loops (0x140008d00–0x14000c3a0, 0x14000d8cc–0x14002e728). Their source buffers are filled through calls, so the second-pass decoder produced unreadable output for them; the `.ps1` and `.msi` launch command lines were not decoded.
- **Check-in field derivations.** The `hwid` derivation (the value is identical in both runs, `61065ea193b62d39077040f1620db9bf`) and the meaning of `exp` (1792144691 = 2026-10-16 09:58:11 UTC; 1792160188 = 2026-10-16 14:16:28 UTC; both earlier than the capture time).
- **Gate response handling.** The hard-error response handling in 0x14002cb00; whether a dialog appeared on the analysed host; which button continues execution.
- **Unresolved module hashes.** Seven of the 18 sandbox-module hashes.
- **Injection and tasking.** The target process and recovered value of `browser_process_injection`; whether a task was attempted after the 405 replies.
- **Failed decompilations.** Ghidra output that failed or was truncated ("Unable to read bytes at ram:00000001" in 0x140004980; "Too many branches" in jump-table functions); those parts were read from objdump instead.

## Detection

- **File.** `Setup.exe` with the Go build ID above, the module path `VertexGrid`, the strings `e3vcgR`/`GetUserNameA`/`advapi32.dll`, and the decoy strings `invalid constraint bounds`/`no solution`. The stage-2 PE carries the tag `5a4378fb90db39f09c7b18d1f314e645` and `16.10.2026`. The loader's signer is self-issued `CN=Vertex Grid`; the certificate is not a trust indicator by itself, but the subject is stable.
- **Registry.** Reads of `SYSTEM\ControlSet001\Services\Tcpip\Parameters\Hostname` and `\Domain` from a process whose image is under a user temporary folder. No sample-specific write to alert on.
- **Process.** A GUI Go binary that allocates 0x40000 bytes at 0x140000000 and then calls an address inside that region; `Setup.exe` remaining the terminal process while HTTP traffic appears; `GetUserNameA` returning `e3vcgR` to an in-process caller.
- **Network.** TCP 7682 to `178.105.61.106` (five attempts, no SYN-ACK) followed by TCP 8312 to `134.122.94.188`; `POST /categories` with `Host: github.com` but a non-GitHub destination; the Chrome/117 User-Agent from a non-browser process; a 405 response followed by a multipart POST on the same connection. DNS for `orbixt.click` and `darcy19.my`; absence of DNS for `rpc.mevblocker.io` does not rule out the resolver.

```yara
rule Renpy_Go_Loader
{
    meta:
        description = "Renpy loader: Go PE with VertexGrid module, embedded stage-2 blob and GetUserNameA hook strings"
        author = "Y2GX64"
        date = "2026-12-09"
        sample_sha256 = "f917057ccc62fdc30725a7c036c00a85909b49aa6f249703add11a00579bf0e6"
    strings:
        $goid = "hHsgeNMim3jtYQlORcQX/w7RmECnKm-wATiZWcp4B/A1AbULcMpDu5GmN06k0i/kwh0DMHpaiMzxd9amzDm" ascii
        $mod = "VertexGrid/main.go" ascii
        $decoy1 = "invalid constraint bounds" ascii
        $decoy2 = "no solution" ascii
        $user = "e3vcgR" ascii
        $api1 = "GetUserNameA" ascii
        $api2 = "advapi32.dll" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6MB and
        ( $goid or ( $mod and 2 of ($decoy1, $decoy2, $user) and $api1 and $api2 ) )
}

rule Renpy_Stage2_Mapped
{
    meta:
        description = "Renpy stage 2: small native PE with the build tag and build date seen in the mapped image"
        author = "Y2GX64"
        date = "2026-12-09"
    strings:
        $tag = "5a4378fb90db39f09c7b18d1f314e645" ascii
        $date = "16.10.2026" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 400KB and $tag and $date
}

rule Renpy_HTTP_Masquerade
{
    meta:
        description = "Renpy check-in/upload traffic: POST /categories with Host github.com and the build tag or Chrome/117 UA"
        author = "Y2GX64"
        date = "2026-12-09"
    strings:
        $host = "Host: github.com" ascii nocase
        $path = "POST /categories" ascii
        $tag  = "5a4378fb90db39f09c7b18d1f314e645" ascii
        $ua   = "Chrome/117.0.0.0" ascii
    condition:
        $host and $path and 1 of ($tag, $ua)
}

rule Renpy_Endpoint_IOC
{
    meta:
        description = "Renpy endpoints observed in the sandbox captures"
        author = "Y2GX64"
        date = "2026-12-09"
    strings:
        $d1 = "darcy19.my" ascii wide nocase
        $d2 = "orbixt.click" ascii wide nocase
    condition:
        any of them
}
```

The first three rules were run with YARA 4.5.0: `Renpy_Go_Loader` matches `Setup.exe`, `Renpy_Stage2_Mapped` matches the 253,440-byte PE, and `Renpy_HTTP_Masquerade` matches both packet captures (the HTTP request text is stored uncompressed). `Renpy_Endpoint_IOC` did not match the raw captures because DNS names are wire-encoded; it is intended for extracted strings, memory, or DNS logs. None of the rules was run against a wider corpus.

## MITRE ATT&CK

| Tactic | Technique | Evidence |
|---|---|---|
| Discovery | T1012 Query Registry | Reads of the TCP/IP `Hostname` and `Domain` values by `Setup.exe` (observed; also in the sandbox matrix) |
| Discovery | T1016 System Network Configuration Discovery | The two TCP/IP registry reads (observed; also in the sandbox matrix) |
| Defense Evasion | T1027 Obfuscated Files or Information † | Five-pass blob transform, stack strings with MBA keys, control-flow flattening (static reproduction) |
| Defense Evasion | T1140 Deobfuscate/Decode Files or Information † | Runtime decode of the payload and strings (static reproduction) |
| Defense Evasion | T1620 Reflective Code Loading † | Manual mapping at 0x140000000 and direct call to RVA 0x20d0 (code and dump range) |
| Defense Evasion | T1622 Debugger Evasion † | `NtSetInformationProcess(ProcessInstrumentationCallback)` clears an instrumentation callback (code only) |
| Defense Evasion | T1497.001 Virtualization/Sandbox Evasion: System Checks † | 18 sandbox/VM module hashes and the `%UserProfile%\Documents\Outlook Files` / `*.pst` check (code only) |
| Defense Evasion | T1562.001 Disable or Modify Tools † | The module-hash gate returns stop on sandbox DLLs; instrumentation callback removal (code only; no match observed) |
| Defense Evasion | T1106 Native API † | 48 `Nt*` calls through a hash→SSN table and direct `syscall` (code only) |
| Defense Evasion | T1055 Process Injection † | `browser_process_injection` writes a stack-built stub into another process and starts a remote thread (code only; target not traced) |
| Credential Access | T1555.003 Credentials from Web Browsers † | Chromium master-key/app-bound-key, cookie and `Login Data` routines (code only) |
| Credential Access | T1539 Steal Web Session Cookie † | `\Network\Cookies`, `RobloxCookies.dat`, Firefox `storage` paths (code only) |
| Discovery | T1082 System Information Discovery † | WMI OS, video controller; YAML host profile (code only) |
| Discovery | T1083 File and Directory Discovery † | `.lnk`, `*.exe`, `*.dll`, `*.msi`, `*.sys` search over drive roots (code only) |
| Discovery | T1518.001 Security Software Discovery † | `ROOT\SecurityCenter2` `AntiVirusProduct` query (code only) |
| Collection | T1005 Data from Local System † | Browser, Steam and Roblox profile files (code only; no output observed) |
| Collection | T1113 Screen Capture † | GDI imports for a bitmap capture (code only) |
| Collection | T1115 Clipboard Data † | `OpenClipboard`/`GetClipboardData` (code only) |
| Command and Control | T1071.001 Web Protocols † | HTTP POST over WinHTTP to port 8312 (observed) |
| Command and Control | T1102 Web Service † | Ethereum JSON-RPC `eth_call` as a fallback resolver (code only) |
| Command and Control | T1568 Dynamic Resolution † | C2 list filled from the contract reply; no lookup observed (code only) |
| Command and Control | T1105 Ingress Tool Transfer † | `run_payload` writes and starts server-supplied files (code only; no task received) |
| Exfiltration | T1041 Exfiltration Over C2 Channel † | Multipart upload of about 1.28 KB on the C2 connection (observed; content not decoded) |
| Execution | T1059.001 PowerShell † | `.ps1` branch in `run_payload` (code only) |
| Execution | T1218.011 Rundll32 † | `rundll32 "<path>"` branch in `run_payload` (code only) |
| Privilege Escalation | T1134 Access Token Manipulation † | `SeImpersonatePrivilege` and token-query helpers (code only; reads, no token change traced) |

† Mapping made by this analysis; not in the Triage matrix. The Triage matrix lists T1012 and T1016 only.

Techniques deliberately not tagged:

- **T1547, T1053 and T1543.** No Run key, startup folder, scheduled task or service is written. The sample creates a semaphore, not a persistence object.
- **T1112 Modify Registry.** No registry write is observed; the code contains read/enumeration helpers only.
- **T1486 Data Encrypted for Impact.** No encryption of user files appears in the code.
- **T1567 Exfiltration Over Web Service.** The upload goes to the same C2 connection; no third-party web service exfiltration is present.
- **T1573 Encrypted Channel.** The C2 POSTs are plain HTTP; no TLS handshake appears in either capture.
- **T1204.002 User Execution.** How the archive reached the user and who started `Setup.exe` outside the sandbox is not in the evidence.

## Confidence and limits

**Observed.** The process tree and command lines in both runs; `Setup.exe` as the terminal process; reads of the two TCP/IP registry values; DNS for `orbixt.click` and `darcy19.my`; 25 unanswered SYNs to `178.105.61.106:7682` per run; the connection to `134.122.94.188:8312`; the 89-byte check-in, the 1,577/1,568-byte multipart upload with 1,282/1,281-byte file parts, the 23-byte ping, and the three 405 replies; the identical `tag` and `hwid`; the differing `exp`; the 0x140000000–0x140040000 memory-dump range.

**From the code only.** The GetUserNameA hook and `e3vcgR`; the five decode passes and the resulting hashes; the mapping sequence; the three gates and the warning strings; the instrumentation-callback removal; the 18 module hashes; the semaphore name; the Ethereum request and URL; the C2 table and five-attempt loop; the collection, injection, host-profile and `run_payload` routines. The decoded-image searches and the API-hash values were reproduced statically.

**Inferred.** That the dump range and the network behaviour belong to the decoded image rather than to another component; that the uploaded 1.28 KB is host-profile data, because the multipart fields and the `host_profile` YAML keys are the only matching producers and the file part has no recognised header; that the 405 replies explain the absence of tasking; that the first C2 candidate came from the URL table rather than an untraced branch.

**Not established.** How the archive was delivered and who started `Setup.exe` outside the sandbox; the origin of the `orbixt.click`/`darcy19.my` names (embedded list, contract reply, or an untraced branch); the contract's reply and whether the resolver ran; the upload encoding and content; the `hwid` derivation; the meaning of `exp`; the response handling of the hard-error dialog; the 62-byte body in the final 405; seven of the 18 module hashes; the target and recovered value of the injection routine; whether a task was attempted after the 405 replies.

Evidence not analysed, with reasons, is listed under Reverse engineering notes.

## References

- Microsoft malware naming convention (`Type:Platform/Family.Variant!suffix`).
- MITRE ATT&CK Enterprise matrix, techniques in the table above.
- Microsoft Learn: `VirtualAlloc`, `RtlAddFunctionTable`, `WinHttpOpen`/`WinHttpOpenRequest`/`WinHttpSendRequest`, `NtSetInformationProcess` and `ProcessInstrumentationCallback`, `NtRaiseHardError`.
- Ethereum JSON-RPC specification, `eth_call`.
- YARA 4.5.0 documentation.
