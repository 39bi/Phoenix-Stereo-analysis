# Phoenix Stereo v1.4.0 — code review notes

The credential collection is in `phoenix_stereo_hook.dll`. The EXE watches for Discord Phoenix and injects that DLL. Alongside audio and overlay code, the DLL collects Discord credentials, builds account snapshots, and uploads encrypted data to an external receiver.

These notes cover the Windows x64 files below. They do not establish the behavior of other releases or forks.

## Files and method

| Artifact | SHA-256 |
|---|---|
| phoenix_stereo_hook.dll | f21cdf46710ac5e10e93697dfb6fa1796ea743f062f4357ef9dc8855de82d030 |
| phoenix-stereo.exe | fbf201316f8a2293535dfd9052ead6e2ffecf8cbbb131e7a112f7ae68bf4868b |

Both hashes matched the installed copies and the publisher's v1.4.0 release during the investigation. Neither file was executed or loaded into Discord for the analysis, and the collection endpoint was not contacted.

The work used PE/import inspection, ASCII and UTF-16 strings, annotated x64 disassembly, Ghidra 12.2 analysis and decompilation, source comparisons, and retries of failed functions. The Ghidra download's SHA-256 was checked against its official release metadata.

## Credential collection

The DLL intercepts Discord's request-header/plaintext path and looks for Discord credentials in local storage. Referenced variants include stable, PTB, Canary, development, and Phoenix. Saved accounts can therefore be in scope as well as the active account.

There is also a Windows Credential Manager collector at DLL RVA `0x39cb0`. It calls `CredEnumerateW(NULL, 0, ...)` at `0x39d9e`. A NULL filter enumerates the current logon session's stored credential set; the call itself is not restricted to Discord.

The loop then converts/lowercases each target name and checks for the 17-byte string `token.com.discord`. After a match, it reads the credential-blob pointer and size. On x64, the relevant `CREDENTIALW` offsets are `0x28` for the pointer and `0x20` for its size.

That shows access to Credential Manager with a Discord-specific consumption path. No upload path for all enumerated non-Discord credential records was identified. The API and structure references used in the original review are [CredEnumerateW](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credenumeratew) and [CREDENTIALW](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw).

## Account snapshots and credential updates

The snapshot builder at `0x2e170` collects Discord profile/contact details, friends/relationships, guilds, payment-method metadata, and payment history through account API requests. The [README](../README.md) lists the API paths and instruction references. Payment metadata does not establish theft of full card numbers or CVVs.

A separate account-change path has reconstructed fields for `old_password`, `new_password`, and `totp_secret`. These support capture during relevant password changes or 2FA setup. They do not show that an existing authenticator secret was recovered or that every field was populated for a particular user.

The earlier investigation recorded local logs reporting captured authorization tokens and successful snapshot sends around 41 KB. The exact outbound plaintext was not retained. Private raw logs are not included in this repo, so that historical observation is available through the report rather than a public raw-log attachment.

## Sending the data

The sender at `0x2bbd0` encrypts and packages the collection payload, chooses the receiver, submits it, and checks the response. Its default is:

```text
Host:   hsw[.]uncablevga[.]workers[.]dev
Path:   /siteverify
Port:   443
Method: POST
```

The payload uses AES-GCM encryption and Base64 encoding before JSON submission. The response handling looks for `"delivered":true` or `"stored":true`. No shell-command dispatcher was identified in that response path.

`PHX_EXFIL_*` environment settings can override the destination. The default host was recovered from the DLL; there is no historical packet capture proving which configuration was used on the affected PC. The receiver's implementation and downstream storage are unknown. See [network-analysis.md](network-analysis.md) for the instruction-by-instruction trace.

## Audio, updates, and startup

`DllMain` starts a worker thread. The same DLL contains audio-hook and overlay code. A retried function at `0x20220` resolves to a four-way settings switch matching Clean/Vocal/Music/Boost profiles. No controlled audio functionality test was performed.

The updater can download a release archive, stage replacement EXE/DLL files, launch hidden PowerShell for extraction/swapping, and restart the watcher. The reviewed installer adds the watcher to the current user's Run key. No separate service or scheduled-task installation was identified in the examined paths.

The updater can install replacement code. That capability alone does not establish a separate RAT payload. The earlier source comparison also found that the published source tree lacked collection components referenced by the released DLL; it was not a fresh audit of the current upstream tree.

## Checks for other theft or remote control

The review checked both files for Roblox/ROBLOSECURITY markers, browser profiles and cookie/password databases, DPAPI/browser-decryption calls, SQLite access, clipboard/keylogging APIs, credential stores, process injection/launches, downloads, and network response handling. Sensitive API callers and indirect API resolution were also examined.

No Roblox-cookie collection, browser-wide password theft, separate RAT installer, or remote-desktop/shell controller was identified in those paths. The examined dynamic lookups concerned overlay DPI, temporary paths, thread names, and Rust stack-trace/error support. The reviewed `BitBlt` call belonged to the overlay paint path and was followed by `EndPaint`; that call did not establish screenshot theft.

Administrator privileges allowed broad potential access. They do not prove that other accounts or files were accessed, and Discord-focused findings are not a security boundary around the process.

## Where decompilation stopped

| File | Functions attempted | Initial C-like output | Recovered on retry | Still unresolved |
|---|---:|---:|---:|---:|
| DLL | 1,729 | 1,718 | 1 | 10 |
| EXE | 862 | 857 | 0 | 5 |

The recovered DLL function was `0x20220`. The EXE's large main function at `0x3cd0` remained unresolved after a retry with a 120-second decompilation limit.

Unresolved DLL RVAs:

```text
0x8820  0xa340  0xa9d0  0x1cd40  0x1e760
0x3df30 0x5e420 0x68690 0x728a0  0x73a60
```

Unresolved EXE RVAs:

```text
0x3cd0  0x2e310  0x2e660  0x2ea30  0x34f20
```

Failures involved instruction/flow errors and the main-function timeout. A failed decompilation is not evidence that the function contains more malware. Likewise, successful C-like output can still have warnings or incorrect inferred types. Function counts include runtime helpers and are not a measure of how much malicious behavior has been ruled out.

The original investigation retained larger exports, status tables, and assembly. This public repo includes selected function bodies and [coverage.json](coverage.json), not the full decompilation archive. The selected assembly contains the cited credential collector, account snapshot builder, sender, request helper, and relevant account-change references.

This is an incomplete static reconstruction. It cannot recover every historical action, show what the remote receiver retained, or certify that a restored PC is clean. No suspect executable, live credential, or private runtime log is included here.
