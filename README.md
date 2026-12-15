# Phoenix Stereo: what the v1.4.0 release collects

Phoenix Stereo v1.4.0 contains a Discord credential stealer. The launcher injects `phoenix_stereo_hook.dll` into Discord Phoenix. Alongside its audio code, that DLL collects Discord tokens, requests account and billing data, and sends encrypted payloads to a Cloudflare Worker.

This repo contains the findings and supporting assembly for the Windows x64 files below. The conclusion applies to these files, not automatically to every version or fork.

## Which Phoenix Stereo?

This report concerns **[99f9/PhoenixStereo](https://github.com/99f9/PhoenixStereo)**, published under the GitHub username **[99f9](https://github.com/99f9)**. The examined files were matched to its **[v1.4.0 release](https://github.com/99f9/PhoenixStereo/releases/tag/v1.4.0)** during the investigation. The username identifies the repository owner account, not a verified real-world identity.

There are forks and other copies of Phoenix Stereo. They have not all been reviewed, and this report does not classify them as safe or malicious. A fork may distribute identical binaries, modified binaries, or a different build. Compare the actual downloaded file's SHA-256 with the hashes below: an identical hash identifies the same examined file, regardless of where it was downloaded. A different hash needs its own analysis; it is not evidence of safety.

## The files
Filter files


## The files

| File | SHA-256 |
|---|---|
| `phoenix_stereo_hook.dll` | `f21cdf46710ac5e10e93697dfb6fa1796ea743f062f4357ef9dc8855de82d030` |
| `phoenix-stereo.exe` | `fbf201316f8a2293535dfd9052ead6e2ffecf8cbbb131e7a112f7ae68bf4868b` |

These hashes matched the installed copies and the `99f9/PhoenixStereo` v1.4.0 release during the investigation. Upstream files may have changed since then.

## What it takes

The DLL has three credential collection paths: interception of Discord's outgoing authorization headers/plaintext requests, searches of Discord local storage, and Windows Credential Manager access. Local-storage references include stable, PTB, Canary, development, and Phoenix variants, so saved accounts can also be in scope.

Once it has a token, the snapshot builder at DLL RVA `0x2e170` requests:

| Data | Discord API path | String reference |
|---|---|---|
| Account/profile | `/api/v9/users/@me` | `0x2e269` |
| Servers | `/api/v9/users/@me/guilds?with_counts=true` | `0x2e4a1` |
| Friends/relationships | `/api/v9/users/@me/relationships` | `0x2e4e8` |
| Payment methods | `/api/v9/users/@me/billing/payment-sources` | `0x2e532` |
| Payment history | `/api/v9/users/@me/billing/payments?limit=50` | `0x2e579` |

Nearby profile field names include `phone`, `verified`, `mfa_enabled`, `premium_type`, and `public_flags`. Payment-source collection means billing metadata returned by the API; it does not establish theft of full card numbers or CVVs.

Here are the corresponding instructions from the saved disassembly:

```asm
0x2e269 lea rdx, [rip + 0x606f4] ; /api/v9/users/@me
0x2e4a1 lea rdx, [rip + 0x604cd] ; /api/v9/users/@me/guilds?with_counts=true
0x2e4e8 lea rdx, [rip + 0x604af] ; /api/v9/users/@me/relationships
0x2e532 lea rdx, [rip + 0x60484] ; /api/v9/users/@me/billing/payment-sources
0x2e579 lea rdx, [rip + 0x60466] ; /api/v9/users/@me/billing/payments?limit=50
```

The string comments are shortened to the relevant API path. The full annotations sometimes include adjacent strings from the binary's string pool. These references are in the traced collection routine; the finding is based on that code path, not just a search for suspicious words.

### Saved credentials

The collector at `0x39cb0` calls `CredEnumerateW(NULL, 0, ...)`:

```asm
0x39d9e call qword ptr [rip + 0x5125c] ; ADVAPI32.dll!CredEnumerateW
0x39dd7 lea r12, [rip + 0x54e6d]      ; string prefix: token.com.discord
```

The call enumerates the current logon session's stored credentials. The traced loop converts/lowercases target names, checks for `token.com.discord`, then reads matching credential blobs. This is evidence of Discord credential collection, not evidence that every Windows credential was uploaded. The [extended review](evidence/extended-review.md) explains the loop and structure offsets.

### Password changes and 2FA setup

A separate interception path handles relevant account-change traffic. The reconstructed update payload has `old_password`, `new_password`, and `totp_secret` fields. Request-field references around `0x2728c`–`0x272e6` include `password`, `new_password`, `secret`, and `2fa/mfa/totp/enable`.

That supports capture during password changes or 2FA setup while the DLL is active. It does not show that an already configured authenticator secret was recovered. Having a field in the code also does not mean it was populated for every affected account.

## Where it sends the data

The default receiver recovered from the DLL is:

```text
hxxps://hsw[.]uncablevga[.]workers[.]dev/siteverify

Method:       POST
Port:         443 (0x1bb)
Content-Type: application/json
Payload:      AES-GCM encryption, Base64 encoding, JSON packaging
```

The URL above is defanged. It came from static analysis, not a packet capture. The investigation did not contact it.

The hostname follows [Cloudflare's Worker route format](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/): `hsw` is the Worker-name component and `uncablevga` is the account-subdomain component. This identifies the front-end hosting platform, not the person operating the collector.

### The hostname is built in the DLL

```asm
0x2c936 movups xmm0, xmmword ptr [rip + 0x5fd81] ; evga.workers.dev
0x2c941 movups xmm0, xmmword ptr [rip + 0x5fd6c] ; hsw.uncablevga.workers.dev
0x2c9ea movabs rcx, 0x726576657469732f           ; /sitever
0x2c9f7 mov dword ptr [rax + 7], 0x79666972     ; rify
```

The overlapping copies construct `hsw.uncablevga.workers.dev`; the path fragments construct `/siteverify`. The hostname is left intact in the assembly excerpt so it can be compared with the evidence file.

### The sending routine

| DLL RVA | Evidence |
|---|---|
| `0x2bbd0` | Sender routine: encryption, payload packaging, destination selection, request, acknowledgment handling |
| `0x2bce0`–`0x2c246` | BCrypt AES/GCM setup, random generation, and encryption calls |
| `0x2c246` | `bcrypt.dll!BCryptEncrypt` call |
| `0x2caa7` / `0x2cbbe` | Default port value `0x1bb` = 443 |
| `0x2cc92` | Calls request helper `0x34b50` |
| `0x34b50` | WinHTTP connection, request creation, send, response/status handling, cleanup |
| `0x34dff` | `WINHTTP.dll!WinHttpSendRequest` call |
| `0x2cd01` / `0x2cd24` | References/checks for delivery and storage acknowledgment strings |

After sending, the code checks the response for:

```text
"delivered":true
"stored":true
```

A related failure string reads:

```text
[exfil] worker could not store payload
```

The `/siteverify` path name does not make this legitimate CAPTCHA verification. In this code path, it is the destination for the encrypted Discord collection payload.

The destination can be overridden through environment settings:

| Setting | Reference |
|---|---|
| `PHX_EXFIL_HOST` | `0x2c8c1` |
| `PHX_EXFIL_PATH` | `0x2c974` |
| `PHX_EXFIL_PORT` | `0x2ca27` |
| `PHX_EXFIL_HTTP` | `0x2cbc6` |

There is no historical packet capture showing whether overrides were used on the affected PC.

No direct Discord webhook URL or identifiable VPS address was found in this sending path. The Worker may forward or store the payload elsewhere, but its server-side code was unavailable. The downstream destination and operator are unknown.

The overall path is:

```text
Launcher injects DLL into Discord Phoenix
  -> DLL collects Discord credentials
  -> token is used to request account/social/billing data
  -> snapshot is encrypted and packaged
  -> POST to configured receiver (Cloudflare Worker by default)
  -> delivery/storage response is checked

Relevant password-change/2FA-setup traffic
  -> separate update payload
  -> same sending routine
```

See the [network analysis](evidence/network-analysis.md), [pseudocode](evidence/network-pseudocode.txt), and [selected function bodies](evidence/selected-dll-functions.asm.txt).

## What the logs showed

The earlier investigation recorded local logs reporting captured authorization tokens and successful snapshot sends of roughly 41 KB. Those logs predate the static analysis. Neither suspect file was executed or loaded into Discord to produce new captures during the investigation.

The exact transmitted plaintext was not retained. We cannot say that every collection field was populated or that the receiver kept the data. Private raw logs and credentials are not published here, so the historical log finding is documented in the report rather than independently verifiable from a public raw log.

## Other behavior

The reviewed installer adds the watcher to the current user's Run key. The updater can download replacement releases from GitHub, stage the EXE/DLL, use hidden PowerShell for extraction/swapping, and restart the watcher.

The earlier source comparison found that the published tree lacked credential-collection components referenced by the released DLL. This is a record of that comparison, not a fresh audit of the current upstream source.

There is also real audio-hook/overlay code and a Clean/Vocal/Music/Boost settings switch. No controlled audio test was performed, so this report does not claim that stereo never works. The credential theft findings stand regardless of whether the audio feature works.

## Microsoft submission

The two hash-verified samples and a technical report were submitted to Microsoft. The receipt showed **Submitted / Pending** when checked. That confirms receipt, not a Microsoft malware verdict. The current status has not been checked for this publication.

## How this was checked

The investigation used PE/import inspection, strings, annotated x64 disassembly, and Ghidra decompilation. No collection endpoint was contacted and neither suspect binary was executed during the investigation.

Ten DLL functions and five EXE functions remained unresolved after decompilation retries, including the EXE's large main function. Decompiled C is approximate pseudocode, not the original source. No Roblox-cookie theft, browser-wide password collection, separate RAT payload, or remote-command handler was identified in the paths examined. The incomplete analysis cannot rule out additional behavior.

Addresses in this README are DLL relative virtual addresses (RVAs), not disk offsets. Assembly comments are annotations added during analysis. The [coverage record](evidence/coverage.json) lists unresolved functions.

## Evidence files

- [Extended review](evidence/extended-review.md) — detailed findings, methods, and limits.
- [Network analysis](evidence/network-analysis.md) — receiver construction and sending trace.
- [Network pseudocode](evidence/network-pseudocode.txt) — a readable reconstruction of the flow.
- [Selected DLL assembly](evidence/selected-dll-functions.asm.txt) — saved function bodies behind the excerpts above.
- [Coverage](evidence/coverage.json) — decompilation counts and unresolved RVAs.
- [SHA256SUMS](evidence/SHA256SUMS.txt) — checksums for the supporting files.

No suspect EXE/DLL, live credentials, or private account logs are included. Checksums let readers check file integrity; they do not independently validate the findings.

If you find an error, open an issue with the artifact hash, relevant instruction/function, and your reasoning. Keep private account data out of issues.
