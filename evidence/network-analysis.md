# Phoenix Stereo v1.4.0: static network analysis

The DLL contains a Discord credential/data collection path. Its default receiver is a Cloudflare Workers endpoint. No direct Discord webhook URL or VPS IP address was identified in the examined exfiltration path. The backend behind that receiver is unknown.

This is a targeted reconstruction from disassembly, not a complete recovery of the original source. Neither suspect binary was executed for this analysis, and the collection endpoint was not contacted.

## Exact artifacts examined

| File | SHA-256 |
|---|---|
| phoenix-stereo.exe | fbf201316f8a2293535dfd9052ead6e2ffecf8cbbb131e7a112f7ae68bf4868b |
| phoenix_stereo_hook.dll | f21cdf46710ac5e10e93697dfb6fa1796ea743f062f4357ef9dc8855de82d030 |

These matched the user's originally installed copies and the published v1.4.0 release. Matching a published release establishes identity, not safety.

## Default outbound receiver (defanged; do not visit)

- Host: `hsw[.]uncablevga[.]workers[.]dev`
- Path: `/siteverify`
- Port: `443`
- Method: `POST`
- Request content type: `application/json`
- Payload protection: AES-GCM encryption and Base64 encoding appear in the sending routine.
- Response processing: checks for `"delivered":true` or `"stored":true`.

The routine reads environment variables `PHX_EXFIL_HOST`, `PHX_EXFIL_PATH`, `PHX_EXFIL_PORT`, and `PHX_EXFIL_HTTP`. These can override defaults. No historical packet capture was available to establish whether overrides were used on this PC.

Cloudflare documents the `<worker>.<account>.workers.dev` address format at https://developers.cloudflare.com/workers/configuration/routing/workers-dev/ . The hostname identifies the front-end hosting platform, not the ultimate storage location or operator. A Worker could forward data elsewhere. Its server-side code was not available, so a downstream webhook, VPS, database, or other service cannot be confirmed or excluded.

The observed `/siteverify` path and JSON fields do not establish that this is legitimate CAPTCHA verification.

## Traceable binary evidence

Addresses below are DLL relative virtual addresses (RVAs), not local filesystem offsets.

| Location | Observed behavior |
|---|---|
| Function `0x2bbd0` | Encrypts and packages collection payload; resolves receiver defaults and overrides; sends request; processes acknowledgment. |
| `0x2bce0`–`0x2c246` | BCrypt AES/GCM setup, random generation, and encryption calls. |
| `0x2c936` and `0x2c941` | Overlapping string copies construct default `hsw.uncablevga.workers.dev`. |
| `0x2c9ea` and `0x2c9f7` | Immediate string fragments construct `/siteverify`. |
| `0x2caa7` / `0x2cbbe` | Default port `0x1bb`, decimal 443. |
| `0x2cc92` | Calls HTTP request helper `0x34b50`. |
| `0x34b50` | WinHTTP connection, request creation, send, response/status read, and handle cleanup. |
| `0x2cd01` / `0x2cd24` | Checks response for delivery/storage acknowledgment. |
| `0x2e170` | Builds a Discord snapshot using account, relationship, server, payment-source, and payment-history API responses. |

## What the EXE does

The watcher selects Discord Phoenix processes and injects the sibling hook DLL using remote-process memory and a LoadLibrary thread. Its identified release-update traffic targets GitHub. It supports replacing its binaries through an updater. The identified credential interception, snapshot collection, encryption, and external submission reside in the DLL.

## Capability versus observed activity

The earlier local log reported captured Discord authorization tokens and successful snapshot sends around 41 KB. It did not save the complete transmitted payloads. The static collection code includes Discord account details, friends, servers, billing metadata, and payment records, with a separate update payload for intercepted Discord credential/2FA-setup changes. This does not establish that every field was populated for the user.

No direct Roblox cookie collection, browser-wide credential collection, or remote-command handler was identified in the code paths examined. This is not an exhaustive proof that the PC was never affected by other malware or that all possible obfuscated behaviors are absent.

## Scope and limitations

- The accompanying text disassemblies cover functions enumerated from PE runtime function metadata (796 EXE entries; 1,641 DLL entries), with imported-call and string annotations. They are not complete source-level decompilations and may omit code without such metadata.
- Source-level types, original names, and all indirect runtime call targets were not recovered.
- The published source tree lacks the credential-collection components referenced by the released DLL. It cannot establish that the release binaries are benign.
- The receiver's source, historical network traffic, and exact server-side forwarding/storage behavior were not available.
- Administrative privileges made broad PC access possible. Findings describe identified behavior, not a security boundary around Discord.
- Text-only analysis artifacts are supplied. No suspect EXE or DLL is included in the output bundle.
