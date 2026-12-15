# Phoenix Stereo v1.4.0 — network trace

The DLL sends encrypted Discord collection payloads to a Cloudflare Worker by default. This note follows the code that chooses the destination, builds the request, and checks the response.

The destination was recovered from disassembly. No request was sent to the collector during the investigation, and there is no historical packet capture to compare against it.

## Files

| Artifact | SHA-256 |
|---|---|
| phoenix_stereo_hook.dll | f21cdf46710ac5e10e93697dfb6fa1796ea743f062f4357ef9dc8855de82d030 |
| phoenix-stereo.exe | fbf201316f8a2293535dfd9052ead6e2ffecf8cbbb131e7a112f7ae68bf4868b |

These matched the installed copies and the published v1.4.0 release when checked. The credential interception, snapshot building, encryption, and collection uploads described here are in the DLL. The EXE injects that DLL using remote-process memory and a LoadLibrary thread; its identified update traffic goes to GitHub.

## Default receiver

```text
hxxps://hsw[.]uncablevga[.]workers[.]dev/siteverify

Port:         443
Method:       POST
Content-Type: application/json
```

The URL is defanged above. The sender applies AES-GCM encryption and Base64 encoding before packaging the outbound JSON.

The hostname matches [Cloudflare's documented Worker route format](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/): `<worker-name>.<account-subdomain>.workers.dev`. Here those components are `hsw` and `uncablevga`. That identifies the front-end hosting format, not the operator's identity or final storage location.

## Instructions behind the destination

All addresses in this note are DLL relative virtual addresses (RVAs), not file offsets. The comments are analysis annotations.

```asm
0x2c936 movups xmm0, xmmword ptr [rip + 0x5fd81] ; evga.workers.dev
0x2c941 movups xmm0, xmmword ptr [rip + 0x5fd6c] ; hsw.uncablevga.workers.dev
0x2c9ea movabs rcx, 0x726576657469732f           ; /sitever
0x2c9f7 mov dword ptr [rax + 7], 0x79666972     ; rify
```

The hostname copies overlap to construct the default host. The path fragments overlap to construct `/siteverify`. The intact hostname is shown in the code block for comparison with the assembly.

## Sender trace

| DLL RVA | What the code does |
|---|---|
| `0x2bbd0` | Sender entry: packages/encrypts payload, chooses destination, sends, checks acknowledgment |
| `0x2bce0`–`0x2c246` | BCrypt AES/GCM setup, random generation, encryption calls |
| `0x2c246` | Calls `bcrypt.dll!BCryptEncrypt` |
| `0x2c936`, `0x2c941` | Copies default hostname fragments |
| `0x2c9ea`, `0x2c9f7` | Constructs `/siteverify` |
| `0x2caa7`, `0x2cbbe` | Uses default port `0x1bb` (443) |
| `0x2cc92` | Calls HTTP helper `0x34b50` |
| `0x34b50` | Connects with WinHTTP, creates/sends request, reads status/response, cleans up handles |
| `0x34dff` | Calls `WINHTTP.dll!WinHttpSendRequest` |
| `0x2cd01`, `0x2cd24` | Checks delivery/storage acknowledgment strings |
| `0x2e170` | Builds snapshots from Discord account, relationship, guild, payment-source, and payment-history API responses |

The response checks look for:

```text
"delivered":true
"stored":true
```

A related error string is:

```text
[exfil] worker could not store payload
```

No remote-command handler was identified in this response path. The `/siteverify` name also does not establish CAPTCHA verification: the traced caller sends the encrypted Discord collection payload there.

## Overrides

The sender reads:

| Environment setting | Reference |
|---|---|
| `PHX_EXFIL_HOST` | `0x2c8c1` |
| `PHX_EXFIL_PATH` | `0x2c974` |
| `PHX_EXFIL_PORT` | `0x2ca27` |
| `PHX_EXFIL_HTTP` | `0x2cbc6` |

These can change the defaults. The historical environment configuration was not established by a packet capture, so the compiled-in host should not be described as a packet-captured destination.

## What was sent?

The static code builds account snapshots containing Discord profile details, friends/relationships, servers, payment-method metadata, and payment history. A separate update path handles relevant Discord password-change and 2FA-setup fields, then uses the same collection routine. The [README](../README.md) lists the API references and field-specific limits.

Earlier local logs were recorded in the investigation as reporting captured authorization tokens and successful snapshot sends around 41 KB. The full outbound plaintext was not retained. Those observations do not establish which optional fields were populated or what the receiver actually stored. Private raw logs are not published in this repo.

## What is behind the Worker?

Unknown. No direct Discord webhook URL or identifiable VPS address was found in the examined sending path. The Worker could forward to another service or store data itself. Its source, logs, and storage were unavailable, so the client does not establish a downstream webhook, VPS, database, retention policy, or operator identity.

## Evidence and limits

The [selected assembly](selected-dll-functions.asm.txt) contains the function bodies behind the main references above. The [pseudocode](network-pseudocode.txt) summarizes the flow; it is a reconstruction, not recovered original source.

The original metadata-based disassembly enumerated 796 EXE entries and 1,641 DLL entries. Those are separate counts from Ghidra's later function analysis and are not coverage percentages. Code without recognized metadata, indirect calls, and runtime-dependent behavior may be missing from a static reconstruction. Full decompilation limits are in the [code review notes](extended-review.md) and [coverage record](coverage.json).

The earlier source comparison found collection components in the release DLL that were absent from the published tree. This note does not re-audit the current upstream source. No malware samples or private credentials are included, and neither suspect binary was executed for this investigation.
