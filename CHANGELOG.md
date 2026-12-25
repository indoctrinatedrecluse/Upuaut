# Changelog

This project follows [Semantic Versioning](https://semver.org/). Releases use `vMAJOR.MINOR.PATCH` Git tags; this file records user-facing changes.

## [Unreleased]

## [0.9.0] - 2026-12-25

### Added

- **Unified `Microsoft.Extensions.AI` SDK & Multi-Provider BYOK Vault:** Replaced the legacy single-provider HTTP client and 619-line `AiResponseParser` with `Microsoft.Extensions.AI` (`11.1.0`) powering 7 backends behind `IChatClient`: **DeepSeek**, **OpenRouter** (and OpenRouter-compatible gateways with attribution headers), **OpenAI**, **Anthropic (Claude)** via the official `Anthropic` SDK, **Google Gemini** via `Mscc.GenerativeAI.Microsoft`, **Ollama (Local)** via `OllamaSharp` (keyless), and **OpenAI-Compatible** endpoints (keyless on loopback, key required for remote HTTPS gateways).
- **Per-Profile DPAPI Vault, Model Discovery & Connection Testing:** Named profiles stored atomically in `%LocalAppData%\Upuaut\Settings\llm-profiles.json` with per-profile DPAPI encryption, automatic one-time migration from legacy `llm-assistant.json`, live **Fetch Models** (`/models`, `/api/tags`, `/v1/models`, Gemini `/v1beta/models`), **Test Connection** with real latency feedback, configurable `Max Output Tokens` and `Temperature`, and a one-click profile switcher in the workspace banner and `Ctrl+K` command palette.
- **Streaming Markdown, Cancellation, Redaction & Routing (Phase 2):**
  - Token-by-token streaming via `GetStreamingResponseAsync` with a live **CANCEL** button (preserving partial output) and **COPY MARKDOWN** action.
  - Deterministic outbound **`AiPayloadRedactor`** masking private keys, JWTs, Bearer tokens, sensitive headers, passwords, API keys, emails, user home paths, and opt-in private RFC1918 IPs — paired with an **Inspect & Redact** local payload preview drawer and replacement counts before sending.
  - **Per-workspace profile routing** (`Chronicles`, `Scout`, `The Scales`, `Log Lab`, `Crash Forensics`) with a **Cloud Privacy Notice** on Crash Forensics when routed to a remote provider.
  - **Automatic transient fallback chain** retrying once on `429`, `5xx`, timeout, or network failure before visible output begins, with transparent notice banners and `FALLBACK` telemetry.
  - Two-tab **`PROFILES`** / **`ROUTING & PRIVACY`** AI Settings modal and live active-profile status in the top-bar `AI SERVICES` button.
- **Unified Cross-Suite Tool-Calling RCA (Phase 3):**
  - New **`UnifiedIncidentWorkbench`** inside The Scales of Ma'at (`Analyze Full Incident Window`) using `FunctionInvokingChatClient` over 6 read-only, bounded, redaction-aware local tools (`get_incident_overview`, `search_events`, `get_event_details`, `query_packets`, `lookup_status_code`, `lookup_ip`).
  - Produces typed, structured RCA reports (severity badge, executive summary, hypotheses with confidence chips, **clickable evidence citation chips** jumping straight to timeline rows or Scout frames, recommended safe actions, and evidence gaps) with a live **Local Read-Only Tool Audit Trail**, Markdown fallback for smaller local models, and one-click **Copy RCA Markdown** / **Append Summary to Note**.
- **Foundation Upgrades (Phase 4):**
  - **Offline `.mmdb` GeoIP / ASN Support (`MaxMind.Db 5.3.0`):** Optional MaxMind GeoLite2 / DB-IP Lite City and ASN database loading with auto-discovery from `%LocalAppData%\Upuaut\GeoIp\`, preserving the embedded CIDR table for private/LAN/loopback addresses.
  - **Persistent SQLite + FTS5 Case Archive (`Microsoft.Data.Sqlite 10.0.16`):** WAL-mode archive at `%LocalAppData%\Upuaut\Data\cases.db` with `cases_fts` full-text search across case titles, channels, Event IDs, providers, messages, and analyst notes, integrated directly into The Scales with **Save to Archive**, **Saved Archive**, search, **LOAD**, and **DELETE**.
  - **Native Minidump Module Version & CodeView `RSDS` PDB Extraction:** Parses `VS_FIXEDFILEINFO` file versions and CodeView `RSDS` PDB paths/signatures (`{Guid:N}{Age:x}`) directly from `MINIDUMP_MODULE`, flags the exact faulting module containing `Exception.Address`, and displays them in Crash Forensics.
- **New AI Analysis Entry Points Across Workspaces:**
  - **Chronicles — AI Cluster Review** (`BuildEventClusterRequest`) inside the *Failure Clusters* tab.
  - **Scout — AI Conversation Review** (`BuildPacketConversationRequest`) inside *Conversations & endpoints* (with paired DNS transactions, TLS/QUIC signals, and bounded TCP stream preview).
  - **Log Lab (Seshat) — AI Document Summary** (`BuildLogDocumentSummaryRequest`) summarizing severity counts, rule-matched headlines, sequence findings, and notable lines.

### Fixed

- **Opaque Startup Splash Screen:** Made `.upuaut-launch-splash` fully opaque (`#090a0d` radial gradient) with high-contrast boot card and solid Imperial Gold `ENTER THE APP` button so the splash screen is cleanly readable instead of bleeding over the live app canvas.
- **Command Palette Broken Routes & Shortcut Alignment:** Fixed `/loglab` → `/log-lab`, `/crashforensics` → `/crash-forensics`, and `/documentation` → `/docs`, and aligned `Ctrl+1..5` shortcut labels with `NavMenu.razor`.
- **Uniform Safe Markdown Rendering:** Added `SafeMarkdownRenderer.RenderInline(...)` so structured RCA cards render inline Markdown (`**bold**`, `` `code` ``, safe links) uniformly without raw punctuation or unsafe HTML.
- **Reasoning-Only Model Fallback in Unified RCA:** Added `TextReasoningContent` fallback when `response.Text` is empty in `UnifiedInvestigatorService`.
- **Strict Secret Scrubbing:** Redacts API keys from any provider exception message, including `InvalidOperationException` and `HttpRequestException`.

### Changed

- Updated `HelpMenu.razor` and `Dashboard.razor` copy to reflect the multi-provider BYOK vault, Unified Tool-Calling RCA, and SQLite FTS5 case archive.
- Advanced version metadata to `0.9.0` across `Directory.Build.props`, `AppMetadata.cs`, `LogReportExporter.cs`, `Upuaut.Setup.exe`, `README.md`, and tests.
- Removed legacy `LocalLlmAssistantService.cs`, `AiResponseParser.cs`, and `AiResponseParsingTests.cs` in favor of the SDK-backed test suites.

### Verification

- `dotnet test Upuaut.sln --no-restore` passed: **198 Passed, 0 Failed, 0 Skipped**.
- `dotnet build Upuaut.sln -c Release --no-restore` succeeded with **0 Errors and 0 compiler warnings** *(3 pre-existing transitive `NU1903` advisories on `Microsoft.Extensions.Validation 10.0.12`)*.

## [0.8.0] - 2026-11-29

### Added

- **Deep TLS Dissection & Cryptographic Fingerprinting:** Full parsing of TLS Record layer and Handshake structures. Extracts Server Name Indication (SNI), Application-Layer Protocol Negotiation (ALPN: `h2`, `http/1.1`), TLS cipher suite codes, JA3 fingerprinting (ClientHello SSLVersion, Ciphers, Extensions, EllipticCurves, EllipticCurvePointFormats hashed with MD5), JA4 TLS client fingerprints (`t13d...`), and X.509 server certificate Subject & Subject Alternative Names (SANs) extraction via `X509CertificateLoader`.
- **QUIC / HTTP/3 Dissection:** RFC 9000 Initial Packet parser with Long Header recognition, Connection ID extraction (Source CID, Destination CID), token length, packet number parsing, and Crypto Frame inspection extracting ClientHello SNI for QUIC handshake flows.
- **DNS Transaction Pairing & Latency Tracking:** Full DNS Query/Response matching across TxID and source/destination endpoints, calculating millisecond transaction round-trip time (RTT), decoding Question Name, Query Type (A, AAAA, CNAME, PTR, TXT, SRV, MX), Response Code (NOERROR, NXDOMAIN, SERVFAIL, REFUSED), and extracted resource record IPs and aliases.
- **Kernel ETW Real-Time Socket Interceptor:** Integrated high-performance real-time kernel telemetry using `Microsoft.Diagnostics.Tracing.TraceEvent`, listening on `KernelTraceEventParser.Keywords.NetworkTCPIP` to capture TCP/UDP connections directly at the OS driver boundary with exact zero-latency PID and process name attribution.
- **Live Top Process Bandwidth Sparklines:** Real-time throughput visualization tracking top active processes by transmission speed (B/s, KB/s, MB/s) with dynamic SVG sparkline velocity curves.
- **Forensic CLI Generators & Filtered PCAP-NG Export:** One-click "Copy as cURL" and "Copy as PowerShell" commands synthesized from reconstructed HTTP/TLS flows. Filtered PCAP-NG export allowing targeted dumping of filtered frames alongside the full capture ring buffer. Instant one-click clipboard copy for JA3, JA4, SNI, Subject, and SANs with Egyptian Obsidian toast confirmation.
- **The Scales of Ma'at Causal Sequence Track & Multi-Vector Confidence:**
  - Interactive chronological incident track (`.causal-sequence-track`) displaying cross-workspace security and stability events (Network anomalies, Event Log warnings, Process failures, Crash dumps) with visual severity markers, source badges, and relative delta timings.
  - Multi-vector confidence engine evaluating exact timestamp delta clustering ($\Delta t < 2\text{s}$, $\Delta t < 10\text{s}$, $\Delta t < 60\text{s}$), Process ID and image path attribution matching, entity and IP/hostname/user correlation, and categorical severity weightings, producing verified confidence scores ($0-100\%$) and tier ratings (*Definitive Correlation*, *High Confidence*, *Probable*, *Low / Speculative*).
  - Contextual cross-workspace pivot actions from correlated incident items directly into Scout, Chronicles, Osiris, or Log Lab.
- **Chronicles Threat-Hunting Presets & Process Execution Lineage:**
  - 6 one-click threat hunting query presets targeting critical MITRE ATT&CK techniques: Process Creation with Command Line auditing (4688), Network Connection Ingress/Egress (5156), Special Privilege Logon / Admin Activity (4672), Security Audit Log Cleared (1102 / Anti-Forensics), Windows Defender Threat Detected (1116), and Service Installation / Persistence (7045).
  - Hierarchical visual process execution lineage tree displaying parent-child relationships, extracting Creator Process ID, Creator Process Name, New Process ID, Target Process Name, and Process Command Line from Security 4688 and Sysmon 1 events.
  - Formatted XML event inspector utilizing `XDocument` indentation with syntax highlight styling and one-click copy.
- **Log Lab (Seshat) Pattern Vault & Forensic Exporters:**
  - Expanded regex profile library to 9 production profiles: Nginx/Apache Combined Access, IIS W3C Extended Log, RFC 5424 Syslog, Windows Filtering Platform Firewall, Suricata/Snort EVE Alert, alongside Generic Logfmt, JSON, Key-Value, and Delimited formats.
  - OpenTelemetry Log Data Model compliant JSON export (`ResourceLogs`, `ScopeLogs`, `LogRecords` with nanosecond timestamps, severity numbers, and trace/span bindings) and newline-delimited JSON (NDJSON) streaming export for SIEM, Elasticsearch, and forensic pipelines.
- **Osiris (Crash Forensics) Root-Cause Intelligence:**
  - Enriched NTSTATUS and HRESULT diagnostic database with actionable remediation guidance for critical crash codes: `0xC0000005` (Access Violation), `0xC00000FD` (Stack Overflow), `0xC0000409` (Security Check Failure / FailFast), `0xE0434352` (CLR Unhandled Exception), `0xC0000374` (Heap Corruption), `0xC000001D` (Illegal Instruction), and `0xC0000008` (Invalid Handle).
  - Target architecture intelligence badging distinguishing process architectures (`x64`, `x86`, `ARM64`) with bitness warning indicators.
- **Golden Obsidian Toast Notification Engine:** Reactive `ToastService` and `ToastHost.razor` delivering non-intrusive floating toasts in Obsidian Gold styling (`𓏛`, `✓`, `!`) with automatic timed fading and manual dismiss.
- **Persistent Command Palette History:** Enhanced `CommandPalette.razor` with persistent recent command execution history backed by browser `localStorage`, enabling rapid re-execution of recent searches and actions.
- **Automated Regression Suite:** 49 new automated unit tests added across protocol dissectors (`DnsDissectorTests`, `TlsDissectorTests`, `QuicDissectorTests`), `ToastServiceTests`, `ScalesOfMaatConfidenceTests`, `PacketConversationDnsTests`, `LogLabVaultAndExportTests`, and `OsirisExceptionIntelligenceTests`, expanding test coverage to 179 passing tests.

### Changed

- Updated version metadata to `0.8.0` across `Directory.Build.props`, `AppMetadata.cs`, `LogReportExporter.cs`, and `Upuaut.Setup.exe`.
- Hardened `WindowsStatusLookup` and exception intelligence to provide comprehensive plain-language debugging hints and remediation strategies.
- Refined Scout packet inspection tape with dedicated tabs for TLS/QUIC security handshakes and DNS transaction insights.

### Verification

- `dotnet build Upuaut.sln -c Release` completed with 0 warnings and 0 errors.
- Automated suite passed: 179 tests across all projects with 0 failures and 0 skipped.

## [0.7.0] - 2026-11-20

### Added

- **The Scales of Ma'at (`Upuaut.Weigher`) Correlation Engine:** `IWeigherEngine` and `WeigherEngine` provide domain-layer cross-source correlation, sliding-window candidate ranking, sanitized CSV export (with Excel formula injection defense), and stripped-payload JSON incident case serialization, decoupling investigation logic from presentation.
- **Dual-Stack IPv6 Socket Attribution:** Windows IP Helper P/Invoke table queries now support `AF_INET6 = 23`, `MIB_TCP6ROW_OWNER_PID`, and `MIB_UDP6ROW_OWNER_PID`, enabling real-time process ID and image name attribution for IPv6 traffic across both raw sockets and Ethernet link-layer captures.
- **Classic Libpcap & PCAPNG Simple Packet Blocks:** `PcapNgFile` auto-detects and parses classic Libpcap captures (`0xA1B2C3D4` and `0xA1B23C4D`) in microsecond and nanosecond formats, as well as PCAPNG Simple Packet Blocks (type 3).
- **Authoritative Windows Status Code Lookup:** Introduced `WindowsStatusLookup` with 60+ authoritative NTSTATUS, HRESULT, Win32 error, and BugCheck definitions. Integrated into `CrashArtifactAnalyzer`, `LogExplanationEngine`, and `CrashReporter` for instant plain-language error explanations.
- **Native Kernel-Level XPath Multi-Provider Queries:** `WindowsEventLogService` compiles multiple provider selections directly into kernel-level XPath subscription queries (`*[System[(Provider[@Name='A'] or Provider[@Name='B'])]]`), dramatically reducing CPU and memory overhead when querying high-volume event channels.
- **High-Density Virtualization Across All Data Workspaces:** Blazor `<Virtualize>` controls now drive high-throughput data tables across the Scout wire tape (retaining up to 2,500 frames), Chronicles event log stream, Log Lab parsed entry list, and The Scales correlation timeline, maintaining smooth 60fps scrolling with zero DOM freezing.
- **The Celestial Pantheon & Sacred Lore Portal Expansion:** Added Osiris (Asar) (*Lord of the Fallen Vessel → Crash Forensics & Minidump Vault*) and updated Seshat (*Mistress of Builders → Log Lab & Custom Parser Workbench*) across the Pantheon portal and the global account menu.
- **Startup Gateway Splash Bypass:** Added a persistent "Don't show this gateway on startup" toggle to the introductory splash screen, backed by localStorage persistence.
- **Automated Regression Suite:** 25 new automated unit tests added across `WeigherEngine`, `WindowsEventLogService`, `IpHelper` IPv6 attribution, `WindowsStatusLookup`, and `AppUrlLauncher`, expanding test coverage to 130 passing tests.

### Security & Hardening

- **WebView2 Canvas Sandboxing:** Hooked `NavigationStarting` and `NewWindowRequested` lifecycle events on the core webview to prevent unmanaged navigation away from the local app canvas and route all external web links to the system browser.
- **Strict URL Scheme Validation:** Created `AppUrlLauncher` to enforce strict `http`/`https` scheme allowlisting before invoking `Process.Start`, mitigating arbitrary process execution risks across all UI links.
- **Cryptographic Auto-Updater Verification:** `GitHubUpdateService` verifies PE header structures (`MZ` magic, `PE\0\0` signature), bounds installer payloads to a 500MB safety ceiling, and compares SHA-256 hashes against published checksum files before execution.
- **Thread-Safe Atomic `IpHelper` Table Snapshots:** Refactored endpoint cache with atomic volatile replacement (`Volatile.Write`), lock-free reads during scans, buffer reallocation loops for `ERROR_INSUFFICIENT_BUFFER` (122), and a bounded sliding-expiration cache for recycled Windows PIDs.

### Fixed

- **Eliminated Sync-Over-Async Thread Deadlocks:** Replaced blocking `.GetAwaiter().GetResult()` calls in `RawSocketCaptureEngine`, `EthernetCaptureEngine`, and `WindowsEventLogService` with `IAsyncDisposable` and non-blocking background teardown.
- **IPv6 Process Attribution Connected in Dissectors:** Fixed an issue where `PacketParser.ParseIPv6Packet` did not invoke `IpHelper.ResolveProcess`, restoring full process attribution to IPv6 packets.
- **Graceful Service Teardown on Window Close:** Attached safe `IDisposable` disposal for `blazorWebView.Services` on `MainWindow.Closed` to prevent background timer and capture thread leaks.
- **Synchronized Editor Resiliency:** Hardened Log Lab's raw `<textarea>` and syntax `<pre>` layers with `input` and `resize` event listeners, preventing caret and highlight desynchronization across zoom levels.
- **TCP Stream Reassembler Direction Strings:** Fixed an edge case where directions with no payload bytes displayed incomplete endpoint headers (`→ :`).

### Changed

- Reordered `NavMenu.razor` items to match keyboard shortcuts: Chronicles (`Ctrl+1`), Scout (`Ctrl+2`), The Scales (`Ctrl+3`), Log Lab (`Ctrl+4`), Crash Forensics (`Ctrl+5`).
- Relocated `LocalLlmAssistantService` from `Upuaut.UI` to `Upuaut.Core/AI/`, decoupling AI capabilities from the presentation assembly.
- Updated documentation and dashboard quick-actions to feature all 5 core analysis workspaces.
- Advanced solution, installer, and workflow version metadata to `0.7.0`.

### Verification

- `dotnet build Upuaut.sln` completed with 0 warnings and 0 errors.
- Automated suite passed: 130 tests across all 8 projects with 0 failures and 0 skipped.

## [0.6.2] - 2026-10-31

### Fixed

- **AI reviews no longer fail with "no readable assistant text":** a shared `AiResponseParser` replaces the two provider-specific readers and accepts every response shape the app can meet — `choices[].message.content` as a string or as an array of content parts, reasoning-only answers (`reasoning_content`, `reasoning`, `thinking`), Gemini `candidates[].content.parts[].text`, legacy `choices[].text`, OpenAI Responses `output[].content[].text`, local and Ollama-style `message.content` and `response`, gateway envelopes under `data`/`result`/`payload`, and Server-Sent Events or JSON Lines chunks streamed even though `stream` was disabled. The Windows Event Log review that reported this failure now reads its answer instead of discarding it.
- **Empty parts and whitespace-only answers are skipped** instead of being treated as the answer, and Gemini `thought` parts are kept as a fallback rather than competing with the model's final text. BOMs, zero-width characters, CRLF noise, and runs of blank lines are normalized before display, and a whole-response Markdown fence is unwrapped while inner code fences survive.
- **Failures now say what to fix:** a 200 response that truly contains no text reports the provider's `finish_reason`, output-token truncation, safety blocks, refusals, tool-call-only answers, unparsable JSON, or an empty body, and an HTML landing page is called out as a wrong endpoint. Provider error objects returned with a 200 status are surfaced as request failures. The panel prefix changed from "AI provider returned an unreadable response" to "AI review could not be displayed".
- **Larger output ceiling:** chat and Gemini requests now ask for 3,000 output tokens instead of 2,200 and 2,500, so a reasoning-capable model can finish its reasoning and still write the review.

### Added

- **Every prompt asks for Markdown:** `AiPromptEngine.EnsureMarkdownResponse` appends the shared Markdown instruction to any request whose system instruction does not already name Markdown, and both `Finalize` and `EnforceBudget` apply it. Requests from any workspace — or from a future caller that builds its own request — reach the parser with the same formatting contract.
- **Parser test coverage:** 18 response-parsing tests cover chat completions, content parts, reasoning-only answers, legacy text completions, OpenAI Responses output, gateway envelopes, local servers, Ollama, Gemini candidates and blocks, Server-Sent Events, plain Markdown, HTML rejection, fence unwrapping, provider errors, empty and malformed bodies, tool calls, and display clipping. Two prompt-engine tests prove the Markdown instruction is added once and never rewrites existing wording.

### Changed

- The response parser bounds its work before display: 2,000,000 response characters are inspected and 200,000 assistant characters are shown, with an explicit truncation marker.
- `docs/LOG-KNOWLEDGE-BASE.md` now states that every AI prompt requests a Markdown answer and that responses are read through the tolerant parser.
- Advance app, setup, and workflow fallback metadata to `0.6.2`.

### Verification

- `dotnet build Upuaut.sln` completed with 0 warnings and 0 errors.
- Automated suite passed: 105 tests, including the 18 new response-parsing tests and the Markdown prompt-contract tests.

## [0.6.1] - 2026-10-31

### Fixed

- **AI review now appears in every analysis workspace:** Chronicles, Scout, Weigher, Crash Forensics, and Log Lab all render the same AI review panel. Previously the panel was only drawn inside a selected-unit block — and in Log Lab only when a scenario rule matched — so entries without a rule match, an empty packet grid, or a workspace with no selection showed no AI button at all.
- **The panel stays visible before a selection:** each workspace shows the panel with a disabled review button and a short instruction, instead of hiding AI entirely until something is selected.
- **Missing credentials are explained in place:** when no API key is saved, the panel lists the three setup steps, states that the key is DPAPI-protected and manual-only, and opens the shared AI Services modal. The same shared profile strip on every workspace and on the Overview page reports provider/model readiness.

### Added

- **Chronicles AI review:** the Windows Event Log viewer gained a manual **AI EVENT REVIEW** panel that submits one selected event (channel, provider, event ID, level, decoded status code, EventData fields, matched rule evidence, and message) through the existing Chronicles prompt builder.
- **One shared AI review surface:** new `AiReviewPanel` and `AiProfileBanner` components own credential state, busy/result/error rendering, prompt-budget display, and the Configure AI Services entry point, replacing five hand-written copies. Workspaces now only supply a bounded request builder, so guardrails and error handling cannot drift between tabs.
- **Test coverage for the Windows-event and correlation builders:** oversized EventData/evidence and message bodies stay under the 12,000-character ceiling, and the correlation request continues to label time proximity as a lead rather than causation.

### Changed

- Log Lab's AI panel moved out of the scenario-finding card to the Field Inspector, so any parsed entry can be reviewed.
- Help → AI Services and `docs/LOG-KNOWLEDGE-BASE.md` now describe the shared panel, the in-panel setup guidance, and the five supported analysis workspaces.
- Advance app, setup, and workflow fallback metadata to `0.6.1`.

### Verification

- `dotnet build Upuaut.sln` completed with 0 warnings and 0 errors.
- Automated suite passed: 85 tests, including two new prompt-budget builder tests and three headless render tests proving the AI panel and its setup guidance appear with and without a configured key.

## [0.6.0] - 2026-10-31

### Added

- **Guarded AI review in every workspace:** Scout, Weigher, Log Lab, and Crash Forensics each gained a manual, button-triggered AI review panel. Each panel submits exactly one unit — a single selected frame, one correlated event with its nearest log entry and nearest frame, one parsed log entry, or one crash artifact — and never the surrounding buffer, sibling rows, notes, or dump contents.
- **Visible prompt budget:** every AI request is assembled by a shared prompt engine with a hard character ceiling, and the panel reports the characters submitted against that ceiling plus a tooltip listing each guardrail that compacted the unit. Requests built outside the engine are still re-bounded before transmission.
- **Ten additional curated log patterns:** Redis background-save and memory-limit rejections, SQLite `SQLITE_BUSY`, InnoDB lock-wait timeout, Go `context deadline exceeded`, RabbitMQ `ACCESS_REFUSED`, .NET access-denied and file-sharing violations, WHEA hardware errors, and Windows Application Error `1000` faulting modules. The shipped dataset now holds 51 patterns, and a fixture-backed test asserts every one of the new IDs still matches a representative synthetic line.

### Changed

- **Packet inspection keeps malformed traffic visible:** Scout no longer drops frames that carry truncated captures or impossible header lengths. A capture shorter than the declared IPv4/IPv6 length is clamped and marked `[Truncated]` with the captured/declared byte counts; a TCP data offset below the 20-byte minimum or a UDP length below 8 bytes is marked `[INVALID TCP HEADER LENGTH]` / `[INVALID UDP LENGTH]` and dissected with the minimum/clamped header; an IPv4 total length below its own header is marked `[INVALID IP LENGTH]`; and a truncated or overly deep IPv6 extension chain is marked `[MALFORMED EXTENSION CHAIN]` instead of being discarded. Flagged frames still reach the grid, the interpretation panel, and exports.
- **Captured bytes are treated as untrusted text:** DNS question names are parsed with strict bounds, a 63-byte label ceiling, a 253-byte name ceiling, and a hostname charset allow-list, so compression pointers, oversized labels, and control characters now suppress the name instead of leaking into summaries. Packet interpretation passes decoded HTTP/DNS text through a printable filter that masks control characters and caps length, keeps only credential-free HTTP headers (Host, Server, Content-Type, Content-Length — Authorization, Proxy-Authorization, Cookie, and Set-Cookie are dropped), and strips query strings and fragments from request targets before they become evidence, summaries, or export rows.
- **Log import degrades instead of aborting on pathological lines:** all structured-format regular expressions now run behind timeout-tolerant helpers, so a single adversarial line falls back to plain-text handling rather than failing the whole import; oversized field values and messages are truncated with a marker instead of building unbounded strings.
- **AI prompt compaction notes** now compare compacted length instead of object identity, so a reported compaction always reflects a real reduction.
- **AI requests share one bounded schema:** provider calls now carry a structured request (domain, system instruction, bounded user prompt) instead of a pre-formatted string, so DeepSeek/OpenAI-compatible chat payloads and Gemini `system_instruction` payloads receive identical guardrails and slightly larger output ceilings.
- Advance app, setup, and workflow fallback metadata to `0.6.0`.

### Verification

- `dotnet build Upuaut.sln` completed with 0 warnings and 0 errors.
- Automated suite passed: 80 tests, including malformed-packet flagging, DNS label rejection, HTTP evidence sanitisation, and oversized log field truncation.

## [0.5.2] - 2026-10-31

### Added

- **Shared AI Services settings:** replace the header's .NET badge with a prominent AI settings button and add Help → Configure AI Settings. Provider, model, endpoint, and the DPAPI-protected API key are shared through a provider-neutral configuration service so future AI features can reuse one local profile.

### Changed

- Move AI provider setup out of Log Lab into the shared settings modal; Log Lab refreshes its AI availability when settings change and keeps requests manual-only.
- Ask providers for concise Markdown and render AI responses using the same bounded, safe Markdown renderer used for release notes, with formatted headings, lists, tables, and code blocks.
- Release notes continue to render as Markdown; unsafe HTML and external images are suppressed and links are restricted to safe schemes.
- Advance app, setup, and workflow fallback metadata to `0.5.2`.

### Verification

- Windows Release builds completed with 0 warnings and 0 errors for the desktop app and setup project.
- Self-contained Windows x64 publishes completed for the app and single-file installer; required release media is present.
- Automated suite passed: 57 tests, including Markdown rendering and unsafe-content suppression.

## [0.5.1] - 2026-10-31

### Fixed

- **Modal visibility and interaction:** Help, About, Documentation, and update dialogs now render in a viewport-safe overlay with guaranteed top clearance and internal scrolling on shorter screens. Removed the header backdrop filter that caused nested fixed dialogs to position relative to the header and clip behind it.
- **Hotfix metadata:** advance app, installer, and workflow fallback versions to `0.5.1`.

### Verification

- Windows Release builds completed with 0 warnings and 0 errors for the desktop app and setup project.
- Self-contained Windows x64 publishes completed for the app and single-file installer; required release media is present.
- Automated suite passed: 55 tests.

## [0.5.0] - 2026-10-31

### Added

- **Crash Forensics workspace:** inspect Windows user-mode minidumps and `.wer` crash reports locally. Extract bounded system, exception, module, thread, and available managed-runtime evidence; explain common Windows exception codes with cautious next checks; identify kernel dumps and hand off deep kernel analysis to WinDbg.
- **Log Lab crash handoff:** open a crash-specific finding in Crash Forensics with the selected log entry carried as context. WER report interpretation reuses Log Lab's parser and the shipped, source-attributed knowledge dataset.
- **Expanded offline Log Lab knowledge:** ship additional Python, Node.js, database, cloud, API, container, Kubernetes, .NET, Windows service/storage, and Java signatures, with deterministic matching, source links, evidence labels, and investigative recommendations.
- **Crash Forensics verification fixture:** add a synthetic WER report and representative signature set for repeatable parser/knowledge coverage.

### Changed

- Add searchable Crash Forensics usage documentation and connect Anpu's Pantheon card to the workspace.
- Advance app, setup, and workflow fallback version metadata to `0.5.0`.
- GitHub release messages now contain only the matching version section from `CHANGELOG.md`.

### Verification

- Windows Release builds completed with 0 warnings and 0 errors for the desktop app and setup project.
- Self-contained Windows x64 publishes completed for the app and single-file installer.
- Automated suite passed: 55 tests, including minidump bounds, WER knowledge reuse, and runtime Log Lab knowledge matching.

## [0.4.0] - 2026-10-30

### Added

- **The Scales cross-source investigations:** combine System/Application events, up to ten imported Log Lab sources, and Scout's current packet buffer in one time-windowed evidence timeline. Imported entries retain source file, line, parsed fields, severity, and message. Timestamped entries can be aligned; untimestamped entries remain available in Log Lab with a clear explanation.
- **Evidence links in The Scales:** show neighboring log entries and nearby frames; rank packet candidates using matching process IDs, endpoint addresses, DNS names, and process names when available. These are explicit match clues and temporal leads, not cause or confidence scores. Named case JSON preserves source evidence and notes; CSV exports the visible links.
- **Broader event review:** optionally include informational and verbose Windows events, and save that choice with the case.
- **Scout interface improvements:** list each active IPv4 address on multi-address adapters, show richer Npcap device descriptions, refresh the adapter list without losing the current selection, and prevent capture from silently falling back to another adapter.
- **Log import tolerance and bounds:** accept predominantly text files with up to 25% unreadable/control/replacement characters while retaining a separate 62% text-like threshold to reject binary-like data. Imports stay capped at 32 MiB, 200,000 structured source lines/entries, 512 fields per entry, and 16 KiB per field value; the original full source remains available when structured processing is line-capped.
- **Installer canvas playback:** bundle the 5.97-second setup loop with local and release builds, keep the poster until playback advances, and report/retry stalled playback.
- Diverse parser fixtures covering INI, logfmt, mixed syslog, access logs, Windows Event XML, crash traces, irregular delimiters, unknown extensions, readable save data, and solution files.

### Changed

- The navigation, Pantheon, documentation, case controls, and investigation language use the established **The Scales** / Ma'at theme instead of the Triage Preview label.
- Standard release metadata advances to `0.4.0`; release tags and setup archives use `v0.4.0` nomenclature.

### Verification

- Windows x64 UI release build completed with no warnings or errors.
- Automated suite passed: 50 tests.

## [0.3.0] - 2026-10-30

### Added

- **Log Lab Phase 1 preview:** new log import and investigation workspace with format detection for plain text, JSON, JSON Lines, XML, and CSV; normalized entry fields and source-line provenance; severity filtering and search; raw-source inspection; and non-destructive JSON/XML pretty formatting. Imports are bounded to 32 MiB and 200,000 entries.
- **Log Lab Phase 2 scenario analysis:** deterministic classification for crash, setup, update, authentication, security, network, storage, service, performance, maintenance, success, and general operational signals. Entry analysis includes readable headlines, searchable tags, matched evidence, suggested investigative checks, and rule-match strength that is explicitly separate from root-cause confidence. Added category summaries and scenario filtering.
- **Log Lab Phase 3 investigation tools:** source-order sequence review for repeated error signatures, nearby warning→error transitions, and error→success signals; saveable Markdown and JSON reports with summaries and bounded notable-entry details; and user-authored JSON regex parser profiles stored per Windows account. Profile pattern length, per-match timeout, total processing time, field count, and profile count are bounded. Applying a profile creates a derived entry view while preserving the original source.
- **Log Lab Phase 4 workflows:** built-in parser profiles for .NET console, Apache error, Nginx 4xx/5xx access, and RFC 3164 syslog logs; side-by-side comparison of linked sequence entries; and report-section controls for summaries, categories, sequences, notable entries, parser notes, and recommendations.
- **Log Lab Phase 5 timeline and saved filters:** UTC timeline buckets with warning/error volume and click-to-filter navigation; combined component and local-time range filters; up to 50 reusable filter presets per Windows account; configurable sequence windows and same-component pivots; and optional timeline trend sections in Markdown/JSON reports.
- **Log Lab raw-source recovery:** unknown and malformed structured formats fall back to source-preserving text entries; binary-like and empty inputs can be inspected in the raw editor, and parser or analysis failures are recorded in application diagnostics.
- **Release nomenclature:** standardize release tags as `vMAJOR.MINOR.PATCH`, with matching version metadata in the app, setup UI, registry entry, archive name, and release title.
- **In-app updates:** check the latest stable GitHub release on startup or from Help → Check for Updates; review release notes, confirm download and installation, then launch the familiar themed setup experience.
- **Installer loop packaging:** require and include the complete six-second installer canvas video in every release setup archive.

## [0.2.0] - 2026-10-30

This release expands Upuaut from the initial event-log and packet-inspection workspaces into a more complete investigation workflow. The Scales workspace is an early correlation preview; it reports temporal proximity and does not infer causation.

### Added

- **Evidence-grounded explanations:** Chronicles classifies events into readable categories, creates scenario headlines and searchable tags, surfaces the fields used as evidence, and gives event-specific investigation guidance. Rule-match strength is explicitly distinct from root-cause probability.
- **Richer Windows event extraction:** Nested `EventData` and `UserData` XML fields are retained, common provider field names receive normalized aliases, and positional event properties are kept when XML names are absent.
- **Richer packet dissection:** Ethernet mode decodes IPv4, IPv6, VLAN, ARP, TCP, UDP, ICMP, and ICMPv6 fields. Packet interpretations include categories, tags, evidence, and suggested checks; DNS questions and bounded A/AAAA/CNAME answers, selected HTTP metadata, and TLS ClientHello SNI are decoded when the fields are present in a captured segment.
- **Wireshark-inspired Scout workflows:** User-space capture and display filters, saved display filters, packet details and bytes, endpoint conversations, TCP Follow with sequence-gap markers, PCAPNG import/export, and capture health counters.
- **Chronicles investigation tools:** Structured event/provider/time queries, reusable presets, failure clusters, previous-period comparisons, investigation cases, and JSON/CSV report export.
- **Scales correlation preview:** Review recent System/Application warnings and errors alongside buffered Scout packets, filter matched and unmatched events, inspect evidence handoffs, add case notes, and save JSON/CSV output.
- **Shared investigation context:** Chronicles, Scout, and Scales share the selected time range and evidence handoff; `Ctrl+1`, `Ctrl+2`, and `Ctrl+3` navigate among them.
- **Consistent build version display:** The app, documentation, crash reports, installer, and installed-app registry entry use the build's version metadata.

### Changed

- Updated searchable help and documentation to match the current capture modes, protocol decoders, evidence model, and triage-preview limits.
- Improved error feedback for Chronicles queries and live capture controls so expected access or file errors are shown in the workspace.
- Removed the unsafe fixed `chkdsk C:` recommendation for storage events where the affected volume is not known.
- The release workflow validates semantic tag versions and packages a self-contained Windows x64 setup bundle when a `v*` tag is pushed.

### Known limitations

- Upuaut is a Windows x64 desktop app and requires the Microsoft WebView2 Runtime. Native IPv4 raw-socket capture requires elevation; Ethernet capture requires Npcap.
- Native raw-socket mode captures IPv4. Ethernet mode dissects IPv4 and IPv6, but protocol decoding is bounded to fields present in each captured frame. Split DNS, HTTP, or TLS handshakes are not reassembled by the protocol decoders.
- TLS application payloads remain encrypted. HTTP is cleartext; packet bytes may contain sensitive data even when the interpretation summary omits credential headers and URL query strings.
- Process attribution is best effort and depends on matching a packet to a current local TCP/UDP socket.
- Scales correlates by a ±2.5-second time window. Its score is time proximity only, not causal confidence or anomaly probability.
- PCAPNG import is capped at 250,000 frames per load; the live Scout buffer retains up to 15,000 frames.

## [0.1.0] - 2026-10-30

First public Windows release.

### Added

- Windows Event Log review with channel, time, severity, provider, and text filters; live channel streaming; offline `.evtx` loading; event explanations, clustering, and export.
- The Scout packet capture screen with native IPv4 raw socket capture, optional Ethernet capture through Npcap, packet parsing, process attribution, filtering, and frame inspection.
- An animated Egyptian-inspired launch splash and optional video canvas, with a persistent Canvas Motion switch for slower PCs.
- A themed per-user Windows installer and shared uninstaller. The installer uses the complete six-second background loop, and the uninstaller is available from Windows' installed-apps entry, the Start Menu, or `Uninstall.exe` directly.
- A GitHub Actions release workflow that builds a self-contained Windows x64 package for `v*` tag pushes.
- Application diagnostics, crash reporting, searchable Help → Documentation and Help → About dialogs, and Pantheon pages.
- An accessible Scales / Triage route with a clear, themed work-in-progress status screen.

### Changed

- Hardened capture start/stop cleanup, packet-header validation, endpoint-based process attribution, bounded-buffer clearing, and rolling packet-rate telemetry.
- Added both native IPv4 and Ethernet capture modes. Ethernet mode reports link-layer details and requires Npcap; native raw socket capture requires elevation.
- Scout supports both native IPv4 and Npcap Ethernet capture. Process attribution is best-effort based on matching current local TCP/UDP sockets.
- The Scales / Triage page is accessible but remains a work in progress; correlation and anomaly scoring are not active.

### Known limitations at v0.1.0

- Ethernet mode parses IPv4 and ARP frames; IPv6 dissection and packet export are not included in this release.
- Windows event log access and packet capture visibility depend on account permissions and the selected capture mode.
- The app is a Windows x64 desktop application and requires the Microsoft WebView2 Runtime.
