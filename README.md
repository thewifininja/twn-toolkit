# TWN Toolkit

[![CI](https://github.com/thewifininja/twn-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/thewifininja/twn-toolkit/actions/workflows/ci.yml)

<img src="twn_toolkit/static/brand/twn-toolkit-wordmark.svg" alt="TWN Toolkit terminal wordmark" width="760">

A local-first web toolkit for network diagnostics, repeatable Fortinet
administration, contained file transfer, and event-driven automation.

The toolkit runs on an operator workstation or trusted internal server. It
combines interactive troubleshooting tools with reusable profiles, scheduled
conditions, response pipelines, retained output, access control, and an
operational dashboard—without requiring a separate database server or cloud
service.

Current release: **v0.28.0**

This release focuses on safer migration, continuity for diagnostic
runs and terminal sessions, and a more readable workspace. Start an investigation
from Dashboard, find a tool from the recording journal, and return directly to
the exact result. Python 3.11+ is now required; existing format-1 installations
must use the independently verified [runtime migration tool](docs/python-upgrade.md)
and preserve the original runtime until acceptance.

v0.27.0 improves [Bulk SSH library editing and run assembly](docs/bulk-ssh-workflow.md)
with copies from current edits, retained action drafts and run order, and quoted
multiline command input without the previous command-count limit.
[Remote Terminal library editing](docs/library-report-pages.md) now keeps selections
across searches/pages, adds broader opt-in bulk edits and direct row actions, and
fixes clipped bottom rows in expanded lists. Security updates pin urllib3 2.8.0
and Werkzeug 3.1.9; no new database migration is required. Save page-local drafts before upgrading and reload afterward.

v0.26.2 adds **Export CSV** to completed DNS runs: download all comparison
results or per-resolver load-test statistics from the saved snapshot.

v0.26.1 fixes case reports containing DNS load tests: upgrade and reopen the
existing report; no test rerun is needed. It adds Fabric-aware FortiGate workflows,
read-only DHCP inventory and an [experimental Switch Loop Inspector](docs/fortigate-loop-inspector.md).

v0.26.0 introduced [Mainframe Synced Objects](docs/mainframe-synced-objects.md):
share supported saved lists, appliance profiles, Bulk SSH libraries and eligible
Remote Terminal folders, hosts and credentials bidirectionally across your fleet.
Objects remain local until shared; offline Agents catch up when they reconnect.
A tabbed Mainframe workspace provides shared-object inventory, synchronization
status, conflict review and compact Agent capability previews.

[Remote Terminal streaming](docs/terminal-streaming.md) carries keystrokes and
output directly, locally or through an outbound Agent relay. Hidden viewers detach
and recover retained output on return without increasing ordinary Agent idle polling.
Shared Save controls and compact MSO switches follow the application's themes.

Use the built-in updater on Mainframe and Agents, then reload open browser pages.
The v0.28.0 format-2 bundle requires a v0.27.0 source installation or newer.
The standalone migration tool automatically plans and executes the supported
intermediate upgrades for v0.11.0 and newer; older installations need one
conventional step first. See the [migration guide](docs/python-upgrade.md).
[Release scope and validation](docs/release-0.28.0-checklist.md).

**Known dependency advisory:** Pillow 13.0.0 remains affected by the low-severity
CVE-2026-137940 ImageMath denial-of-service issue. Toolkit does not expose the
affected operation. See [the reviewed exception](docs/security-advisories.md#pillow--cve-2026-137940)
and planned patch; this release does not fix the upstream vulnerability.

> [!CAUTION]
> This software can send packets, test credentials, change managed devices,
> expose local file-transfer listeners, and run commands on remote systems. Use
> it only on infrastructure you are authorized to operate. It is not designed
> for direct exposure to the public internet.

## Navigation at a glance

- **Dashboard** — quick launch, workspace status, recent activity, and metrics
- **Fortinet Tools**
  - FortiGate, FortiAP, and FortiSwitch workflows
  - FortiAuthenticator workflows
- **Network Tools**
  - Addressing & Reachability
  - Services & Protocols
  - Traffic & Interfaces
- **Investigations** — durable troubleshooting journals, evidence, and reports
- **Local Tools** — Datastore and managed File Transfers
- **Automation** — reusable Conditions, Actions, and Automations
- **Administration** — Settings, access, backups, operational limits, and
  System Diagnostics
- **Help** — searchable operator guidance and release notes

The sidebar expands these categories in place rather than opening a separate
navigation page. One category and one nested Network Tools group stay open at a
time, the active destination opens automatically, and Favorites remembers its
collapsed or expanded state without flashing during page loads. Focus layout
temporarily widens the navigation as a real tile so it never covers the tool
workspace.

Tabbed workspaces use one tabs-first, full-width responsive layout across
desktop and mobile views. Saved configurations share a consistent manager or
expandable library, and supported profiles, credentials, automation definitions,
complete automations, schedule rules, and action stages can be duplicated before
they are adapted for another site or workflow.

Each operator can save an appearance profile from the top bar. Semantic palettes
(Tokyo Night, Osaka Jade, Catppuccin, Gruvbox, Flexoki Light, and Toolkit Classic), compact
or comfortable density, tiled or focus workspace layouts, and four text scales
all use the same tiled component system and bundled JetBrains Mono typography.

## What it includes

### Dashboard

The landing page is an operator workspace organized around three questions:
what can I run, what needs attention, and what happened recently. It provides:

- dashboard search plus quick launch cards drawn in personal Favorites order or
  from common diagnostics;
- at-a-glance live-monitoring, automation, and activity status;
- recent activity and a four-metric snapshot for the selected time range;
- an expandable full metrics view with administrator-managed widget visibility
  and drag-and-drop ordering; and
- an optional team activity view when more than one operator contributes.

Dashboard layout can be included in configuration backups. Activity history and
counters are intentionally excluded.

### Fortinet Tools

#### FortiGate, FortiAP, and FortiSwitch

- Save and test multiple FortiGate profiles with API tokens, VDOM defaults,
  TLS policy, and bounded timeouts.
- Export managed AP, FortiSwitch, wireless-client, and switch-client inventory.
- Rename managed APs and FortiSwitches interactively or from CSV, with dry-run
  previews, explicit apply confirmation, partial-result summaries, and read-back
  verification.
- Reorder managed FortiSwitches by drag-and-drop or alphabetically, with an
  in-page preview, explicit confirmation, supervised execution and retained
  progress for interrupted changes. See [switch-order operation policy](docs/switch-order-previews.md).
- Find a normalized client MAC in local wireless association logs, combine log
  and live state, and collapse repeated visits into a clean AP history.

Explore [DHCP inventory](docs/fortigate-dhcp.md) for read-only pool, reservation,
and lease discovery on a single FortiGate or its Security Fabric.

[Fabric-aware FortiGate exports](docs/fortigate-fabric-exports.md) provide explicit
gate selection, grouped previews and source-labelled CSV. [Fabric actions and
wireless history](docs/fortigate-fabric-actions.md) use one selected gate per
rename, switch-order or history run, retaining reviewed previews and verification.

The experimental [Switch loop inspector](docs/fortigate-loop-inspector.md) combines
read-only Fabric topology with optional SSH protection-state diagnostics for the
connected gate, explicitly identifying missing data.

See [FortiGate API connection and result policy](docs/fortigate-http.md) for
connection reuse, response limits, and history-search budgets.

#### FortiAuthenticator

- Save and test multiple FortiAuthenticator profiles.
- Export paginated MAC-device and group-membership data with scoped connection
  reuse and [documented collection limits](docs/fortiauthenticator.md).
- Preview and remove group memberships or delete MAC devices with overlap and
  impact warnings.

### Network Tools

The sidebar and Network Tools page use the same functional organization.

#### Addressing & Reachability

- **What’s My IP?** — show the client address used to reach the toolkit, the
  toolkit server’s public address, and the browser client’s public address.
- **Subnet Excluder** — subtract IPv4 or IPv6 CIDRs from one or more parent
  networks.
- **DNS Tester** — compare record values and response times across multiple
  resolvers, or run an authorization-gated, bounded load test with per-resolver
  throughput, success rate, and latency percentiles.
- **NTP Tester** — inspect offset, delay, jitter, stratum, reference identity,
  and synchronization health.
- **Path MTU Tester** — find the largest unfragmented IPv4 or IPv6 ICMP packet
  that reaches a target.
- **Traceroute** — run UDP or ICMP traces for multiple destinations with live
  graphical hops and text output.

- **Ping** — graph reachability, latency, and loss for a validated
  target snapshot; update targets without discarding unchanged history.
  Starting a run collapses setup into a compact run bar while the unchanged
  form remains available through **Edit settings**. Persistent runs continue
  through normal toolkit navigation, remain available in the collapsed-by-default
  Live tools footer dock, and restore with retained history from the session card.
  A working optional `fping` system command enables batched high-capacity rounds
  and raises the target limit from 100 to 250. Without it, the standard system
  `ping` compatibility engine remains available. Ping exposes separate
  round-interval and per-target probe-timeout controls; accelerated mode accepts
  sub-second timeouts for dense groups of known-local targets. Results can use
  small, medium, or large graphs, or a compact health grid with configurable
  loss, latency, and jitter thresholds. Grid targets expose a recent-history
  graph on hover, focus, or tap, and the complete results workspace can be
  opened in a separate resizable window.
#### Services & Protocols

- **Bulk SSH** — save a spreadsheet-style host matrix with fixed Name and Host
  columns plus reusable per-host variables. Each matrix owns a compatible CLI
  action library; the Run tab builds an explicit ordered runbook from only the
  actions needed for that execution. Matrix controls sit beside the selector.
  **Save a copy** uses the current editor contents and a new name; matrix copies
  start local and can include saved CLI actions. **Save & add to run** saves an
  action and adds it to the current run without executing it. Action drafts stay
  in memory when switching between editors; saving retains the chosen run order.
  See the [library and run workflow](docs/bulk-ssh-workflow.md).
  Raw Matrix mode supports CSV-style pasting,
  and the compact importer accepts friendly host lists and inclusive IPv4/IPv6
  ranges. Fleet runs support up to 5,000 targets in batches of 50 with at most
  10 simultaneous SSH connections and a bounded aggregate output budget.
  Runs and verified host-key retries are background jobs: leave and return to
  retained progress, paged host results, and whole-run or per-host downloads.
  Give a run a friendly name and reopen it from the collapsed Recent runs panel
  near the heading. Host rows start collapsed, with green success, red failure
  and amber active/unconfirmed badges; progress and cancellation stay visible.
  Cancellation stops remaining work; completed hosts remain retained, interrupted
  commands have an unknown outcome, and unsent hosts are shown as not started.
  Verify device state before resubmitting uncertain commands; jobs never replay
  automatically. A signed preview admits one run, so retrying a lost admission
  response returns the same job; refresh the preview for an intentional new run.
  Credentials use encrypted temporary job storage and are removed after the
  worker stops. Local access is rechecked before each host; delegated Agent runs
  use the authority accepted by the Mainframe at admission. Jobs obey the shared
  diagnostic deadline and retention settings, a 2 MiB configuration envelope,
  and a 64 MiB retained-result envelope. Large host output is visibly shortened
  where necessary; browser previews are smaller than retained downloads.
  A signed preview resolves the selected runbook before execution. Older saved command sets migrate into matrix-owned
  actions when they contain saved targets and otherwise remain available as
  optional copy sources.
- **Bulk Transfer** — fetch files concurrently over SFTP, SCP, or FTP into the
  Datastore or a one-shot ZIP, using collision-safe filename templates and the
  same explicit legacy SSH exception for SFTP/SCP.
- **TCP Port Scanner** — check individual ports or ranges across authorized
  hosts. Each scan resolves a hostname once and reuses its ordered addresses
  across ports, trying the next address if a connection fails. A new scan
  refreshes DNS; this also applies to automation TCP service checks. The
  connection timeout applies to each address attempt, not DNS or the whole scan.

- **Remote Terminal** — keep up to twelve owner-scoped SSH, Telnet, or local serial-console sessions running under
  the toolkit service, including multiple sessions to the same saved host, and
  restore them from Live Tools after navigation, a closed browser tab, or a
  brief client disconnect. Session tabs can be renamed independently from their
  saved hosts or closed while preserving scrollback in Recent sessions. Each
  shell has a 10 MiB reconnect scrollback limit, an eight-hour idle limit, and
  seven-day completed-scrollback retention. Telnet credentials are optional and
  are never submitted by prompt guessing; an operator explicitly sends an
  available username or password after the device prompts. Credentials and
  submitted input are not saved as session input history. Through a Mainframe,
  requests use [temporary encrypted queue storage](docs/distributed-payload-retention.md);
  text echoed by a target can appear in retained scrollback. Console Quick Connect discovers attached
  USB, UART, and operating-system-paired Bluetooth serial devices and provides
  baud, data-bit, parity, stop-bit, and flow-control settings. Saved console
  connections follow the adapter's stable identity across device-path changes;
  one physical adapter can belong to only one active session at a time. See
  [Serial console setup](docs/serial-console.md) for Linux service permissions.
  Saved connection folders can assign a
  shared default credential; nested folders and hosts inherit the nearest
  assignment unless they explicitly override or stop inheritance. Selection
  mode can atomically move multiple hosts/folders or change their inheritance
  behavior without exposing row-level controls all the time. The connection
  explorer can be widened, collapsed, and restored; pasted lists or CSV files
  can import up to 1,000 reviewed hosts atomically into one folder, inheriting
  that folder's credentials by default. The live terminal height is also
  adjustable and both layout preferences are retained in the browser.
  Saved-host sessions automatically retain a sanitized
  transcript while a case is actively recording; capture is automatic for every
  new remote session. Active or completed sessions can also be attached to the open case
  afterward. Retained output can be copied independently to any permitted
  Datastore folder as a live snapshot or completed scrollback without
  overwriting an earlier copy.
- **RADIUS Authentication Test** — compare PAP and CHAP results and returned
  attributes. PEAP/MSCHAPv2 and EAP-TLS testing is [temporarily disabled](docs/radius-eap-status.md) pending safe shared-secret handling.
- **Certificate Chain Inspector** — inspect the exact TLS chain presented by a
  server and validate dates, hostname, order, intermediates, and local trust.
- **Certificate Automation** — use a guided Certbot DNS-01 workflow for
  Let's Encrypt certificates, or enroll and rotate certificates through reusable
  Microsoft AD CS Web Enrollment profiles (Beta). The ACME wizard runs in the
  background, waits for each TXT record, compares the toolkit resolver with
  authoritative DNS during propagation checks, and provides a
  ready-to-use archive without requiring access to `/etc/letsencrypt`. AD CS
  managed private keys are encrypted locally; Certbot material is retained in
  owner-only toolkit storage. Downloads include leaf, chain, full-chain, key,
  and combined PEM formats. Generic DNS-01 renewals remain guided unless a DNS
  provider API is configured outside this workflow.
- **SNMP Tester** — manage reusable SNMPv2c/SNMPv3 credentials, hosts, and OID
  collections for GET and subtree-walk tests; build a live monitor set of up
  to 20 IF-MIB interfaces across saved hosts. Compact filled graphs place
  endpoint download (interface transmit) above a traffic-weighted zero line
  and endpoint upload (interface receive) below it. Hover a graph to inspect
  both rates at the nearest retained sample; polling intervals and a shared
  scrollable history window can be changed without discarding collected
  samples. Persistent monitor sets continue through navigation, minimize to
  the Live tools footer dock, and restore their bounded server-side history.
- **Wake-on-LAN** — send bounded magic packets to local broadcasts or custom
  routed broadcast/relay destinations, with reusable device groups and optional
  ping confirmation.
- **Webhook / API Tester** — send bounded HTTP requests and inspect status,
  timing, headers, and response content without following redirects.
- **Syslog Tools** — generate RFC 5424 messages or briefly collect bounded UDP
  or TCP Syslog traffic.

#### Traffic & Interfaces

- **Packet Capture** — retain bounded PCAP files from a local or
  SPAN/mirror-connected interface, with validated BPF filters, duration,
  packet-count, file-size, snapshot-length, and promiscuous-mode controls;
  inspect live or retained packet headers in a floating auto-scrolling viewer,
  download captures, or copy them to the Local Datastore for longer-term
  storage and direct inspection.
- **Wi-Fi / LAN Speed Test** — measure browser-to-toolkit latency, jitter,
  download, and upload performance on the local network.
- **iPerf3 Tester** — use an existing system `iperf3` binary to run bounded,
  authorization-confirmed TCP or UDP client tests, or start and stop a managed
  multi-test background server that is supervised, appears in Live tools and
  dashboard status, and resumes with the toolkit until explicitly stopped;
  completed server tests are retained as collapsed source-address cards with
  endpoint throughput, transfer, retransmits or loss/jitter, CPU, intervals,
  and bounded raw JSON.
- **Multicast Tester** — join IPv4 ASM or SSM groups on a selected interface,
  watch live packet, byte, source, rate, and timeline telemetry; analyze RTP
  sequence/jitter data; generate bounded sequenced UDP streams; or measure loss
  and ordering between two host interfaces. Quick setups cover mDNS, LLMNR,
  SSDP, and WS-Discovery. Reports make the limits of same-host and generic UDP
  evidence explicit and can be downloaded as JSON. On macOS hosts where PF is
  enabled, the page detects the optional dedicated compatibility configuration
  and provides `./twn multicast-pf` status, install, and uninstall guidance for
  IGMP Router Alert handling.
- **DHCP Discover** — send one customizable Discover and inspect matching Offers
  with per-server response time without requesting or accepting a lease; Linux
  uses UDP client port 68 while macOS uses BPF capture and transmit access.
- **Packet Replay** — preview, rewrite, VLAN-tag/fan-out, and transmit raw
  Ethernet frames from hex, a local classic-PCAP upload, or a compatible PCAP
  selected directly from the contained Datastore after explicit authorization
  confirmation; each replay is bounded by capture size, frame count, and
  scheduled duration.
- **LLDP Lab** — observe interface-scoped neighbors through `lldpd`, retain
  decoded snapshots as case evidence, and build reusable endpoint, phone, or
  bridge personas for controlled Ethernet LLDP transmission. Import captured
  identities from a local or Datastore PCAP, review the exact source and TLVs,
  then run one bounded session per interface with optional local-advertisement
  suppression, TTL-zero shutdown, and prior `lldpd` state restoration.

### Investigations

An operator can participate in one open case at a time in the Investigations
workspace and carry its recording context across toolkit pages. A case owner
can add other eligible toolkit users so multiple operators can troubleshoot the
same issue simultaneously. Finite network diagnostics,
one-off SNMP polls, interface monitoring, certificate inspection, persistent
Ping, remote SSH and Telnet terminals, packet capture, managed iPerf3 listeners, command/transfer runs,
selected vendor workflows, and other intentional tool actions retain safe
structured events or generated evidence. Operators can also:

- pause automatic capture without closing the case;
- collaborate in one shared journal with every action attributed to its actual
  operator;
- add timestamped notes while recording is active or paused;
- upload collision-safe evidence files to a managed per-case Datastore
  folder with retained size, content type, and SHA-256 metadata;
- explicitly add an IP-address snapshot or a collected Automation run ZIP;
  Automation ZIP downloads and case attachments use reserved temporary storage,
  stream metadata strings without allocating their complete escaped JSON, reject
  metadata nesting beyond 64 levels, allow up to 10,000 entries, and limit both
  expanded content and ZIP output to the configured upload limit. Archive construction remains synchronous;
  retained run metadata reads are capped at 64 MiB and reject excessive JSON
  complexity. Larger results remain available through a streaming retained-results
  JSON download, subject to the configured download limit;
- browse automation run/check history in pages of 20. Workspace history reads
  at most 100 rows and 2 MiB of JSON, with 256 KiB per-row previews. Incremental
  SQLite reads check cell sizes before copying oversized retained payloads. Large results
  are explicitly omitted or shortened in the browser; retained ZIP contents are
  unchanged. Preview text and nested result counts also share a display budget;
- review a chronological journal and download retained evidence;
- curate a deterministic case report without changing source evidence;
- download its compact timeline, linked detailed-result pages, and evidence
  appendix as PDF;
- download a ZIP containing that PDF, the selected original evidence files,
  and a manifest with sizes, timestamps, and SHA-256 hashes;
- export a complete `.twncase` archive containing the full journal and every
  evidence file for verified import into another toolkit instance; or
- review and non-destructively merge a closed accessible case into the current
  open case owned by the operator, preserving attribution, evidence hashes,
  event relationships, and report choices while suppressing duplicates.

Investigations are explicitly participant-scoped and access-profile controlled.
The owner manages case state, membership, and report presentation; collaborators
can add notes, evidence, and supported tool results. Metadata lives in owner-only
`instance/investigations.sqlite3`; files live below
`instance/datastore/Investigations/`. Closed case journals and evidence are
read-only; report inclusion remains editable because it is presentation
metadata only. A portable import creates a closed local copy owned by the
importing operator. Source attribution and stable origin IDs are preserved,
but users from the source instance are not granted access automatically. See
[Investigation journals](docs/investigations.md) for the event contract,
portable archive and merge boundaries, and extension guidance.

Automation ZIP downloads, attachment to a case, and configuration backup exports
run as finite background jobs. Their result pages support progress and cancellation;
completed downloads remain private to the requesting administrator. Case attachment
uses the original case and reports an uncertain outcome if interrupted during
publication, so the operator can inspect that case before retrying.

Portable configuration backup exports and imports accept files up to 64 MiB.
Encrypted exports reserve room for the encryption envelope (just under 48 MiB
of unencrypted JSON). Oversized selections fail with guidance to export fewer
groups. Exports share a 64 MiB source-read budget across JSON files and SQLite
configuration tables, including an allowance per SQLite cell. Tables are capped
at 10,000 rows; JSON parsing shares a 500,000-node budget and rejects nesting
beyond 64 levels. Configuration snapshots exclude run history and issued
certificate material. Source failures stop the export without changing saved
data. Serialization and accumulation between groups are also bounded. Import
previews and private rollback snapshots use the same source limits; all selected
destinations must pass before the first import write. Rollback retains private
authorization and automation event state that portable backups omit. This does
not create a transaction across independent databases.

### Local Tools

#### Datastore

The contained Datastore manages files beneath `instance/datastore/` and
supports:

- list and grid views;
- multi-file drag-and-drop upload;
- file and folder selection, move, delete, and bulk ZIP download;
- folder drop targets, renaming, and collision-safe writes; and
- a safe, size-bounded plain-text viewer for any stored file; and
- access through custom toolkit profiles.

Paths cannot escape the Datastore root, symbolic links are ignored, partial
uploads are cleaned up, and configured storage/free-space limits are enforced
at write time. Datastore content is operational data and is not included in
configuration backups.

#### File Transfers

System administrators can run contained local transfer services backed by a selected
Datastore folder or a runtime-only single file:

- **TFTP** with configurable bind address/port, trusted client networks,
  read/write policy, and incoming filename rewrites;
- **SFTP/SCP** with hashed password authentication, a persistent host key,
  trusted networks, atomic uploads, and no interactive shell; and
- **FTP** with passive-port controls, connection limits, trusted networks,
  atomic uploads, and explicit plaintext-security warnings.

All listeners are disabled by default. Runtime-only files are removed when the
corresponding service stops. Transfer history remains visible in the web UI.

Web, TFTP, SFTP, SCP, and FTP uploads share private staging, cross-process
capacity reservations, and atomic publication. Interrupted uploads are discarded;
protocol completion is acknowledged only after publication. FTP uploads must be
complete sequential transfers (no append or restart). Administrators can adjust
the shared upload-size limit in Settings → Operations and SSH connection,
channel, handle, listing, authentication, and idle limits in the SFTP / SCP
service settings. See
[upload lifecycle and storage requirements](docs/upload-lifecycle.md). Multipart
file staging shares incoming disk reservations. Operations settings also expose
outgoing collection concurrency, idle and host deadlines, and file/run budgets.

### Automation

Automation is built from four reusable layers:

- **Automation → Automations** chooses run mode and connects definitions to
  state policy, staged action pipelines, and retained run history.
- **Automation → Schedules** is the reusable calendar timing library.
- **Automation → Conditions** is the reusable observation and trigger library.
- **Automation → Actions** is the reusable response library.

Schedules, conditions, actions, and complete automations can be duplicated as
independent copies. While editing, individual schedule rules and action-pipeline
stages can also be duplicated in place.

1. **Automations** choose manual, startup, condition, or schedule run mode.
2. **Schedules** describe reusable calendar timing.
3. **Conditions** describe health observations and can be combined with ALL or
   ANY for condition-mode automations.
4. **Actions** describe trusted responses arranged into ordered stages.

Actions within a stage run in parallel; stages run sequentially. Continuation
policy can require full success, allow partial success, proceed regardless of
result, or route to a fallback when any or every action fails. Later stages can
add a durable zero-to-24-hour delay without holding a scheduler worker, and
resume after a toolkit restart. Bounded, non-secret summaries from earlier
stages can be passed to later Webhook/API actions.

Normal TCP probes, DNS comparisons, RADIUS, SNMP, NTP, TLS certificate checks,
SSH and transfers share outgoing admission across processes on each instance.
Defaults are 64 connection slots overall and 8 per normalized target spelling;
FTP reserves two slots for its control/data sockets, and TLS checks reserve each
handshake independently. SSH/transfers also retain their narrower limits. Probe admission waits
up to 30 seconds before reporting that no operation started. Request timeouts
and successful DNS response timing begin after admission. Capacity-skipped
condition checks preserve automation state and debounce counters. Settings →
Operations exposes these limits. Intentional DNS load tests retain their explicit
QPS/concurrency pacing; ICMP rounds and distributed control have separate budgets.
DNS aliases are separate target identities.

Startup automations can run once per host boot or after every complete toolkit
start. They wait briefly for DHCP, deduplicate events durably across scheduler
restarts, and expose the configured instance name, hostname, version, current
addresses, and access URLs to Webhook/API, Email, and Syslog templates. This is
useful for announcing a boot-managed Raspberry Pi on a DHCP network.

Available conditions include:

- multi-host ICMP reachability;
- DNS answer/availability checks across resolver matrices;
- multi-target Ping Quality thresholds for loss, latency, and jitter;
- DNS Performance thresholds for response time, failures, and answer
  consistency;
- per-host TCP service-state checks;
- SNMP rules with per-host AND logic and calculated scalar values; and
- multi-target TLS certificate health.

Available actions include:

- prompt-aware SSH command collection with optional matrix-owned Bulk SSH action
  loading, spreadsheet-style per-host variables, and fleet batching for up to
  5,000 targets;
- SFTP, SCP, or FTP file collection to the Datastore or retained artifacts;
- bounded packet capture to retained artifacts or the Datastore;
- RFC 5424 Syslog and metadata-only email notifications; and
- encrypted-header, templated Webhook/API notifications.

The scheduler runs independently of the browser. Durable SQLite claims and
renewable leases prevent duplicate work and allow abandoned jobs to be
recovered after a bounded expiry. Automations support one-second minimum check
intervals with fixed-cadence, non-overlapping condition rounds, trigger/recovery
debounce, cooldowns, missed-schedule policy, downloadable artifacts, retention
controls, queue/concurrency limits, overlap prevention, and automatic pruning.

See [Automation architecture and operations](docs/automations.md) for the state
model, pipeline contract, security boundaries, and extension points.

### Administration

The built-in system administrator can manage:

- Mainframe and agent roles, temporary enrollment windows, approved or revoked
  agent identities, remote execution context, and native tunneled agent
  workspaces;
- users, password policy, idle timeout, and password changes;
- reusable custom access profiles with individual-tool permissions;
- duplication of custom access profiles before permissions are adapted for a
  new operator role;
- server bind addresses, client allowlists, instance name, and preferred FQDN;
- installation-wide SMTP delivery for automation email notifications;
- inspect-first configuration backup/import with per-group Combine or Replace behavior;
- mandatory encryption whenever an export contains credentials or secrets;
- automation retention, worker/queue limits, quotas, and free-disk reserve; and
- System Diagnostics with manual/boot-service mode, service-manager and process
  health, external command inventory, platform permission capabilities,
  migrations, storage, and an expandable, sanitized audit trail with curated
  before/after changes. Live status collection uses bounded, read-only snapshots;
  a busy subsystem is reported without blocking the remaining diagnostics.
  SQLite files larger than 64 MiB are identified for an intentional
  maintenance-window integrity check instead of being scanned during page load.
  Meaningful annotated actions are attributed to both operators and system
  administrators; routine polling and UI noise are omitted.

System Settings is separated into System, Email, Operations, and Accounts &
access views. System settings include a host-detected or explicit IANA toolkit
timezone for localized automation notifications; internal records and legacy
integration timestamps remain UTC. Updates & Recovery is separated into
Updates, Recovery points, and Configuration backups so advanced and destructive
controls remain available without crowding routine administration.

On detected Raspberry Pi hardware, System Settings also provides a dedicated
networking view for simultaneous hardware-bound Ethernet and Wi-Fi profiles.
Ethernet can use DHCP, static IPv4, private DHCP plus NAT, or disabled IPv4;
Wi-Fi can provide NAT or VLAN-capable bridged access points or join Personal,
PEAP-MSCHAPv2, and EAP-TLS networks. Missing removable adapters remain dormant
and resume by permanent hardware address when they return. Every change is
provisional until reachability is confirmed and automatically rolls back from
a root-owned, UID-restricted NetworkManager broker. See
[Raspberry Pi networking](docs/raspberry-pi-networking.md).

Operators receive the union of their assigned custom profiles. Unauthorized tools
are removed from navigation and remain blocked by the server if requested directly.

## Installation

### Guided installation

Fresh interactive `./install.sh` runs the guided terminal installer. Revisit setup with `./twn setup`; choose service/manual mode before the location, individual optional tools, a searchable timezone, and an explicit final plan. Automated upgrades remain prompt-free. See [guided installation](docs/guided-installation.md) for the complete dependency inventory, platform requirements and unattended configuration.


### Requirements

- Python 3.11 or newer
- macOS, Linux, or Raspberry Pi OS
- network access from the toolkit host to the devices being tested

Existing installations can use the verified release migration tool to update source and move off Python 3.10 automatically, with matching runtime rollback. See the [Python migration guide](docs/python-upgrade.md). Python 3.12 or newer is recommended.

Install and start the toolkit:

```bash
git clone https://github.com/thewifininja/twn-toolkit.git
cd twn-toolkit
./install.sh
```

The installer checks dependencies, creates `.venv`, installs Python packages,
generates a self-signed certificate for a fresh installation, and starts the
web and automation services. Open one of the printed HTTPS URLs and create the
first administrator; there is no default login.

Running `./install.sh` again refreshes dependencies without replacing saved
instance data or changing an existing installation’s HTTP/HTTPS choice. If the
toolkit is already running, the installer restarts its managed processes so the
updated application code is active before installation completes.

After installation, normal upgrades no longer require Git, the GitHub CLI, or
manual tag selection. System administrators can use **Administration → Updates
& Recovery**, or run `./twn upgrade` when the web interface is unavailable. Both
paths verify the release bundle, stop services, create a complete matched code
and instance recovery point, install and validate the release, and automatically
restore the previous state after failure. See [Upgrade and
Recovery](docs/upgrade-recovery.md).

Installations running v0.10.2 or older require one final conventional upgrade
to v0.11.0, the first updater-enabled release. Future releases can then be
installed entirely through the built-in UI or CLI workflow.

Existing v0.19.0 or v0.19.1 systemd installations are a one-time exception:
run `./twn upgrade --version 0.19.3 --yes` from a shell. Their already-installed
web updater cannot retroactively receive the corrected detached-worker
environment. No stepped upgrade through v0.19.2 is required. After v0.19.3 is
installed, the app and CLI again use the same supported service-managed upgrade
path. Existing v0.19.2 installations can upgrade normally.

For more detailed first-run and profile instructions, see
[QUICKSTART.md](QUICKSTART.md) or the searchable **Help** page inside the app.

## Running the service

```text
./twn start             Start web, scheduler, supervisor, and enabled services
./twn stop              Stop the toolkit
./twn restart           Restart the toolkit
./twn recover           Repair an orphaned/sudo-started server and start normally
./twn status            Show process state and usable access URLs
./twn logs              Show recent web and scheduler errors
./twn service install   Install, enable, and start boot-time autostart
./twn service status    Show systemd/launchd installation and runtime state
./twn service logs      Show service-manager wrapper logs
./twn service start     Start the installed OS service
./twn service stop      Stop the installed OS service
./twn service restart   Restart the installed OS service
./twn service uninstall Remove autostart while retaining toolkit data
./twn enable-https ...  Generate or regenerate toolkit-managed HTTPS
./twn disable-https     Return an existing installation to HTTP
./twn upgrade           Find and install the latest verified stable release
./twn backup            Create a matched code and instance recovery point
./twn rollback ID       Restore a matched recovery point
./twn fix-permissions   Repair runtime ownership after running with sudo
./twn adminreset        Remove users and return to first-launch setup
./twn reset-data        Remove saved profiles and API keys
```

The default web port is `5050`. Override it for one launch with:

```bash
TWN_TOOLKIT_PORT=8443 ./twn start
```

Fresh installations use HTTPS. Toolkit-managed certificates include localhost,
loopback addresses, the machine hostname, and any additional names supplied to
`./twn enable-https`. Administration settings can define a short instance name
and preferred FQDN without requiring that DNS already exist.

`./twn service install` uses systemd on Ubuntu, Raspberry Pi OS, and other
systemd-based Linux distributions, or system LaunchDaemons on macOS. The
toolkit, workers, credentials, and stored data start at boot as the installing
user. On macOS, one small native root connector performs outbound TCP
connection setup and blindly relays each stream over a UID-restricted Unix
socket so Local Network Privacy continues to attribute the complete flow to the
exempt process. Authentication, commands, protocol handling, and stored data
remain in the unprivileged workers; the fixed native relay does not parse, log,
or persist traffic. On a dedicated Linux
diagnostic host, `./twn service install --network-capabilities` adds only the
network capabilities needed for raw capture/replay and privileged ports. See
[Autostart service](docs/autostart-service.md) for lifecycle, logging, security,
macOS protected-folder placement, and BPF guidance.

## Privileged operations

Most tools run without elevated privileges. A few operations may require OS
permission:

- **DHCP Discover** needs access to privileged UDP client port 68 and the
  selected interface on Linux. On macOS it transmits and receives the same
  bounded Discover/Offer exchange through BPF so a normal-user service can run
  it when that account has BPF capture/transmit access.
- **Packet Capture** and **Packet Replay** need raw Ethernet/capture access.
  Linux can use the scoped service capabilities; macOS should use persistent,
  administrator-managed BPF access for the normal service account.
- Standard TFTP/FTP ports may require privileged bind permission; the default
  high ports avoid that requirement.
- **Raspberry Pi networking** uses a separate root-owned, UID-restricted
  NetworkManager broker installed by `./twn service install`; the web
  application and its stored credentials remain unprivileged.

Starting the whole toolkit with `sudo` can make `instance/` root-owned. Return
to normal operation with `./twn recover`. The recovery command detects Linux or
macOS, verifies that a process occupying the configured port belongs to this
installation, stops orphaned toolkit processes, repairs instance and updater
metadata ownership, and starts the service as the invoking user. It will not
terminate an unrelated process that happens to use the same port. Use
`./twn fix-permissions` when only runtime ownership needs repair.

For a persistent Linux installation, prefer the scoped systemd capabilities
created by `./twn service install --network-capabilities` over running the
entire toolkit as root or applying capabilities to the shared Python
interpreter. macOS autostart remains a normal-user service; provision BPF access
separately for packet capture, packet replay, and DHCP Discover. The macOS DHCP
backend does not bind privileged UDP port 68 or send a DHCP Request.

See [Packet Replay setup](docs/packet-replay.md) for platform-specific details.

## Security and data model

The toolkit is intentionally local-first:

- application passwords use scrypt hashes, with [shared sign-in throttling](docs/login-throttling.md)
  and a local counter-reset command;
- session signing uses a private installation secret;
- browser idle expiry follows user interaction rather than background polling; see
  [session activity and supervisor recovery](docs/session-and-supervisor-reliability.md);
- automation action secrets are encrypted at rest;
- profile files and databases use owner-only permissions;
- login access is restricted to loopback and RFC 1918 clients by default; and
- secrets are never rendered back into forms or written to the audit trail.

Fortinet API tokens and several reusable credential stores remain sensitive
local instance data rather than entries in an external secrets vault. Protect
the host and the ignored `instance/` directory accordingly.

Configuration backup/restore is selectable and inspect-first. Backups containing
credentials require a password-encrypted file; non-secret selections may be
encrypted optionally. Runtime activity, users, cases, issued certificate keys,
automation history/output, transfer history, and Datastore files are not
included. Recovery points remain the complete matched code-and-instance safety
mechanism. See [Configuration backups](docs/configuration-backups.md) for the
scope and import model.

SQLite stores activity, automation state, retained run metadata, and migration
ledgers. Numbered transactional migrations create local pre-change snapshots
when needed. No external SQL service is required.

TFTP and FTP do not encrypt traffic. Prefer SFTP/SCP whenever the target
supports it. Authentication and HTTPS do not make the toolkit appropriate for
unrestricted internet exposure.

## Project documentation

- [Quick Start](QUICKSTART.md) — installation, first login, saved profiles, and
  common operator workflows
- [Autostart Service](docs/autostart-service.md) — systemd and LaunchDaemon
  installation, permissions, lifecycle, logs, upgrades, and removal
- [Automation](docs/automations.md) — condition/action contracts, scheduling,
  state, retention, and pipeline behavior
- [Investigation journals](docs/investigations.md) — lifecycle, event evidence,
  managed files, reports, and tool-integration guidance
- [DHCP Discover](docs/dhcp-discover.md) — safe probe behavior, platform
  permissions, interpretation, and troubleshooting
- [Packet Capture](docs/packet-capture.md) — capture deployment, controls,
  permissions, storage, and security
- [Packet Replay](docs/packet-replay.md) — raw-packet permissions and platform
  setup
- [Multicast Tester](docs/multicast.md) — test modes, interpretation, platform
  behavior, and troubleshooting
- [Upgrade and Recovery](docs/upgrade-recovery.md) — pre-upgrade backup,
  verification, and rollback procedure
- [Configuration backups](docs/configuration-backups.md) — portable settings,
  exclusions, encryption, inspection, and import behavior
- [Security Advisories](docs/security-advisories.md) — dependency-audit policy,
  active mitigations, and reviewed exceptions
- [Adding a Tool](docs/adding-a-tool.md) — internal module registration and
  shared UI/access conventions
- Built-in **Help** — searchable user guidance and release notes matching the
  installed application version

## Development

Install the pinned development dependencies and run the complete test suite:

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Changes are developed on focused branches and merged into `main` through pull
requests after the Ubuntu and macOS CI jobs pass. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the branch, review, and release workflow.

For a local development server with automatic reload, first stop the background
service and then run:

```bash
source .venv/bin/activate
flask --app twn_toolkit run --debug --port 5050
```

New internal tools register metadata and endpoint ownership through the tool
registry so navigation, Favorites, custom access profiles, backup integration,
and authorization remain consistent. See
[docs/adding-a-tool.md](docs/adding-a-tool.md).

## Disclaimer

TWN Toolkit is provided as-is, without warranty of any kind. You
are responsible for reviewing actions, protecting credentials, and ensuring you
have authorization to use the toolkit in your environment. **Use at your own
risk.**

## License

Licensed under the [MIT License](LICENSE).
