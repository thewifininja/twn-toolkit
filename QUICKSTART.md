# TWN Toolkit Quick Start

This guide takes a new installation from first launch through a useful network
test, saved device profiles, a working automation, local file services, and
basic administration. The searchable **Help** page inside the toolkit contains
the full field guide and release notes.

## Upgrading to v0.28.0

Do not install a development checkout in place of a published stable release.
This version requires Python 3.11+ and bundle format 2. Existing format-1
installations use the verified [runtime migration tool](docs/python-upgrade.md),
which handles the intermediate stable release automatically for v0.11.0 and newer
from the official release assets. Finish jobs and live sessions,
save drafts, rehearse recovery, and retain the original interpreter and recovery
point. Upgrade each Mainframe/Agent independently. See the
[release checklist](docs/release-0.28.0-checklist.md) for validation and limitations.
Note the [known Pillow advisory](docs/security-advisories.md#pillow--cve-2026-137940).

## Upgrading to v0.27.0

Save unsaved library drafts, finish active jobs and terminal sessions, then use the
built-in updater on Mainframe and Agents and reload browser pages. Update the
instance that executes the tool as well as the Mainframe used to access it.
This release updates urllib3 to 2.8.0 and Werkzeug to 3.1.9 for security fixes;
the updater installs the verified dependency locks. No new database schema or
service changes are required.

In Bulk SSH, use **Save a copy** to copy current edits or **Save & add to run**
to assemble a run without executing it. Action drafts survive switching editors
within the page; run order survives saves and renames. Long scripts and quoted
multiline commands are supported; arbitrary expect dialogs and heredocs are not.

In Remote Terminal, use **Select** across searches/pages and review the selection
in **Edit selected**. Choose only the settings to change; others keep their values.
Host/folder menus provide direct Rename, Move, Edit, Duplicate and Delete actions.
Selections and drafts remain page-local and are cleared by a reload.

Existing DNS CSV exports and the case-report repair remain included. See the
[release compatibility notes](docs/release-0.27.0-checklist.md), including existing
Fabric job rollback precautions.

## Fleet sharing in v0.26.0

After enrolling and approving an Agent, enable **MSO** on a supported saved object
to share it across the fleet. New and returning Agents automatically catch up;
local-only objects stay local. Use **Administration → Mainframe → MSO Objects**
for inventory, synchronization status and conflict review. Upgrade Mainframe and
Agents together and reload open browser pages. See [MSO scope and behavior](docs/mainframe-synced-objects.md)
and [terminal streaming](docs/terminal-streaming.md).

## Requirements

- Python 3.11 or newer
- macOS, Linux, or Raspberry Pi OS
- Network access from the toolkit host to the systems being tested
- A modern browser

Existing installations can use the verified release migration tool to update source and move off Python 3.10 automatically, with matching runtime rollback. See the [Python migration guide](docs/python-upgrade.md). Python 3.12 or newer is recommended.

Optional workflows need their own system commands or remote permissions:

- FortiGate workflows use a REST API administrator and token.
- FortiAuthenticator workflows use an administrator with **Web service
  access** and its Web Service API Access Key.
- RADIUS PEAP/MSCHAPv2 and EAP-TLS testing is [temporarily disabled](docs/radius-eap-status.md); PAP and CHAP are available.
- iPerf3 client and server tests require the system `iperf3` command; select it
  in guided setup or install it separately.
- Multicast tests use the host's IPv4 socket support and require at least one
  multicast-capable interface. No extra package is installed.
- DHCP Discover, Packet Capture, Packet Replay, and LLDP Lab transmission need
  platform packet access. A boot-managed Linux installation can opt into
  scoped capabilities; macOS uses administrator-managed BPF access for the
  normal service account. Decoded LLDP observation additionally needs a running
  `lldpd` service and access to its `lldpcli` control interface.

## Install or upgrade

Fresh interactive `./install.sh` opens the full-screen installer. Revisit choices
with `./twn setup`: choose service or manual startup before the install location,
select individual optional tools, search for your timezone, and review the plan
before applying it. Setup checks the detected platform's package manager and
requests native authorization only for selected privileged changes. See
[guided installation](docs/guided-installation.md). Use
`./install.sh --non-interactive` for the established unattended path.

To convert a manual installation to a service, rerun `./twn setup` and choose
service mode. To return to manual startup, run `./twn service uninstall` first;
setup explains this requirement and preserves your instance data.


From the project directory:

```bash
./install.sh
```

The installer checks system commands, creates `.venv`, installs Python
dependencies, generates a self-signed certificate for a fresh installation,
and starts the toolkit. Running it again refreshes dependencies while
preserving `instance/` data and an existing HTTP/HTTPS choice. If an existing
toolkit is active, the installer restarts its managed processes after refreshing
dependencies so the service cannot continue on stale code or libraries. When
boot-time management is active during a supported upgrade, the updater starts
and validates the refreshed process set before it finalizes the operation. Only
then does systemd or launchd reload the launcher from the updated `twn` script,
retaining the configured service account and permission context. This ordering
keeps the detached updater alive through its final status and cleanup writes and
does not require a separate `./twn service restart`.

After the initial installation, use **Administration → Updates & Recovery** or
`./twn upgrade`. Routine upgrades do not require Git, the GitHub CLI, or manual
tags. The toolkit stops its services, creates a matched code and complete
instance recovery point, verifies the release, restarts, checks processes and
databases, and restores the previous pair automatically on failure. See
[Upgrade and Recovery](docs/upgrade-recovery.md).

An installation running v0.10.2 or older needs one final conventional upgrade
to v0.11.0, the first updater-enabled release. All later upgrades can use the
built-in workflow.

### Optional boot-time service

Manual `./twn start` remains supported. To start the toolkit automatically at
boot and restart it after an unexpected process failure, install the optional
OS service:

```bash
./twn service install
./twn service status
```

The helper requests administrator authorization only to write the systemd unit
or macOS LaunchDaemon definition. The toolkit and its data remain owned by the
selected normal account. On a dedicated Ubuntu or Raspberry Pi diagnostic host,
opt into only the network capabilities needed by capture, replay, DHCP, and
low-numbered ports:

```bash
./twn service install --network-capabilities
```

On macOS, place a service checkout outside `Desktop`, `Documents`, `Downloads`,
iCloud Drive, and `~/Library/CloudStorage`; `~/twn-toolkit` is suitable. Packet
Capture, Packet Replay, DHCP Discover, and LLDP Lab transmission use the service
account's BPF access, which must be provisioned separately by an administrator.
See [Autostart Service](docs/autostart-service.md) for the complete installation,
verification, upgrade, permission, logging, and uninstall procedure.

For a manual Python setup:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
./twn start
```

Open one of the HTTPS URLs printed by the launcher—normally
<https://127.0.0.1:5050> is available locally. A fresh installation uses a
self-signed certificate, so the browser will display a certificate warning.

## First launch

There is no default account.

1. Create the first administrator.
2. Sign in and open **Administration → System Settings**.
3. Review the short instance name, preferred FQDN, client allowlist, toolkit
   timezone, password policy, idle timeout, operational limits, and retention
   settings.
4. Open **Administration → System Diagnostics** and confirm the expected manual
   or boot-service runtime mode, web/scheduler/supervisor health, databases,
   command integrations, and platform capabilities.

On a Raspberry Pi, an additional **Raspberry Pi networking** settings tab can
manage simultaneous hardware-bound Ethernet and Wi-Fi profiles. Ethernet can
use DHCP, static IPv4, private DHCP plus NAT, or disabled IPv4; Wi-Fi can provide
routed or bridged access points or join Personal, PEAP, and EAP-TLS networks.
It requires the protected broker installed by the OS service. Refresh that
service with `sudo ./twn service install`, preserving
`--network-capabilities` if the existing service uses that option. Apply and
Disable both roll back automatically unless reachability is confirmed within
two minutes. See [Raspberry Pi networking](docs/raspberry-pi-networking.md).

The persistent sidebar is the primary navigation:

- Use **Find a tool** above Dashboard to filter permitted destinations by tool
  name or category path without changing which menu sections are expanded.
- Select a top-level category to expand it in place. One category and one nested
  Network Tools group stay open at a time, and the current destination opens
  automatically without a separate Back step.
- **Fortinet Tools** contains FortiGate and FortiAuthenticator profiles and
  workflows.
- **Network Tools** is divided into Addressing & Reachability, Services &
  Protocols, and Traffic & Interfaces.
- **Investigations** keeps troubleshooting tests, notes, evidence, and reports
  together.
- **Local Tools** contains the Datastore and managed File Transfers.
- **Automation** contains reusable Automations, Schedules, Conditions, and
  Actions.
- **Administration** contains Mainframe coordination, server-wide configuration,
  updates, and diagnostics.

Hover or focus a tool in the sidebar and select its star to add or remove a
personal Favorite. The Favorites section remembers whether it was collapsed or
expanded. In Focus layout, opening the narrow navigation rail resizes the
workspace instead of covering it.

Pages with peer views place their tab navigator first. Saved configuration
panels follow one workflow: select a record to load it, edit and save it, or use
**Duplicate** to create an independent copy before changing it. Multi-record
libraries expose the same action on each expandable record.

## Coordinate toolkit instances

Every installation begins in **Standalone** mode and remains fully usable
locally in every role. Open **Administration → Mainframe** to configure one of
these additional roles:

- **Mainframe** listens on explicit local interfaces for outbound agent
  connections. Add every DNS name or public address agents may use to the
  advertised identities before restarting so the listener certificate covers
  them.
- **Agent** connects outward to one required Mainframe HTTPS URL and may define
  one optional fallback URL for DNS or path failure. Both URLs must reach the
  same Mainframe and match its certificate.

On the Mainframe, open **Agent enrollment** for a short interval. Request
enrollment from the agent, compare the six-digit code displayed by both
instances, and approve only when it matches. Closing enrollment does not
disconnect approved agents. Revocation immediately prevents reconnection; a
revoked record may then be removed from the inventory.

After the agent reports online, use the top-bar instance selector. Selecting an
agent opens its native toolkit interface through the Mainframe while keeping the
agent's own profiles, interfaces, history, and theme authoritative. Switching
instances preserves the current tool path when the destination supports it.
Selection belongs to the current tab's URL: another tab or device using the same
login can target a different agent. Reloads and bookmarks retain that target.
Agents need no inbound firewall opening; their control and interface traffic is
outbound mutual TLS.

## Reopen background work

Supported background tools show a compact **Recent runs** panel near the heading.
It starts collapsed; expand it for names, status, timestamps and **View** links.
Current progress and cancellation remain visible separately. Name Bulk SSH runs
for easier identification; individual host rows start collapsed and show green
success, red failure or amber active/unconfirmed outcomes. Investigate an
unconfirmed outcome before rerunning commands.

## Start a troubleshooting case

1. Select **Start a case** on the dashboard (or open **Investigations**) and
   enter a concise title plus the situation already known.
2. Select **Open case**. The journal provides a **Run a tool** search, and a
   recording banner follows you on tool pages.
3. Use **Add note** in the recording banner for quick context, or open the
   journal for the complete case workspace. The owner can add collaborators so
   multiple operators can contribute to the same open case.
4. Find a tool from the journal using common terms and Enter, or use the
   sidebar. Run finite diagnostics or start a supported long-running Ping, SNMP
   bandwidth, packet-capture, iPerf3, or Remote Terminal session. The toolkit
   records structured results or lifecycle boundaries plus bounded evidence.
   Use **Pause recording** when new tool runs should not attach automatically;
   intentional notes and evidence remain available while paused.
5. Use **Evidence** for relevant files. The toolkit stores them in a managed
   case folder and records their SHA-256 hashes.
6. Use **Report contents** to select individual timeline entries and evidence
   files. Use **Download PDF** for the report alone or **Download case package**
   for a ZIP containing the same PDF, the selected original evidence, and a
   SHA-256 manifest. The report keeps the timeline concise and links each
   structured diagnostic to its detailed-result page. Select **Close case** when
   the work is complete; report selection remains editable afterward. A closed
   case can be reopened in paused mode when there is no other open case.
7. Use **Export portable case** to move a verified complete case to another
   toolkit. An owner can also review and non-destructively merge an accessible
   closed case into their current open case without changing the source.

Long-running tools record start and stop events plus bounded summaries and
original artifacts rather than treating every sample or terminal byte as a
journal event.

## Run a first network test

**Ping** is a useful first test because it needs no saved
credentials:

1. Open **Network Tools → Addressing & Reachability → Ping**.
2. Enter one target per line. Optional friendly names use
   `Friendly Name = hostname-or-IP`.
3. Select **Start**.
4. Review live reachability, current/minimum/average/maximum latency, loss, and
   response-time history.
5. Navigate normally while the run continues. The compact **Live tools** footer
   dock starts collapsed; open it to rename a run with the pencil, select its
   card to restore it, or use the compact × control to stop it.
6. Select **Edit settings** from the compact run bar when the active run should
   change, then select **Apply changes**. Unchanged targets keep their history;
   removed targets remain visible as removed.

Invalid entries are reported without preventing valid targets from running.
The active run uses a validated snapshot, so typing does not create partial
hosts in the charts. The background scheduler records bounded live history in
the toolkit instance so a run survives page navigation. Closing the toolkit
stops an abandoned run after its short browser lease expires.

The SNMP Tester’s multi-interface bandwidth monitor uses the same Live tools
footer dock. Start a monitor set, select **Minimize**, and restore its retained
IF-MIB counter history after navigating elsewhere.

The other Network Tools follow the same category layout shown in the sidebar:

- **Addressing & Reachability:** IP information, subnet exclusion, Ping, DNS,
  NTP, Path MTU, and Traceroute
- **Services & Protocols:** Bulk SSH, Remote Terminal, Bulk Transfer, TCP Port
  Scanner, RADIUS, certificate inspection and AD CS enrollment, SNMP,
  Wake-on-LAN, Webhook/API, and Syslog
- **Traffic & Interfaces:** Packet Capture, Wi-Fi/LAN Speed Test, iPerf3 Tester,
  Multicast Tester, DHCP Discover, and Packet Replay

Packet Capture includes a floating, minimizable header viewer for live
captures. Auto-scroll follows incoming packets by default. Local Datastore adds
an **Inspect PCAP** file action for retained `.pcap`, `.pcapng`, and `.cap`
files, so they do not need to be opened through Packet Capture. The
viewer shows addresses, ports, protocols, VLANs, timestamps, and lengths
without displaying packet payloads. Completed captures can be downloaded or
copied to a selected datastore folder.

Packet Replay can select a compatible classic `.pcap` or `.cap` file directly
from the contained Datastore instead of requiring another browser upload.
Non-administrator operators need both Packet Replay and Datastore access. The
same preview, authorization confirmation, 256 KiB capture limit, multi-packet
handling, MAC/VLAN changes, and bounded send plan apply to stored captures.

SNMP Tester can also discover the standard IF-MIB interfaces across saved SNMP
hosts and build a monitor set of up to 20 interfaces. Each interface gets an
adaptive mirrored graph with endpoint download (interface transmit) above zero
and endpoint upload (interface receive) below zero. Hover a graph to inspect
both rates at the nearest retained sample. The monitor prefers 64-bit
high-capacity counters and supports 1, 5, 10, 15, 30, or 60-second polling
intervals. Change that interval while a monitor is running without losing
history. Choose a visible time range and use the shared history navigator to
inspect older windows while live samples keep collecting. Graphs are temporary
browser-session data and stop when you leave the page.

## Add Fortinet profiles

### FortiGate

1. Open **Fortinet Tools → FortiGate**.
2. Create a profile with a descriptive name and the complete appliance URL,
   including a custom port when needed, such as
   `https://192.0.2.10:8443`.
3. Enter the REST API token and default VDOM (usually `root`).
4. Leave TLS verification enabled when the FortiGate uses a trusted
   certificate.
5. Save the profile and select **Test**.

A read-only FortiGate administrator is sufficient for inventory exports.
Rename and reorder workflows require write permission for the corresponding
wireless-controller or switch-controller resources. A successful profile test
proves connectivity and authentication; a later HTTP 403 usually means the
remote administrator profile does not permit that specific operation.

FortiGate workflow pages provide in-browser preview and selection. CSV import
or export is available where useful, but it is not required for normal rename
or inventory workflows.

### FortiAuthenticator

1. Open **Fortinet Tools → FortiAuthenticator**.
2. Create a profile with the appliance URL and administrator username.
3. Enter the Web Service API Access Key—not the interactive login password.
4. Save the profile and select **Test**.

Cleanup workflows require remote permission to modify Users and Devices.
Always build and review the cleanup preview before removing memberships or
deleting a MAC device globally.

## Build a first automation

Automation uses reusable definitions. A condition or action can be shared by
multiple automations without being rebuilt.

Use **Duplicate** on a saved schedule, condition, action, or complete automation
when a new workflow should start from known-good configuration. Schedule rules
and action-pipeline stages can also be duplicated while editing.

### 1. Create and test a condition

Open **Automation → Conditions**, expand **New condition**, and choose a type.

For a simple outage condition:

1. Choose **Multi-host ICMP reachability**.
2. Give it a descriptive name.
3. Enter one or more named targets.
4. Choose whether all targets or a selected number must fail.
5. Save it, expand the saved condition, and select **Test**.

Testing a condition is read-only. It reports current evidence without running
an action or arming an automation.

Other reusable conditions include DNS lookup health, Ping Quality, DNS
Performance, per-host TCP services, SNMP value rules and calculations,
and certificate health.

### 2. Create an action

Open **Automation → Actions** and expand **New action**. A practical first action is **SSH command collection**:

1. Add targets to the spreadsheet-style matrix. Name and Host are fixed;
   additional columns become per-host variables such as `{{ site_id }}`.
2. Add the command template and insert any matrix variables it needs.
3. Enter the username and password.
4. Save the action.

A saved Bulk SSH CLI action is an optional shortcut, not a requirement.
Loading it copies its commands, timeout, and owning host matrix into the action
as an independent snapshot. Later Bulk SSH edits do not silently alter an armed
automation. Standalone Commandlets from older releases remain available as
legacy copy sources after upgrade.

Commands normally use prompt-aware completion with a default ceiling. Override
one long-running command by prefixing it, for example:

```text
[timeout=600] diag debug report
```

Other actions can collect files over SFTP/SCP/FTP, run a bounded Packet
Capture, send RFC 5424 Syslog, deliver metadata-only email through the saved
SMTP service, or send templated Webhook/API notifications. Saved action
credentials are write-only in the UI and encrypted at rest.

### 3. Connect them

Open **Automation → Automations** and expand **New automation**:

1. Name the automation.
2. Choose **Condition**, **Schedule**, **Startup**, or **Manual** run mode.
3. For Condition mode, select one or more reusable conditions, choose whether
   **ALL** or **ANY** must be met, and set the check interval. For Schedule
   mode, select a reusable calendar schedule.
4. Select one or more actions in Stage 1.
5. For a monitored condition, set **Trigger after**, **Recover after**, and
   **Cooldown**.
6. Add stages when later actions should wait for earlier ones. Actions in one
   stage run in parallel; stages run sequentially. A later stage can wait from
   zero seconds through 24 hours before it starts; the saved countdown continues
   in the background and survives a toolkit restart. Choose a normal success
   route or a failure route that continues when any or every action errors. For
   example, try a Discord webhook first and send email only if Discord fails.
7. Save the automation.

Condition intervals describe desired start-to-start cadence. Checks for one
automation never overlap, and a round that reaches its next deadline finishes
before the waiting round begins; history is timestamped when observation
starts. Automation Ping also accepts sub-second per-target timeouts such as
`0.9` seconds when the verified accelerated `fping` engine is active. The
standard compatibility engine retains a one-second minimum.

New condition, schedule, or startup automations remain paused until you select **Arm**.
Use **Test condition** before arming. Editing a referenced condition or action
pauses dependent automations so changes can be reviewed safely.

### Manual, startup, and calendar automations

- **Manual mode** produces an on-demand automation with a **Run now**
  button and no polling interval.
- **Startup mode** can run once per operating-system boot or after every
  complete toolkit start. Arming records the current startup as its baseline;
  the next matching event waits briefly for a usable address and then runs
  exactly once. Use **Test now** to verify the pipeline without consuming that
  baseline. Webhook/API, Email, and Syslog templates can include the configured
  instance name, hostname, toolkit version, current addresses, access URLs, and
  localized timestamps. Configure the toolkit timezone under **Administration →
  System Settings → System**; `{{timestamp.display}}` is human-readable,
  `{{timestamp.local}}` includes the UTC offset, and the existing
  `{{timestamp}}` remains UTC.
- A reusable **Calendar schedule** can contain multiple one-time, daily,
  weekday, alternating-week, monthly-date, or ordinal-weekday rules. Set an
  IANA timezone and missed-occurrence policy, then use **Refresh next run
  times** to preview without arming or executing anything.

### Review output

Expand an automation to see recent condition checks and collected action runs.
Each run shows stage/action identity and per-target success, partial, or error
details. Download the ZIP for complete SSH output, collected files, and run
metadata. Retained output can be deleted per run or cleared without removing
condition-check history.

The scheduler continues when the browser is closed. If the page reports that
the scheduler is stopped, run `./twn restart` and confirm with `./twn status`.

## Use the Datastore and File Transfers

### Datastore

Open **Local Tools → Datastore** to upload, download, rename, move, or delete
contained files and folders. List/grid views, drag-and-drop uploads, selection,
folder drop targets, bulk ZIP downloads, and a read-only plain-text file preview
from each file's three-dot menu are supported.

Files live beneath `instance/datastore/`. They are excluded from Git and from
profile backup/restore, so back up that directory separately when its contents
matter.

### Managed transfer services

Open **Local Tools → File Transfers** to configure TFTP, SFTP/SCP, or FTP.
Every listener is disabled by default.

For each service:

1. Choose the bind address and non-privileged or standard port.
2. Restrict trusted IPv4/IPv6 client networks.
3. Select a Datastore folder, or upload one runtime-only file.
4. Configure read/write and incoming filename behavior.
5. Save and enable the service.
6. Confirm its worker in `./twn status` and review transfer history in the UI.

Runtime-only files disappear when their service stops. SFTP/SCP provides no
interactive shell and stores its service password as a one-way hash. TFTP has
no authentication or encryption; FTP authentication and content are plaintext.
Prefer SFTP/SCP whenever the client supports it.

## Add users and access profiles

Open **Administration → System Settings → Accounts & access**:

1. Create one or more custom access profiles.
2. Select exactly which individual tools each profile may use.
3. Create or edit users and assign one or more profiles.

Effective access is the union of assigned profiles. These accounts are operators:
they can fully use the tools granted to them without receiving unrestricted system
control. The built-in System administrator profile is protected and grants full
toolkit, account, service, and audit access. Unauthorized links are removed from
navigation, and direct requests remain blocked by the server.

## Back up and restore profiles

Open **Administration → Updates & Recovery → Profile backups**. The
**Profile backup and restore** page exports selected configuration groups.

- Selecting any credentials or secrets makes backup encryption mandatory.
- Non-secret selections may be encrypted optionally.
- **Combine** keeps existing entries and adds imported definitions.
- **Replace** replaces the selected stored groups.
- Imported automations remain paused until reviewed.

The backup does not contain activity metrics, runtime automation history,
collected output, transfer history, or Datastore files.

## Service operations

```text
./twn start             Start the toolkit
./twn stop              Stop the toolkit
./twn restart           Restart the toolkit
./twn recover           Repair an orphaned/sudo-started server and start normally
./twn status            Show process state and access URLs
./twn logs              Show recent errors
./twn service install   Install, enable, and start boot-time autostart
./twn service status    Show systemd/launchd installation and runtime state
./twn service logs      Show service-manager wrapper logs
./twn service start     Start the installed OS service
./twn service stop      Stop the installed OS service
./twn service restart   Restart the installed OS service
./twn service uninstall Remove autostart while retaining toolkit data
./twn enable-https ...  Generate or regenerate managed HTTPS
./twn disable-https     Return an existing installation to HTTP
./twn upgrade           Install the latest verified stable release
./twn backup            Create a matched recovery point
./twn rollback ID       Restore a matched recovery point
./twn fix-permissions   Repair runtime ownership after sudo mode
```

Use another port for one launch:

```bash
TWN_TOOLKIT_PORT=8443 ./twn start
```

If a privileged run leaves a root-owned server or instance files, run
`./twn recover`. It safely identifies this installation's server, requests sudo
when needed, repairs instance and updater metadata ownership, and starts the
toolkit as the invoking user.

## Privileged tools

- **DHCP Discover** binds UDP client port 68 on Linux and works with the scoped
  Linux service capabilities. macOS sends one Discover and captures matching
  Offers through BPF, so it needs persistent BPF read/write access but not a
  privileged port bind. Both backends report the elapsed response time for each
  unique matching Offer. Neither sends a DHCP Request or accepts a lease.
- **Packet Capture** and **Packet Replay** require packet/BPF access. Prefer
  scoped Linux service capabilities or administrator-managed macOS BPF access
  for the normal service account instead of elevating the entire application.
- Standard TFTP/FTP listener ports may need privileged bind permission. The
  default high ports avoid that requirement.

See [Autostart Service](docs/autostart-service.md),
[DHCP Discover](docs/dhcp-discover.md), [Packet Capture](docs/packet-capture.md),
and [Packet Replay setup](docs/packet-replay.md) for detailed platform steps.

## Recovery and reset

If every administrator is locked out:

```bash
./twn stop
./twn adminreset
./twn start
```

This resets users without deleting saved device profiles or API keys.

To remove saved profiles and credentials before sharing a clean source copy:

```bash
./twn stop
./twn reset-data
```

Review the prompt carefully. Datastore files and other operational instance
data are managed separately.

## Security reminder

The default private-network allowlist, authentication, and HTTPS are defense in
depth for a trusted internal deployment; they do not make the toolkit safe for
unrestricted internet exposure. Protect the host and `instance/`, restrict
listeners to necessary clients, prefer encrypted protocols, and use least-
privileged remote accounts.

For complete feature guidance, open **Help** in the toolkit or continue with:

- [README](README.md)
- [Automation architecture and operations](docs/automations.md)
- [Autostart service](docs/autostart-service.md)
- [DHCP Discover](docs/dhcp-discover.md)
- [Packet Capture](docs/packet-capture.md)
- [Packet Replay setup](docs/packet-replay.md)
- [Multicast Tester guide](docs/multicast.md)
