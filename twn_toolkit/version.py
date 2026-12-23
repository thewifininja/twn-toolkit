APP_VERSION = "0.28.0"

RELEASE_NOTES = (
    {
        "version": "0.28.0",
        "date": "2026-12-23",
        "title": "More reliable diagnostics and a clearer workspace",
        "summary": "Find tools more easily, keep troubleshooting context, recover interrupted work, and upgrade with safer runtime and database safeguards.",
        "groups": (
            {"title": "Workspace and cases", "items": (
                "Read headings, labels and navigation in a calmer interface font, with monospace retained for technical text and terminals. Existing palettes, layouts, density and text sizing remain available.",
                "Open tools by common search terms in any order; use Enter and arrow keys, and restore keyboard focus when closing mobile navigation.",
                "Start a case from Dashboard and launch permitted tools from its recording journal. Open the exact recorded result even when newer entries have moved it onto another journal page.",
                "Preserve note/report drafts and make safe journal handoff clearer; distinguish automatic recording from deliberate notes.",
            )},
            {"title": "Diagnostic and terminal workflows", "items": (
                "Compose Bulk SSH commands in a clearer three-step task flow, with consistent labels, collapsed individual overrides and explicit run review; keep draft intent when returning from review.",
                "Keep active diagnostic runs reachable before finished history, retain drafts across failures and clarify retries, cancellation and unconfirmed outcomes.",
                "Retain Bulk Transfer per-destination outcome evidence rather than implying success from worker completion; show retry and read-back boundaries.",
                "Improve Remote Terminal refresh, recovery and session continuity guidance, and preserve Automation drafts while creating reusable prerequisites.",
            )},
            {"title": "Reliability, deployment and compatibility", "items": (
                "Require Python 3.11 or newer. Existing format-1 installations use the independently verified runtime migration tool, which automatically handles the necessary intermediate stable releases for v0.11.0 and newer; preserve recovery points and the original runtime for rollback.",
                "Use verified WAL-aware SQLite migration backups and reject corrupt ledgers before mutation. New instance directories use private permissions; existing permissions are not rewritten.",
                "Keep Automation screens available when interface discovery is denied; capture checks still fail closed. Warn about stalled local distributed-worker progress without interrupting active jobs.",
                "Renew Agent client certificates on authenticated heartbeats, strengthen lifecycle locking, and distinguish incomplete Agent reports from GUI protocol mismatches.",
                "Update dependency pins and redirect/error handling for security and compatibility. Save drafts and finish live jobs and terminal sessions before upgrading; upgrade each host separately.",
                "Known upstream Pillow 13.0.0 low-severity ImageMath denial-of-service advisory CVE-2026-137940: Toolkit does not expose the affected operation. The dependency remains affected; a follow-up patch is planned once fixed stable artifacts are available.",
                "The experimental Remote Web pilot and further experimental hardening remain outside this stable release.",
            )},
        ),
    },
    {
        "version": "0.27.0",
        "date": "2026-10-16",
        "title": "Bulk SSH and Remote Terminal library workflows",
        "summary": "Build longer SSH scripts, preserve action drafts and run order, and manage terminal libraries across searches and pages.",
        "groups": (
            {"title": "Bulk SSH", "items": (
                "Remove command-count, command-length and summed-timeout preflight caps; retain per-command timeouts, configured worker deadlines, cancellation and output limits.",
                "Support quoted multiline commands, including FortiGate certificate pastes. This is not a general expect-script or heredoc interpreter.",
                "Save named copies from current edits, optionally include saved actions when copying a matrix, and use Save & add to run without starting SSH.",
                "Preserve action drafts while switching editors and retain assembled run order across saves and action renames. Align action fields and execution confirmation controls.",
            )},
            {"title": "Remote Terminal", "items": (
                "Retain selections across searches and pages in the current browser tab, with a review list and individual removal before applying bulk changes.",
                "Bulk-edit location, credentials, availability, network port, SSH trust and legacy settings, and MSO sharing. Unselected settings keep their existing values.",
                "Offer Rename, Move, Edit, owner-only Duplicate, and Delete from host and folder row menus. Moving one row preserves an existing bulk selection.",
                "Preserve ownership, private-object protection, credential dependencies and stale-MSO checks; rejected batches leave saved data unchanged.",
                "Keep the final rows and menus reachable in expanded connection lists, including Select mode, short windows and enlarged text.",
            )},
            {"title": "Upgrade", "items": (
                "Update urllib3 to 2.8.0 and Werkzeug to 3.1.9 for upstream security fixes; no new database schema or service changes. Upgrade Mainframe and Agents to use the new behavior on each execution target, then reload browser pages.",
                "Drafts and selections are page-local and do not survive a reload. Save drafts before upgrading; finish active jobs and terminal sessions before restarting an instance.",
                "Includes the existing DNS load-test case-report fix and retained DNS CSV exports from v0.26.1 and v0.26.2. Switch Loop Inspector remains experimental.",
            )},
        ),
    },
    {
        "version": "0.26.2",
        "date": "2026-09-14",
        "title": "CSV exports for saved DNS runs",
        "summary": "Download comparison results and load-test resolver statistics directly from completed DNS runs.",
        "groups": (
            {"title": "DNS result exports", "items": (
                "Add Export CSV beside completed DNS run controls, including existing retained runs without repeating DNS traffic.",
                "Export every comparison result across all pages, including labels, answers, errors and response times.",
                "Export one row per load-test resolver with counts, success rate, throughput, latency percentiles and response counts, plus run identity, timestamps and test settings.",
                "Preserve DNS tool permissions and run ownership; protect spreadsheet text against formula interpretation. Load tests retain summary statistics, not individual query samples.",
            )},
            {"title": "Upgrade", "items": (
                "Upgrade the instance holding the DNS run and reload the page. No database migration, dependency change or test rerun is required.",
                "Includes the v0.26.1 fix for case reports containing DNS load-test metrics; existing saved evidence remains intact.",
            )},
        ),
    },
    {
        "version": "0.26.1",
        "date": "2026-09-14",
        "title": "Case report recovery and FortiGate Fabric workflows",
        "summary": "Open existing DNS load-test case reports, investigate DHCP across your Fabric, and inspect switch loops experimentally.",
        "groups": (
            {"title": "Case reports", "items": (
                "Fix a report-rendering crash after DNS load tests and other metric-only results. Existing evidence is preserved: reopen the report without rerunning the test.",
            )},
            {"title": "FortiGate workflows", "items": (
                "Discover Security Fabric members and select gates by hostname for supported exports, AP and switch actions, ordering and wireless history.",
                "Investigate DHCP pools, interfaces, DNS servers, gateways, lease times, reservations and leases across a single gate or Fabric, grouped into expandable gate sections.",
                "Add experimental read-only Switch Loop Inspector with API inventory, optional bounded root-gate SSH diagnostics, STP/Loop Guard evidence and suspicious LLDP relationships. Coverage is incomplete; findings require operator review.",
            )},
            {"title": "Interface and compatibility", "items": (
                "Keep populated appliance profile-test history within Profiles; improve FortiGate task spacing, DHCP pagination and field spacing in Path MTU, Wake-on-LAN, DHCP Discover and Packet Replay.",
                "Upgrade Mainframe and Agents together before using Fabric jobs. No new database migration or dependency changes are required by this patch.",
                "Drain or cancel Fabric jobs before rolling back to older workers that do not understand target selection. DHCP inventory and Loop Inspector remain investigation tools, without remediation.",
            )},
        ),
    },
    {
        "version": "0.26.0",
        "date": "2026-09-11",
        "title": "Mainframe Synced Objects and responsive remote terminals",
        "summary": "Share tool libraries across your fleet, manage synchronization centrally, and stream terminal sessions locally or through an Agent.",
        "groups": (
            {"title": "Mainframe Synced Objects", "items": (
                "Opt saved objects into bidirectional fleet synchronization with stable identities, offline catch-up and centralized conflict review; existing objects remain local by default.",
                "Share Ping, DNS, NTP, Traceroute, TCP, Wake-on-LAN, SNMP and RADIUS lists, LLDP personas, FortiGate and FortiAuthenticator profiles, and Bulk SSH matrices with their actions.",
                "Share Global/Admins Only Remote Terminal folders, full paths, SSH/Telnet hosts and protected credentials; private objects and serial consoles stay local.",
                "Share required eligible credential and folder dependencies, retain offline changes, and distinguish local withdrawal from fleet deletion.",
                "Keep Automations, Certificates/PKI, cases and evidence, datastore content, SMTP and dashboard settings outside MSO scope.",
            )},
            {"title": "Mainframe workspace", "items": (
                "Organize administration into Connected Agents, MSO Objects and Settings, with tabs appropriate to the instance role.",
                "Search shared-object inventory, request synchronization, inspect Agent support and errors, and distinguish Mainframe acceptance from acknowledged Agent receipt.",
                "Show compact capability previews with a full list on hover, keyboard focus or tap; improve Save contrast and compact sharing controls across themes.",
            )},
            {"title": "Remote Terminal", "items": (
                "Stream keystrokes and output through an on-demand WebSocket and an outbound, certificate-authenticated Agent relay, outside the generic job queue.",
                "Detach hidden viewers while preserving their shells and recover retained output on return, without increasing ordinary Agent idle polling.",
                "Preserve ownership and access checks, bounded resources and ordered input without automatic retries; retain HTTP fallback for older peers or proxies without WebSocket support.",
            )},
            {"title": "Upgrade and recovery", "items": (
                "Upgrade Mainframe and Agents to v0.26.0 and reload open browser pages; numeric v0.25.1–v0.25.6 pilot builds can upgrade normally.",
                "Participating JSON libraries migrate to the MSO store while native terminal libraries retain their identities. Recovery points preserve matching code and instance data.",
                "Leaving a Mainframe preserves independent local copies; revocation blocks synchronization but does not remotely erase stored objects.",
            )},
        ),
    },
    {
        "version": "0.25.6",
        "date": "2026-09-11",
        "title": "Mainframe workspace and terminal streaming",
        "summary": "Organize Agent administration and MSO status, and stream terminal input and output on demand.",
        "groups": (
            {"title": "Mainframe", "items": (
                "Separate Connected Agents, MSO Objects and Settings using role-aware workspace tabs.",
                "Keep capability previews compact, with a full list available by hover, keyboard focus or tap.",
                "Search shared definitions, request synchronization, and distinguish accepted revisions from acknowledged Agent receipt.",
                "Report Agent MSO support, last exchange, sync errors and remote conflict counts centrally.",
            )},
            {"title": "Remote Terminal", "items": (
                "Stream keystrokes and output locally and through the existing authenticated outbound Agent connection.",
                "Stop terminal output polling while streaming; detach hidden viewers and catch up from retained output when returning.",
                "Preserve session ownership, access checks, scrollback, bounded connection capacity and input delivery without automatic retries.",
                "Retain HTTP compatibility for older Agents and browser proxies without WebSocket support.",
            )},
        ),
    },
    {
        "version": "0.25.5",
        "date": "2026-09-10",
        "title": "MSO tool libraries and terminal paths",
        "summary": "Share appliance profiles, RADIUS credentials, Bulk SSH libraries and eligible Remote Terminal objects bidirectionally.",
        "groups": (
            {"title": "Mainframe Synced Objects", "items": (
                "Share FortiGate and FortiAuthenticator profiles with protected credentials while keeping default selection local.",
                "Add RADIUS server/shared-secret and test-credential sharing.",
                "Sync Bulk SSH matrices, variables and their CLI actions as one versioned library without running commands.",
                "Sync Global/Admins Only Remote Terminal folders, full paths, SSH/Telnet hosts and credentials; keep private objects local.",
                "Protect dependent credentials, preserve native libraries on withdrawal, and resolve conflicts centrally with compact themed controls.",
            )},
        ),
    },
    {
        "version": "0.25.4",
        "date": "2026-09-10",
        "title": "Shared saved lists and SNMP credentials",
        "summary": "Extend MSO across saved network lists with stable credential dependencies.",
        "groups": (
            {"title": "Mainframe Synced Objects", "items": (
                "Share DNS, NTP, Traceroute, TCP scanner, Wake-on-LAN, SNMP and RADIUS lists and LLDP personas bidirectionally.",
                "Sharing an SNMP host also shares its credential by UUID; prevent removal while shared hosts depend on it.",
                "Protect credential secrets in saved objects, queued deliveries and conflicts, without displaying them in editors.",
                "Reuse the compact themed MSO switch and central permission-aware conflicts; hide operational MSO controls in standalone mode.",
                "Preserve legacy local lists, portable backups and Ping-only exchange with older participating builds.",
            )},
        ),
    },
    {
        "version": "0.25.3",
        "date": "2026-09-10",
        "title": "Readable Save actions and compact MSO controls",
        "summary": "Improve shared Save contrast and keep Ping profile sharing unobtrusive.",
        "groups": (
            {"title": "Interface", "items": (
                "Use readable shared Save colors across profile managers, including light themes and disabled controls.",
                "Place Ping's MSO checkbox beside the profile dropdown, showing status text only when attention is needed.",
                "Move Refresh profiles and conflict review into the profile actions menu, available even before selecting a profile.",
            )},
        ),
    },
    {
        "version": "0.25.2",
        "date": "2026-09-10",
        "title": "Consistent MSO action styling",
        "summary": "Match MSO navigation actions to the shared interface controls.",
        "groups": (
            {"title": "Interface", "items": (
                "Style MSO conflict links consistently with adjacent menu and navigation actions, including keyboard focus and mobile sizing.",
            )},
        ),
    },
    {
        "version": "0.25.1",
        "date": "2026-09-09",
        "title": "Mainframe Synced Objects: Ping pilot",
        "summary": "Share saved Ping profiles bidirectionally across a Mainframe fleet.",
        "groups": (
            {"title": "Saved profiles", "items": (
                "Opt individual Ping profiles into MSO; saved changes sync from any participating instance without starting a Ping run.",
                "Keep offline edits and resolve competing versions on the shared MSO conflicts page.",
                "Disable MSO anywhere to keep an independent local copy there and remove shared replicas when peers reconnect.",
                "Use stable object identities and durable background delivery; existing profiles remain local by default.",
            )},
        ),
    },
    {
        "version": "0.25.0",
        "date": "2026-09-08",
        "title": "Guided installation and reliable remote operations",
        "summary": "A full-screen installer, independent agent tabs, retained background work and consistent run history.",
        "groups": (
            {"title": "Installation and platform support", "items": (
                "Adds a full-screen installer with Back/Next navigation, detected OS, service-first location choices, searchable timezones and individually selected optional dependencies.",
                "Checks package managers and existing tools before applying a reviewed plan; uses native authorization for selected privileged operations and preserves unattended upgrades.",
                "Supports revisiting setup to enable a service, with explicit service-removal guidance when returning to manual startup.",
            )},
            {"title": "Remote workspaces and libraries", "items": (
                "Keeps Mainframe agent selection in each tab URL so the same login can work on different agents across tabs and devices.",
                "Preserves agent targeting through reloads, bookmarks, profile actions and retained responses, with existing access controls.",
                "Combines host and folder search in the Connections sidebar and places bounded folder and credential lookup in the controls where those choices are used.",
            )},
            {"title": "Background work and retained results", "items": (
                "Runs Bulk SSH, appliance changes, certificate operations and exports through supervised jobs with bounded input, cancellation and explicit recovery outcomes.",
                "Adds friendly Bulk SSH run names, progress and themed host results collapsed by default, with success, failure and unconfirmed outcomes.",
                "Standardizes Recent runs near page headings with collapsed history, names, status, timestamps and View actions; keeps current progress and cancellation visible.",
                "Handles invalid wireless-client display text in read-only exports with visible byte escapes and warnings, and corrects single-packet capture statistics.",
                "Hardens storage admission, export and preview bounds, retained history, worker recovery and protocol deadlines.",
            )},
            {"title": "Automation and upgrades", "items": (
                "Uses the full automation builder for new and existing workflows; removes Guided Automation setup while preserving existing definitions and redirecting old bookmarks.",
                "Retains verified bundle upgrades with matched code and instance recovery points. Upgrade Mainframe and Agents to the same release and reload open pages.",
            )},
        ),
    },
    {
        "version": "0.24.5",
        "date": "2026-09-08",
        "title": "Run history and automation interface",
        "summary": "Consistent themed run histories, clearer Bulk SSH results and direct access to the full automation builder.",
        "groups": ({"title": "Run history", "items": (
            "Uses a shared collapsed Recent runs panel near page headings, with names, status badges, timestamps and View actions.",
            "Keeps current-run progress, cancellation and certificate recovery visible separately from previous runs.",
            "Formats retained Bulk SSH runs with a themed progress summary and collapsed host rows with explicit success, failure and unconfirmed badges.",
        )}, {"title": "Automation", "items": (
            "Removes Guided Automation setup; use the full builder for new and existing workflows. Old setup bookmarks redirect to Automations.",
        )}),
    },
    {
        "version": "0.24.4",
        "date": "2026-09-08",
        "title": "Guided installation",
        "summary": "A terminal installer with service-first location guidance and individually selected dependencies.",
        "groups": ({"title": "Installation and diagnostics", "items": (
            "Adds a full-screen setup wizard with Back/Next navigation, automatic OS detection, searchable timezones, and a reviewed installation plan.",
            "Inventories optional tools including lsof, lldpd, tcpdump and traceroute, with package-manager checks and separate permission/daemon verification.",
            "Preserves unattended upgrades and existing settings; offers explicit service and macOS multicast setup through the existing helpers.",
        )},),
    },
    {
        "version": "0.24.3",
        "date": "2026-09-08",
        "title": "Independent agent tabs",
        "summary": "Work on different agents in separate tabs and devices using the same login.",
        "groups": ({"title": "Mainframe workspaces", "items": (
            "Keeps agent selection in each page URL, so switching one tab leaves other tabs and devices on their own targets.",
            "Preserves the target on reload, bookmarks, profile actions and per-agent appearance changes.",
            "Opens saved operation responses on their original agent with existing administrator and owner restrictions.",
        )},),
    },
    {
        "version": "0.24.2",
        "date": "2026-09-08",
        "title": "Connection library search",
        "summary": "Find hosts and folders in one place, and search saved choices where you use them.",
        "groups": ({"title": "Connection library", "items": (
            "Combines host and folder search in the Connections sidebar, including empty folders beyond the first page.",
            "Moves folder and credential lookup into their selection controls, preserving drafts and keeping searches independent.",
            "Keeps credential search beside the vault results with bounded pages and existing access restrictions.",
        )},),
    },
    {
        "version": "0.24.1",
        "date": "2026-09-08",
        "title": "Audit hardening and automation feedback",
        "summary": "Hardens finite jobs, storage and recovery boundaries, and improves retained operator results.",
        "groups": (
            {
                "title": "Reliable operations and retained results",
                "items": (
                    "Runs Bulk SSH, appliance changes, certificate operations and exports through supervised jobs with bounded inputs, cancellation and recovery outcomes.",
                    "Adds friendly Bulk SSH run names, timestamps and active-host progress, and makes recent appliance runs easier to find.",
                    "Preserves invalid wireless-client text bytes as visible escapes in read-only previews and exports, with an explicit warning.",
                    "Bounds source reads, export and preview storage, protocol admission and retained histories; corrects single-packet capture statistics.",
                ),
            },
        ),
    },
    {
        "version": "0.24.0",
        "date": "2026-09-03",
        "title": "Shared terminals, resilient agents, and interface automation",
        "summary": (
            "Makes distributed workspaces safer to operate, adds controlled "
            "sharing for Remote Terminal definitions, improves Arch Linux "
            "support, and introduces interface-address change automations."
        ),
        "groups": (
            {
                "title": "Resilient distributed workspaces",
                "items": (
                    "Adds an in-product restart action for distributed role changes and guarantees a Mainframe escape path when a selected agent becomes unavailable or returns to standalone mode.",
                    "Filters the top-bar instance selector to the local Mainframe and currently available agents while retaining complete agent inventory and administration on the Mainframe page.",
                    "Hardens transitions back to standalone operation so stale agent state cannot strand a Mainframe operator inside an unreachable remote workspace.",
                ),
            },
            {
                "title": "Shared Remote Terminal definitions",
                "items": (
                    "Adds Global, Admins Only, and Private availability to Remote Terminal folders, hosts, and credentials, including inherited visibility where appropriate.",
                    "Migrates existing definitions to Admins Only by default, preserving their contents while avoiding unintended disclosure to non-administrator accounts.",
                    "Corrects host-specific credential naming so separate hosts can reuse a credential label without first saving an inherited credential.",
                ),
            },
            {
                "title": "Interface-aware automation",
                "items": (
                    "Adds a network interface change trigger that detects stable IPv4 or IPv6 address changes and fires once per confirmed transition.",
                    "Offers live eligible interface choices in the automation editor, preserves temporarily missing selections, and keeps noisy virtual, loopback, link-local, and temporary addresses opt-in.",
                    "Stores per-automation baselines privately, initializes without a false alert, debounces transient changes, and retains bounded diagnostic evidence.",
                ),
            },
            {
                "title": "Linux compatibility and upgrade",
                "items": (
                    "Supports Arch and Omarchy serial-access service permissions and the Arch lldpd control-socket layout alongside existing Debian-family behavior.",
                    "Adds no Python dependency and retains the v0.9.0 direct-upgrade boundary; existing Remote Terminal definitions migrate automatically and no service reinstall is required for other installations.",
                    "Extends Ubuntu, macOS, Debian-style, and Arch-style regression coverage for the new distributed, visibility, platform, and automation behavior.",
                ),
            },
        ),
    },
    {
        "version": "0.23.0",
        "date": "2026-08-31",
        "title": "Distributed Mainframe and native agent workspaces",
        "summary": (
            "Adds secure Mainframe and agent roles so administrators can move "
            "between toolkit instances, operate each agent's native interface "
            "through an outbound tunnel, and retain standalone local operation."
        ),
        "groups": (
            {
                "title": "Mainframe and agent operation",
                "items": (
                    "Adds standalone, Mainframe, and agent roles while keeping every toolkit instance fully usable on its own; standalone remains the default.",
                    "Adds a per-user instance selector that preserves compatible paths, keeps remote profiles and interfaces authoritative, and stores an independent appearance for each selected agent.",
                    "Carries the remote agent's native web interface through concurrent outbound lanes, substantially improving Remote Terminal interaction while retaining durable remote jobs for orchestration.",
                ),
            },
            {
                "title": "Private trust and enrollment",
                "items": (
                    "Creates a private Mainframe CA and listener identity automatically, derives matching first-contact pairing codes, and requires administrator approval before issuing an agent certificate.",
                    "Requires mutual TLS for normal agent traffic, treats certificates rather than addresses as identity, and supports durable denial, revocation, audited removal, bounded requests, listener concurrency limits, and persistent enrollment throttling.",
                    "Keeps new enrollment closed by default and lets administrators open a one-minute-to-24-hour window without interrupting approved agents or pairings already in progress.",
                ),
            },
            {
                "title": "Network resilience and compatibility",
                "items": (
                    "Supports explicit listener interfaces, advertised DNS or IP certificate identities, and an ordered optional agent fallback URL without weakening hostname or CA verification.",
                    "Uses outbound-only agent connections with long polling at about three dormant heartbeat requests per minute; ordinary agent installations require no inbound firewall opening.",
                    "Adds no Python dependency and retains the v0.9.0 direct-upgrade boundary. The upgrade creates new distributed stores and automatically migrates per-user execution and appearance state; role changes require a toolkit restart but no service reinstall.",
                ),
            },
        ),
    },
    {
        "version": "0.22.2",
        "date": "2026-08-30",
        "title": "Osaka Jade and wide-screen layout resilience",
        "summary": (
            "Adds a complete Osaka Jade appearance palette and keeps wide "
            "touch-capable Chromium and Brave installations in the desktop "
            "workspace instead of misclassifying them as narrow mobile layouts."
        ),
        "groups": (
            {
                "title": "Osaka Jade appearance",
                "items": (
                    "Adds Osaka Jade as a saved dark appearance using Omarchy's mineral-black surfaces, jade accents, warm cream text, cyan depth color, and restrained status colors.",
                    "Integrates the palette with the top-bar picker, immediate client-side switching, browser theme color, floating surfaces, navigation chrome, shared controls, and every semantic component role.",
                    "Keeps primary actions, muted copy, warnings, errors, and raised panels readable while preserving the palette's terminal-first character across compact and comfortable density.",
                ),
            },
            {
                "title": "Wide touch-capable browser correction",
                "items": (
                    "Uses viewport width rather than mouse or touch capability to select desktop versus mobile navigation geometry, so a wide touchscreen laptop retains the full tiled workspace.",
                    "Prevents Chromium and Brave on Omarchy and similar Linux installations from opening the sidebar as a mobile overlay that clips or blocks the dashboard and tool links.",
                    "Preserves the existing phone and narrow-window navigation behavior, Focus expansion, accordion state, Favorites state, and responsive control sizing.",
                ),
            },
            {
                "title": "Upgrade and compatibility",
                "items": (
                    "Adds no Python dependency, database migration, saved-profile change, privileged-helper change, or service-layout change and retains the v0.9.0 minimum direct-upgrade boundary.",
                    "Requires no service reinstall from v0.22.1 and preserves every existing appearance preference; Osaka Jade remains opt-in while Tokyo Night stays the default.",
                    "Extends appearance regression coverage so future palettes must define the complete semantic variable contract and a matching client-side light or dark mode.",
                ),
            },
        ),
    },
    {
        "version": "0.22.1",
        "date": "2026-08-30",
        "title": "Resilient accordion navigation and unified Pi styling",
        "summary": (
            "Removes navigation dead ends and page overlap with an in-place "
            "accordion sidebar, preserves Favorites and Focus-mode behavior "
            "across navigation, keeps updated assets coherent, and finishes "
            "the Raspberry Pi networking workspace's shared theme geometry."
        ),
        "groups": (
            {
                "title": "Navigation without backtracking",
                "items": (
                    "Replaces category paging and Back links with in-place Fortinet Tools, Network Tools, Operations, and Administration accordions, keeping every top-level destination one click away.",
                    "Keeps one top-level category and one nested tool group open at a time, automatically reveals the active destination, and restores the operator's open category and subgroup on later pages.",
                    "Retains the searchable flat-results view, personal Favorites, active-tool highlighting, complete keyboard operation, and independently scrolling desktop and mobile navigation.",
                ),
            },
            {
                "title": "Focus, Favorites, and asset reliability",
                "items": (
                    "Expands Focus navigation as a real workspace tile instead of covering page content, then collapses it without closing the selected accordion or disabling its links.",
                    "Persists both the collapsed and expanded Favorites state, restores it before first paint to prevent page-load flashing, and improves the closed label's contrast in Flexoki Light and Toolkit Classic.",
                    "Revises browser asset URLs when static files change so updated sidebar JavaScript and CSS cannot be mixed with stale cached files after an upgrade or service restart.",
                ),
            },
            {
                "title": "Raspberry Pi theme consistency",
                "items": (
                    "Moves Raspberry Pi network runtime cards, adapter selectors, configuration panels, scan results, profile summaries, client groups, and table rows onto the shared squared theme geometry.",
                    "Preserves the existing hardware-bound Ethernet and Wi-Fi profile workflow, protected broker boundary, reachability confirmation, and automatic rollback behavior.",
                    "Keeps all Raspberry Pi network surfaces on the same palette, border, control, and responsive layout system used by the rest of TWN Toolkit.",
                ),
            },
            {
                "title": "Upgrade and compatibility",
                "items": (
                    "Adds no Python dependency, database migration, profile-format change, privileged-helper change, or service-layout change and retains the v0.9.0 minimum direct-upgrade boundary.",
                    "Requires no service reinstall when upgrading from v0.22.0; Raspberry Pi installations coming from an earlier release still need the v0.22.0 protected broker refresh with sudo ./twn service install.",
                    "Preserves saved appearance settings, navigation width, tool Favorites and ordering, profiles, automations, retained results, and existing platform service identifiers.",
                ),
            },
        ),
    },
    {
        "version": "0.22.0",
        "date": "2026-08-30",
        "title": "Tiled workspaces and resilient field networking",
        "summary": (
            "Introduces the themeable TWN Toolkit interface, makes diagnostic "
            "results the center of each tool workspace, reorganizes fleet SSH "
            "around reusable host matrices and runbooks, and expands Raspberry "
            "Pi wired and wireless network management."
        ),
        "groups": (
            {
                "title": "TWN identity and tiled interface",
                "items": (
                    "Rebrands the operator interface as TWN Toolkit with a terminal-style wordmark, bundled JetBrains Mono typography, squared shared geometry, theme-aware native controls, and no legacy dragon artwork.",
                    "Adds Tokyo Night, Catppuccin, Gruvbox, Flexoki Light, and Toolkit Classic palettes with compact or comfortable density, tiled or focus layouts, four text scales, and a user-adjustable navigation width.",
                    "Rebuilds the sidebar as a denser, searchable hierarchy with clearer Network Tools groups, reliable narrow-screen behavior, and the same active destination and favorites model across layouts.",
                ),
            },
            {
                "title": "Results-first tool workspaces",
                "items": (
                    "Collapses completed or active tool setup into a compact run bar and opens unchanged settings in a responsive side sheet, keeping Ping, DNS, NTP, Traceroute, TCP scanning, certificate inspection, and related results immediately visible.",
                    "Standardizes full-width tabs, saved-profile controls, dropdowns, upload fields, action rows, button geometry, pop-outs, dense traceroute hops, persistent iPerf3 results, and mobile terminal overflow across the toolkit.",
                    "Reorganizes SNMP, Bulk Transfer, Syslog, Multicast, LLDP, FortiGate, FortiAuthenticator, RADIUS, and iPerf3 around clearer staged or tabbed workflows without removing their existing operational options.",
                ),
            },
            {
                "title": "Reusable Bulk SSH runbooks",
                "items": (
                    "Makes each saved host matrix own its compatible CLI-action library, including per-host variables, descriptions, platform labels, command timeouts, and configuration-backup portability.",
                    "Builds each execution explicitly on the Run tab: operators add only the actions needed, arrange their order, review a signed representative plan, then enter per-run credentials before concurrent host execution.",
                    "Migrates v0.21.2 Stored Commandlets with embedded targets into reusable host matrices and independent CLI actions while preserving standalone legacy command sets as optional copy sources for Bulk SSH and Automation.",
                ),
            },
            {
                "title": "Raspberry Pi network roles and survivability",
                "items": (
                    "Adds simultaneous hardware-bound wired and Wi-Fi profiles, including Ethernet DHCP client, static IPv4, private DHCP plus NAT, disabled IPv4, multi-radio access points, Wi-Fi clients, and non-overlapping private subnet validation.",
                    "Tracks removable adapters by permanent hardware address, keeps missing profiles dormant, reconciles returning interfaces after hot-plug or boot, and reports managed wireless and wired clients without making optional telemetry a requirement.",
                    "Requires Raspberry Pi installations to refresh the protected service once with sudo ./twn service install so broker protocol v2 is installed; other platforms require no service reinstall.",
                ),
            },
            {
                "title": "Upgrade and compatibility",
                "items": (
                    "Adds no Python dependency or database-schema migration and keeps the standard v0.9.0 minimum direct-upgrade boundary; no stepped release is required.",
                    "Maps the retired compact workspace layout to tiled, preserves saved appearance values and reusable profiles, and retains existing reverse-domain service identifiers so installed macOS services continue upgrading in place.",
                    "Commits JSON profile changes through crash-safe atomic replacement and verifies that an interrupted v0.21.2 Bulk SSH migration can be retried without losing or duplicating saved work.",
                ),
            },
        ),
    },
    {
        "version": "0.21.2",
        "date": "2026-08-28",
        "title": "Resilient terminals and timed DHCP Offers",
        "summary": (
            "Makes persistent terminal recovery fast and predictable across "
            "long-running sessions, keeps terminal controls clear of live "
            "output, and reports Discover-to-Offer response time for every "
            "captured DHCP reply."
        ),
        "groups": (
            {
                "title": "Fast persistent-terminal recovery",
                "items": (
                    "Reconnects an active Remote Terminal from an owner-scoped rendered checkpoint and exact output cursor, then applies only newer delivery-journal output before resuming live polling.",
                    "Decouples live delivery from the retained transcript so reaching the 100 MiB transcript ceiling never freezes an active SSH, Telnet, or serial-console session.",
                    "Keeps up to 100,000 compact interactive lines with viewport-only rendering, preserves the complete bounded transcript for download and evidence, and accelerates replay when a checkpoint is unavailable.",
                ),
            },
            {
                "title": "Natural terminal focus and scrollback",
                "items": (
                    "Preserves typing focus while long-running device output arrives and returns a scrolled-up operator to the live cursor as soon as they type.",
                    "Lets an operator inspect historical output without new data forcing the view downward, with an explicit Jump to live action when newer output is waiting.",
                    "Moves typing state and Jump to live into a compact responsive bar below the terminal so neither can cover device output or the active prompt on desktop or mobile.",
                ),
            },
            {
                "title": "DHCP Offer timing",
                "items": (
                    "Reports the elapsed Discover-to-Offer response time for each unique DHCP server and offered-address pair without requesting or accepting a lease.",
                    "Uses monotonic exchange timing on Linux and packet-capture timestamps on macOS while retaining the existing bounded, transaction-matched discovery behavior.",
                    "Carries first- and slowest-Offer timing into activity, administrative audit summaries, active-case journal results, and generated case reports.",
                ),
            },
            {
                "title": "Upgrade and compatibility",
                "items": (
                    "Adds no Python dependency, database migration, profile-format change, privileged-helper change, or service-layout change.",
                    "Requires no service reinstall on macOS, Linux, or Raspberry Pi installations; the normal verified in-app or CLI upgrade is sufficient.",
                    "Keeps the standard v0.9.0 minimum direct-upgrade boundary; no stepped release is required.",
                ),
            },
        ),
    },
    {
        "version": "0.21.1",
        "date": "2026-08-21",
        "title": "Reliable Linux LLDP service access",
        "summary": (
            "Repairs LLDP Lab observation and local-daemon control for hardened "
            "systemd installations while preserving the toolkit's unprivileged "
            "service boundary."
        ),
        "groups": (
            {
                "title": "Scoped lldpd control access",
                "items": (
                    "Detects the package-owned execution and control-socket groups used by Linux lldpcli installations and adds only those groups to the toolkit systemd service.",
                    "Keeps NoNewPrivileges, the normal service account, and the existing bounded network capabilities intact instead of elevating the web application or weakening the unit.",
                    "Supports Debian and Raspberry Pi OS packaging where lldpcli normally relies on a setuid transition to the _lldpd account that NoNewPrivileges correctly suppresses.",
                ),
            },
            {
                "title": "Actionable detection and recovery",
                "items": (
                    "Discovers lldpcli in standard Linux sbin locations even when the current account cannot execute it, allowing the LLDP Lab to distinguish a permission problem from a missing installation.",
                    "Shows the exact scoped service reinstall command when the daemon exists but its local control socket is inaccessible.",
                    "Applies the LLDP groups automatically during future Linux service installations whenever lldpcli is already installed.",
                ),
            },
            {
                "title": "Upgrade and compatibility",
                "items": (
                    "Requires existing Linux service installations that use LLDP Lab to run sudo ./twn service install --network-capabilities once after upgrading so the root-owned systemd unit receives the repaired group list.",
                    "Changes no Python dependency, database schema, profile format, Raspberry Pi network configuration, or macOS LaunchDaemon behavior.",
                    "Keeps the standard v0.9.0 minimum direct-upgrade boundary; no stepped release is required.",
                ),
            },
        ),
    },
    {
        "version": "0.21.0",
        "date": "2026-08-20",
        "title": "LLDP observation and controlled link-layer emulation",
        "summary": (
            "Adds a capture-led LLDP laboratory for observing neighbors, "
            "building reusable device identities, and running bounded, "
            "interface-specific switch-behavior tests."
        ),
        "groups": (
            {
                "title": "Interface-scoped LLDP observation",
                "items": (
                    "Uses the host lldpd service to decode neighbors by local interface, including chassis and port identity, management addresses, capabilities, VLAN information, and advertised LLDP-MED policy.",
                    "Retains an operator-requested neighbor snapshot as timestamped JSON evidence while a case actively records.",
                    "Lets an operator place local lldpd into receive-only mode on one interface outside an emulation session, then restore normal receive-and-transmit behavior explicitly.",
                ),
            },
            {
                "title": "Capture-led reusable personas",
                "items": (
                    "Imports LLDP identities from a bounded classic-PCAP upload or a compatible PCAP selected from Local Datastore, groups repeated advertisements by speaker, and requires review before saving or transmitting.",
                    "Preserves the observed Ethernet source, chassis and port identifier subtypes, standard LLDP fields, and bounded organizational TLVs so a saved persona can reproduce the captured identity faithfully.",
                    "Provides editable generic endpoint, VoIP phone, and bridge templates plus reusable saved personas that can be duplicated without tying them to one transmit interface.",
                ),
            },
            {
                "title": "Bounded and reversible emulation",
                "items": (
                    "Previews the exact Ethernet LLDP frame and requires an explicit authorization acknowledgement before transmitting on the selected interface.",
                    "Limits each interface to one 1-to-60-minute session with a 1-to-120-second interval, optionally silences the host lldpd identity during the test, and sends a TTL-zero shutdown PDU when the session stops normally.",
                    "Restores the prior lldpd port state after emulation and records bounded lifecycle summaries and evidence when a case actively records.",
                ),
            },
            {
                "title": "Operational polish and compatibility",
                "items": (
                    "Adds toolkit.version to startup automation templates so webhook, email, and Syslog announcements can include the running toolkit release.",
                    "Detects whether a Raspberry Pi systemd service already retains bounded network capabilities and shows the exact safe reinstall command without silently removing those permissions.",
                    "Keeps the normal v0.9.0 minimum upgrade boundary, adds no Python dependency or database migration, and reuses the existing Linux network-capability and macOS BPF permission models for raw LLDP transmission.",
                ),
            },
        ),
    },
    {
        "version": "0.20.0",
        "date": "2026-08-20",
        "title": "Raspberry Pi networking and fleet Ping visibility",
        "summary": (
            "Turns Raspberry Pi installations into safely managed wireless "
            "edge appliances and adds denser, configurable Ping views for "
            "monitoring large target groups."
        ),
        "groups": (
            {
                "title": "Raspberry Pi wireless network roles",
                "items": (
                    "Detects Raspberry Pi hardware through its device-tree identity and adds a dedicated System Settings workspace only on supported hosts.",
                    "Configures NAT access points with private DHCP/DNS service, untagged or 802.1Q VLAN-backed Layer-2 bridges, and Wi-Fi client connections through NetworkManager.",
                    "Exposes adapter, Ethernet uplink, regulatory country, SSID, band, channel, and WPA2/WPA3 Personal settings while retaining the parent Ethernet management path for tagged bridges.",
                ),
            },
            {
                "title": "Enterprise Wi-Fi client support",
                "items": (
                    "Joins PEAP-MSCHAPv2 networks with encrypted write-only credentials and server-certificate validation through the system trust store or an uploaded CA certificate.",
                    "Allows an explicit, risk-labeled choice to disable PEAP server validation when a deployment cannot yet provide a usable certificate.",
                    "Joins EAP-TLS networks with validated PKCS#12 material or a matching client certificate and encrypted private key; enterprise authentication remains client-only and is never offered for hosted access points.",
                ),
            },
            {
                "title": "Safe privileged application and recovery",
                "items": (
                    "Routes network changes through a root-owned, request-validating NetworkManager broker that accepts only the configured toolkit service account over an owner-only Unix socket.",
                    "Creates a NetworkManager checkpoint before Apply or Disable and automatically restores prior profiles, radio state, country, and active connections unless the operator confirms the change within two minutes.",
                    "Keeps recovery independent of the browser and web process, records administrative audit events, and preserves Raspberry Pi network state in complete recovery points while excluding it from portable configuration backups.",
                ),
            },
            {
                "title": "Dense and portable Ping results",
                "items": (
                    "Adds small, medium, and large response-time graphs plus a compact status grid that classifies every target as healthy, degraded, or down.",
                    "Defines degradation with editable rolling one-minute packet-loss, average-latency, and jitter thresholds stored with Ping profiles and live sessions; a failed latest probe is always shown as down.",
                    "Previews recent history from grid targets on hover, keyboard focus, or touch and opens a synchronized standalone results window while configuration remains in the main workspace.",
                ),
            },
            {
                "title": "Upgrade and compatibility boundary",
                "items": (
                    "Supports a direct verified upgrade from every release accepted by the standard v0.9.0 minimum bundle boundary; no stepped release is required.",
                    "Requires existing Raspberry Pi service installations to run sudo ./twn service install once after upgrade so the root-owned networking broker matches the new application; other platforms keep their existing service layout.",
                    "Adds no Python dependency or database migration and preserves existing Ping profiles through backward-compatible default health thresholds.",
                ),
            },
        ),
    },
    {
        "version": "0.19.4",
        "date": "2026-08-17",
        "title": "Remote serial console access",
        "summary": (
            "Extends Remote Terminal to locally attached serial consoles so "
            "operators can recover and configure network equipment even when "
            "it has no working network connection."
        ),
        "groups": (
            {
                "title": "USB and Bluetooth serial consoles",
                "items": (
                    "Discovers supported USB UART, operating-system-paired Bluetooth serial, and other local console devices on macOS and Linux without requiring operators to enter device paths manually.",
                    "Adds Console alongside SSH and Telnet in Quick Connect and saved connection libraries, with baud rate, data bits, parity, stop bits, and flow-control settings.",
                    "Keeps console interaction inside the same natural browser terminal with keyboard input, paste, mobile controls, resize, pop-out windows, reconnectable sessions, and retained scrollback.",
                ),
            },
            {
                "title": "Persistent evidence-backed field access",
                "items": (
                    "Reuses Remote Terminal session persistence so another browser can reconnect to an active physical console without losing its place.",
                    "Supports scrollback downloads, Datastore retention, and automatic bounded transcript evidence while a collaborative case is actively recording.",
                    "Documents a Raspberry Pi field workflow that combines serial console access with the existing startup automation and Discord webhook announcement capabilities.",
                ),
            },
            {
                "title": "Stable identity and exclusive ownership",
                "items": (
                    "Identifies adapters by USB metadata and serial number when available, allowing saved definitions to follow the same hardware when its operating-system device path changes.",
                    "Allows only one active toolkit session to own a physical adapter at a time across users and web workers, preventing interleaved input and corrupted output.",
                    "Shows detached, inaccessible, or busy devices without exposing another operator's session details and requires the host operating system to pair Bluetooth devices first.",
                ),
            },
            {
                "title": "Upgrade compatibility",
                "items": (
                    "Adds the pinned pyserial 3.5 runtime dependency and installs it through the normal verified upgrade and restart workflow.",
                    "Adds backward-compatible optional console metadata to Remote Terminal connection and session databases while preserving existing SSH and Telnet libraries, credentials, sessions, cases, and scrollback.",
                    "Requires the toolkit service account to have read and write access to serial device nodes; Linux installations commonly provide this through the dialout group, while macOS uses callout devices under /dev/cu.*.",
                ),
            },
        ),
    },
    {
        "version": "0.19.3",
        "date": "2026-08-14",
        "title": "Reliable first-start schema migration",
        "summary": (
            "Serializes Remote Terminal library migration across concurrent "
            "web workers so direct upgrades complete cleanly on their first "
            "validated start."
        ),
        "groups": (
            {
                "title": "Concurrent startup is migration-safe",
                "items": (
                    "Runs Remote Terminal saved-library schema inspection and alteration inside one immediate SQLite transaction so only one Gunicorn worker can migrate the database at a time.",
                    "Prevents simultaneous first-start workers from both adding the credential_mode column and crashing one worker with a duplicate-column error.",
                    "Keeps the existing migration idempotent for new installations and libraries that were already upgraded successfully.",
                ),
            },
            {
                "title": "Direct upgrade and rollback safety",
                "items": (
                    "Supports a direct v0.19.0 or v0.19.1 to v0.19.3 systemd CLI transition; no intermediate v0.19.2 installation is required.",
                    "Retains the v0.19.2 detached-worker, validation-handoff, failed-target diagnostics, and automatic rollback protections.",
                    "Adds deterministic concurrent-start regression coverage using separate database connections so the production worker boundary is exercised.",
                ),
            },
            {
                "title": "Compatibility",
                "items": (
                    "Changes no dependency, service definition, profile format, native helper, capability, or operating-system configuration.",
                    "Uses the same backward-compatible Remote Terminal library column introduced in v0.19.1; this patch changes only how concurrent processes coordinate its creation.",
                    "Allows existing v0.19.2 installations to use the normal in-app or CLI upgrade workflow.",
                ),
            },
        ),
    },
    {
        "version": "0.19.2",
        "date": "2026-08-14",
        "title": "Reliable systemd upgrade handoffs",
        "summary": (
            "Keeps service-managed upgrades alive through the intentional "
            "restart boundary and preserves target diagnostics when automatic "
            "rollback is required."
        ),
        "groups": (
            {
                "title": "Upgrade workers survive the service stop",
                "items": (
                    "Removes inherited systemd and launchd service-control state from detached upgrade workers so an intentional web stop creates the durable managed pause instead of being treated as a failed service unit.",
                    "Prevents systemd KillMode=mixed from terminating the in-app updater with the service cgroup before its recovery point, installation, validation, and final status work complete.",
                    "Retains ordinary manual starts, restarts, backups, rollback, and macOS direct-launchd lifecycle behavior.",
                ),
            },
            {
                "title": "Deterministic validation handoff",
                "items": (
                    "Keeps an active upgrade pause intact if the OS service supervisor restarts and avoids stopping a validation process set that is intentionally running outside that supervisor.",
                    "Starts target validation directly when a prepared reload helper is already active, even if systemd or launchd briefly republishes its launcher PID between withholding passes.",
                    "Continues to finalize status, audit evidence, staged-file cleanup, and the operation lock before the OS-managed launcher loads the finalized twn script from disk.",
                ),
            },
            {
                "title": "Rollback diagnostics and compatibility",
                "items": (
                    "Preserves bounded target status and process logs under the owner-only .twn-upgrades/diagnostics directory before restoring the matched recovery point, so the failed generation is not erased by rollback.",
                    "Requires existing v0.19.0 or v0.19.1 systemd installations to perform this one hotfix upgrade through ./twn upgrade --version 0.19.2 --yes; later in-app upgrades use the corrected worker environment.",
                    "Introduces no dependency, database migration, profile-format, service-definition, capability, native-helper, or operating-system configuration change.",
                ),
            },
        ),
    },
    {
        "version": "0.19.1",
        "date": "2026-08-14",
        "title": "Flexible remote access and safer bulk SSH",
        "summary": (
            "Extends the Remote Terminal into an organized SSH and Telnet "
            "workspace and lets operators recover a changed Bulk SSH host key "
            "without repeating successful work."
        ),
        "groups": (
            {
                "title": "SSH and Telnet Remote Terminal",
                "items": (
                    "Adds persistent interactive Telnet sessions alongside SSH while keeping optional Telnet credentials server-side until the operator explicitly sends the username or password after the device prompts.",
                    "Adds paste, Ctrl+Y, and directional mobile controls, prevents background refreshes from stealing focus or scrolling the page, and keeps live sessions usable from multiple browser devices.",
                    "Automatically retains bounded terminal transcripts only while a case is actively recording; paused cases receive no automatic journal entry or evidence file.",
                ),
            },
            {
                "title": "Organized connection libraries",
                "items": (
                    "Lets folders provide an inherited shared credential to descendant folders and hosts, with nearest-ancestor inheritance, explicit overrides, and stop-inheritance boundaries.",
                    "Adds atomic multi-select moves and credential changes plus reviewed paste or CSV imports of up to 1,000 hosts that default to folder credential inheritance.",
                    "Makes the connection explorer collapsible and width-resizable, makes the terminal height resizable, persists both preferences in the browser, and keeps deeply nested connection trees readable.",
                    "Includes folder credential behavior and expanded host metadata in encrypted configuration backup review, import, and rollback.",
                ),
            },
            {
                "title": "Recoverable Bulk SSH results",
                "items": (
                    "Recognizes host-key mismatches, presents the saved and newly offered fingerprints for independent verification, and requires explicit confirmation before replacing a trusted identity.",
                    "Replays the exact signed command plan against only the recovered host and updates that result in place, preserving successful output from every other host.",
                    "Wraps long SSH errors within their result cards and adds Expand all and Collapse all controls for large result sets.",
                ),
            },
            {
                "title": "Upgrade compatibility",
                "items": (
                    "Preserves existing SSH hosts, credentials, folders, sessions, cases, and configuration backups while adding optional protocol and inheritance metadata with backward-compatible defaults.",
                    "Requires no dependency, database migration, installer, service-topology, native-helper, or operating-system configuration change; a normal verified upgrade and process restart are sufficient.",
                ),
            },
        ),
    },
    {
        "version": "0.19.0",
        "date": "2026-08-13",
        "title": "Collaborative investigations and portable operations",
        "summary": (
            "Turns troubleshooting into a shared, evidence-backed workflow with "
            "persistent remote shells and broad, inspect-first configuration "
            "portability across toolkit installations."
        ),
        "groups": (
            {
                "title": "Shared investigation cases",
                "items": (
                    "Adds durable cases with a toolkit-wide recording banner, quick operator notes, immutable attributed journal events, managed evidence, selectable reports, compact PDFs, and downloadable evidence packages.",
                    "Lets an owner invite collaborators into the same open case so multiple operators can run tools, add notes, and contribute evidence simultaneously while ownership controls case state, membership, and report presentation.",
                    "Captures finite diagnostics and lifecycle-based Ping, SNMP bandwidth, packet-capture, iPerf3, and Remote Terminal work with bounded summaries and original evidence instead of flooding the timeline with samples or terminal bytes.",
                    "Exports complete portable case archives for verified cross-instance import and non-destructively merges an accessible closed case into the owner's current open case while preserving attribution, timestamps, hashes, and source lineage.",
                    "Reopens closed cases in paused mode for intentional follow-up work and keeps report selection editable without mutating the source journal or evidence library.",
                ),
            },
            {
                "title": "Persistent Remote Terminal",
                "items": (
                    "Adds interactive browser SSH terminals with natural keyboard input, paste, resize, retained scrollback, reconnectable sessions, multiple sessions to one host, renameable tabs, pop-out windows, and explicit stop controls.",
                    "Organizes reusable hosts in a folder tree, stores encrypted shared credentials separately from host definitions, supports host-specific credentials, and keeps Quick Connect temporary.",
                    "Lets operators view, download, delete, or save completed scrollback to the Datastore and automatically or explicitly attach a sanitized bounded transcript to an open case.",
                    "Keeps owner-scoped sessions alive independently of a browser tab within bounded concurrency, idle, lifetime, and retention limits.",
                ),
            },
            {
                "title": "Cohesive responsive interface",
                "items": (
                    "Extends the shared full-width workspace, tab placement, spacing, nested-card, form, menu, action, and mobile behavior across investigations, Remote Terminal, backups, and the remaining toolkit routes.",
                    "Reorganizes Network Tools by function, removes the ambiguous Multi-Host section, renames Multi-Ping to Ping, Multi-SSH to Bulk SSH, and Multi-Transfer to Bulk Transfer, and reserves sidebar icons for top-level destinations and categories.",
                    "Uses compact terminal session rows, consistent button hierarchy, unobtrusive folder menus, and responsive layouts that avoid clipped actions or horizontal document overflow.",
                ),
            },
            {
                "title": "Inspect-first configuration portability",
                "items": (
                    "Expands configuration backups to reusable Fortinet, network, automation, Remote Terminal, access, dashboard, email, timezone, and certificate-automation groups while explicitly excluding instance identity, runtime history, cases, datastore content, and issued key material.",
                    "Introduces a versioned manifest, mandatory encryption for secret-bearing exports, temporary encrypted staging, a two-step review-and-import workflow, balanced per-group change previews, and explicit Remote Terminal owner mapping.",
                    "Supports Combine and Replace semantics per group, validates data before applying it, and rolls every selected group back atomically if any import fails.",
                    "Continues to accept legacy v1 backups and names the failing group in import errors instead of exposing a contextless internal exception.",
                ),
            },
            {
                "title": "Upgrade compatibility",
                "items": (
                    "Applies numbered transactional migrations for the new investigation collaboration and transfer metadata while preserving existing cases, profiles, automation data, terminal history, and operator accounts.",
                    "Requires no dependency, installer, service-topology, native-helper, or operating-system configuration change; a normal verified upgrade and process restart are sufficient.",
                    "Carries forward the v0.18.1 macOS launchd HTTPS relay repair and the v0.18.0 reusable workspace and duplication behavior.",
                ),
            },
        ),
    },
    {
        "version": "0.18.1",
        "date": "2026-08-11",
        "title": "Reliable macOS service update checks",
        "summary": (
            "Restores HTTPS release discovery and other outbound HTTP clients "
            "for launchd-managed macOS installations using the protected TCP "
            "relay."
        ),
        "groups": (
            {
                "title": "macOS relay compatibility",
                "items": (
                    "Recognizes when Python is using the broker's local Unix relay endpoint and safely absorbs the TCP_NODELAY request made by the standard HTTPS client instead of applying a TCP-only option to an AF_UNIX socket.",
                    "Applies TCP_NODELAY inside the native helper to the actual remote TCP connection, preserving the intended socket behavior at the correct side of the relay.",
                    "Restores release checks, verified bundle downloads, and other HTTP-based integrations in direct launchd jobs while leaving manual startup, Linux, and non-brokered sockets unchanged.",
                ),
            },
            {
                "title": "Upgrade and verification",
                "items": (
                    "Works with the helper already installed by v0.17.0 or v0.18.0, so manually uploading the official v0.18.1 bundle or running ./twn upgrade --bundle restores update access without requiring a service reinstall first.",
                    "Refreshes the bundled universal arm64/x86_64 helper; running sudo ./twn service install after the code upgrade installs that helper-side TCP tuning but is not required for the compatibility repair itself.",
                    "Adds a production-shaped HTTPS regression through a real AF_UNIX relay descriptor and verifies the path on Python 3.12, 3.13, and 3.14, alongside the native bidirectional relay harness.",
                ),
            },
        ),
    },
    {
        "version": "0.18.0",
        "date": "2026-08-11",
        "title": "Cohesive workspaces and reusable duplication",
        "summary": (
            "Unifies the toolkit around one responsive workspace system and "
            "lets operators duplicate saved configuration instead of rebuilding "
            "profiles, automation definitions, and certificate records by hand."
        ),
        "groups": (
            {
                "title": "One interface system",
                "items": (
                    "Uses shared tabs-first workspace chrome for Automation, System Settings, Updates, Recovery, Profile Backups, and Certificate Automation so peer navigation remains in one predictable location.",
                    "Applies one full-width page model and top-level spacing rhythm across the toolkit, removing narrow tool-page caps and inconsistent gaps that caused DNS and other action rows to wrap prematurely.",
                    "Reorganizes saved network-tool configuration into the same compact manager pattern, while multi-record Fortinet, certificate, and access-profile pages share expandable libraries, create rows, record cards, and action placement.",
                    "Standardizes nested-section boundaries, buttons, menus, panels, form layouts, empty states, and mobile stacking in both light and dark themes without hiding advanced controls.",
                    "Keeps tab navigation first, horizontally scrollable, and free of document overflow from wide desktop layouts through tablet, phone, and 320-pixel compact views.",
                ),
            },
            {
                "title": "Duplicate instead of rebuild",
                "items": (
                    "Duplicates FortiGate, FortiAuthenticator, and custom access profiles with collision-safe Copy names while preserving the source as an independent record.",
                    "Duplicates saved Ping, DNS, NTP, Traceroute, TCP Port Scanner, RADIUS, SNMP, and Wake-on-LAN configuration through one shared profile-manager interaction.",
                    "Duplicates Certificate Automation credentials, AD CS servers, and certificate templates without rendering stored secrets back into the browser.",
                    "Duplicates reusable schedules, conditions, actions, and complete automations, plus individual schedule rules and action-pipeline stages while editing.",
                    "Records server-side duplication in the sanitized audit ledger and subjects every new endpoint to the same access checks as its parent workflow.",
                ),
            },
            {
                "title": "Compatibility and quality",
                "items": (
                    "Retains existing configuration files, encrypted secrets, automation databases, routes, and backup formats without a schema migration or service reinstall.",
                    "Adds regression coverage for duplicate naming, secret handling, endpoint permissions, reusable page chrome, saved-profile behavior, full-width layouts, spacing, and responsive controls.",
                ),
            },
        ),
    },
    {
        "version": "0.17.0",
        "date": "2026-08-10",
        "title": "Protected macOS networking and safe recovery",
        "summary": (
            "Restores CIDR-free SSH and other local TCP workflows for macOS "
            "services through a bounded connector, while making upgrades and "
            "service removal safe across the new launchd layout."
        ),
        "groups": (
            {
                "title": "Least-privilege macOS networking",
                "items": (
                    "Keeps Gunicorn, automation, SSH authentication, commands, credentials, transfers, and toolkit data under the configured non-root service account while a small native LaunchDaemon performs outbound TCP connection setup and opaque relay as root.",
                    "Clears supplemental groups and runs only a fixed, bounded bidirectional copy loop over an owner-only Unix socket without parsing, logging, persisting, authenticating, or executing application traffic.",
                    "Returns a local relay endpoint to Python so background Paramiko traffic remains in the root-created network flow instead of relying on a transferred remote descriptor that macOS still attributes to the receiving worker.",
                    "Closes a half-closed relay after five seconds without real I/O progress, excludes inactive descriptors from polling so repeated macOS hangup events cannot spin a root child, and restores default termination signals in per-connection children.",
                    "Explicitly closes sockets that Paramiko marks inactive after a failed banner, and covers the relay hangup edge case with a native remote-close regression harness.",
                    "Allows 15 seconds for an SSH server banner and retries one pre-authentication banner failure with a fresh bounded connection across SSH collection, SFTP, and SCP.",
                    "Requires one service reinstall after upgrading any existing macOS v0.16.10-v0.17.0 candidate so the corrected privileged helper is replaced; the web application and workers remain unprivileged.",
                    "Preserves existing manual startup and Linux behavior; neither path installs or uses the macOS connector.",
                ),
            },
            {
                "title": "Scheduler and service reliability",
                "items": (
                    "Runs macOS web, automation, supervisor, and transfer workers as direct unprivileged LaunchDaemons while retaining a stable unprivileged coordinator for pause, resume, upgrade, rollback, and recovery handoffs.",
                    "Invokes scheduled packet capture through its absolute bounded helper path, so ping, calendar, startup, and other background triggers no longer depend on the scheduler's current directory.",
                    "Waits for the previous launchd generation to leave the system domain and automatically retries one partial bootstrap, avoiding the transient input/output failure observed during production service reinstallation.",
                    "Retains focused Local Network Privacy diagnostics and the administrator-controlled CIDR exception only as an explicit fallback.",
                ),
            },
            {
                "title": "Verified recovery and clean removal",
                "items": (
                    "Creates every top-level SQLite recovery copy through SQLite's online backup API, consolidates WAL state, and requires quick-check integrity on the live source and completed snapshot before accepting the recovery point.",
                    "Rechecks recovery-point databases after manifest verification so a hash-matched but malformed database cannot be restored during automatic rollback.",
                    "Records only the failed installer stage and exit status when installation fails, preserving actionable diagnostics without retaining pip output or possible repository credentials.",
                    "Recovers direct launchd workers whose PID marker is lost during validation handoff or restart by finding only exact-instance worker commands, terminating the untracked generation, and waiting for launchd to create a fresh marker-owning process.",
                    "Removes all direct worker and coordinator property lists, the root connector job, helper executable, Unix socket, and launchd activation state during service uninstall, even if the coordinator property list is already missing.",
                    "Retains user data, profiles, captures, databases, certificates, audit records, and service logs during service removal.",
                ),
            },
            {
                "title": "Candidate history",
                "items": (
                    "Supersedes the unpublished v0.16.8 through v0.16.11 production candidates and incorporates the evidence gathered from scheduled PCAP, five-switch SSH, direct launchd, descriptor handoff, root-retained relay, and rollback testing.",
                    "Records the final descriptor-only production failure: Terminal-side raw and Paramiko probes succeeded, while the background scheduler lost all five SSH banners until the remote stream stayed in the helper-owned flow.",
                    "Updates cryptography to 50.0.0 to remediate PYSEC-2026-3552, identified by the release-candidate dependency audit.",
                    "Uses a minor version because the persistent macOS service topology and bounded privileged connection boundary are new operational architecture, not a patch-only correction.",
                ),
            },
        ),
    },
    {
        "version": "0.16.11",
        "date": "2026-08-10",
        "title": "Reliable protected macOS networking",
        "summary": (
            "Adds a bounded root TCP connector and reliable descriptor adoption for "
            "macOS services after production proved that Local Network Privacy still "
            "denies a LaunchDaemon configured with an unprivileged UserName."
        ),
        "groups": (
            {
                "title": "Reliable socket handoff",
                "items": (
                    "Adopts the connector-provided socket descriptor directly instead of duplicating it over a placeholder socket, preserving the live TCP stream and its SSH protocol banner on production macOS.",
                    "Adds regression coverage for direct descriptor ownership, SCM_RIGHTS transfer, and bidirectional traffic over a real TCP connection while retaining the existing bounded protocol and caller checks.",
                    "Requires only the normal code upgrade from the v0.16.10 production candidate; the already-installed root helper and LaunchDaemon are unchanged and do not need another service install.",
                ),
            },
            {
                "title": "Least-privilege local networking",
                "items": (
                    "Installs a small native root LaunchDaemon that performs only outbound TCP connection setup, accepts requests solely from the configured service UID over an owner-only Unix socket, and passes each connected descriptor back to the requesting process.",
                    "Keeps Gunicorn, automation, SSH authentication, commands, credentials, output handling, transfer clients, and every other toolkit workflow under the normal service account; the connector never receives application credentials or executes toolkit actions.",
                    "Routes shared Python TCP socket creation through the connector in managed macOS workers so SSH, the TCP scanner, certificate probes, FTP/SFTP clients, and HTTP-based integrations share the same fix while manual launches and Linux remain unchanged.",
                ),
            },
            {
                "title": "Compatible service lifecycle",
                "items": (
                    "Retains separate unprivileged LaunchDaemons for Gunicorn, the automation scheduler, worker supervisor, TFTP, SFTP/SCP, and FTP, plus the stable unprivileged coordinator for pause, resume, upgrade, rollback, and recovery handoffs.",
                    "Uses owner-only pause, boot-generation, web-generation, and transfer-enable markers so ordinary starts, stops, settings changes, service restarts, and cold boots preserve their existing behavior without granting the web application permission to control system launchd jobs.",
                    "Preserves validation-only process sets during upgrades and matched rollback, then lets the finalized direct jobs start from replaced code after the durable operation lock is removed.",
                    "Excludes recreated PID, readiness, heartbeat, lock, and launchd activation markers from recovery snapshots so a coordinator restart cannot make an otherwise consistent backup fail while durable databases, profiles, captures, certificates, logs, and datastore files remain protected.",
                    "Requires existing macOS service installations to run sudo ./twn service install once after upgrading so the root-owned connector executable and property list can be installed; Linux and manual startup are unchanged.",
                ),
            },
            {
                "title": "Production-validated cause",
                "items": (
                    "Records that v0.16.8 passed simultaneous scheduled PCAP and five-switch SSH with the CIDR exception present, but SSH returned errno 65 again after the exception was removed and the Mac restarted while PCAP still succeeded.",
                    "Records that direct PID-1-owned Python jobs configured with UserName=admin still received errno 65 on macOS 15.1.1, and that a root LaunchDaemon parent spawning an unprivileged Python child was also insufficient because macOS attributed the operation to the child.",
                    "Confirms with controlled production probes that the same switch TCP port succeeds when the connecting process itself is the root LaunchDaemon, which defines the connector boundary used by this release.",
                    "Keeps the explicit Ethernet or Wi-Fi CIDR exception as an administrator-controlled fallback and retains the scheduled packet-capture path fix, nested Paramiko diagnostics, shutdown race fix, and full manual and Linux compatibility.",
                ),
            },
        ),
    },
    {
        "version": "0.16.10",
        "date": "2026-08-10",
        "title": "Protected macOS service networking candidate",
        "summary": (
            "Installed the bounded TCP connector and exposed a descriptor-adoption "
            "edge case during the first production SSH automation test."
        ),
        "groups": (
            {
                "title": "Production candidate evidence",
                "items": (
                    "Confirmed the protected connector became ready and the toolkit TCP Port Scanner could open switch port 22 without the system-wide CIDR exception.",
                    "Confirmed the raw descriptor returned by the connector received the switch SSH banner, while duplicating it over the Python placeholder socket produced an immediate EOF and Paramiko reported Error reading SSH protocol banner.",
                    "Moved direct descriptor adoption and its regression coverage into v0.16.11 without changing the privileged helper or service configuration.",
                ),
            },
        ),
    },
    {
        "version": "0.16.9",
        "date": "2026-08-10",
        "title": "Direct macOS launchd service candidate",
        "summary": (
            "Introduced direct unprivileged worker jobs and exposed the remaining "
            "UserName-based Local Network Privacy boundary during production testing."
        ),
        "groups": (
            {
                "title": "Production candidate evidence",
                "items": (
                    "Installed separate LaunchDaemons for Gunicorn, automation, supervisor, and transfer workers so launchd directly owns their foreground process lifetime.",
                    "Confirmed that direct UID 501 jobs with PPID 1 still receive errno 65 when their property lists use UserName=admin, despite the same Python executable connecting successfully from Terminal.",
                    "Retained the direct-job lifecycle work as the unprivileged application layer and moved the bounded root TCP connector into v0.16.10.",
                ),
            },
        ),
    },
    {
        "version": "0.16.8",
        "date": "2026-08-10",
        "title": "Reliable macOS service networking and scheduled captures",
        "summary": (
            "Keeps macOS service workers in launchd's network-privacy context "
            "and makes scheduled packet captures independent of the worker's "
            "current directory."
        ),
        "groups": (
            {
                "title": "Launchd-owned macOS networking",
                "items": (
                    "Runs Gunicorn, the automation scheduler, worker supervisor, and enabled transfer listeners as foreground children of the persistent macOS service launcher instead of self-daemonizing away from launchd.",
                    "Retains the established manual and Linux daemon paths while adding foreground PID-file ownership and race-safe shutdown for the macOS LaunchDaemon path.",
                    "Adds focused guidance when nested Paramiko failures contain Darwin errno 65, including a toolkit TCP Port Scanner probe and the distinction between Terminal and background-service privacy contexts.",
                ),
            },
            {
                "title": "Scheduler-safe packet capture",
                "items": (
                    "Invokes the bounded packet-capture helper by absolute path so ping, calendar, startup, and other scheduler-triggered captures work after the daemonized automation worker changes its directory to the filesystem root.",
                    "Preserves the existing capture permission boundary, interface selection, size and duration limits, stop behavior, retained output, and simultaneous SSH collection.",
                    "Audits the remaining automation actions and background toolkit-module launchers and adds regression checks for every launcher that intentionally depends on an explicit checkout working directory.",
                ),
            },
            {
                "title": "Compatible production hotfix",
                "items": (
                    "Introduces no Python dependency, database migration, stored-data change, profile-format change, server-setting change, operating-system configuration change, or command-line incompatibility.",
                    "Preserves service ownership, automation definitions and history, packet captures, managed listeners, instance data, audit records, and matched upgrade rollback guarantees.",
                    "Documents macOS Local Network Privacy diagnosis and keeps any system-wide CIDR exception an explicit administrator-controlled fallback rather than applying one during installation or upgrade.",
                ),
            },
        ),
    },
    {
        "version": "0.16.7",
        "date": "2026-08-02",
        "title": "Toolkit timezone and localized notifications",
        "summary": (
            "Adds a host-aware or explicitly configured IANA timezone for "
            "human-facing automation messages while preserving UTC records "
            "and existing integration templates."
        ),
        "groups": (
            {
                "title": "Explicit toolkit time",
                "items": (
                    "Adds a Time and localization panel under System Settings with the current rendered time, resolved IANA timezone, UTC offset, and host-detected or explicit source.",
                    "Validates explicit IANA names, applies daylight-saving transitions automatically, persists the setting atomically with owner-only permissions, and records changes in the audit trail.",
                    "Applies timezone changes without a toolkit restart or operating-system clock change and uses the resolved timezone as the initial default for new calendar schedules without altering saved schedules.",
                ),
            },
            {
                "title": "Human-ready automation timestamps",
                "items": (
                    "Adds localized ISO, human-readable display, explicit UTC, and resolved-timezone variables shared by Webhook/API, Email, and Syslog automation actions.",
                    "Adds equivalent localized startup-event variables so boot and toolkit-start notifications can show the intended local time and timezone abbreviation.",
                    "Uses localized defaults for newly created webhook and email templates while leaving every existing saved payload unchanged for deliberate operator review.",
                ),
            },
            {
                "title": "Compatible notification update",
                "items": (
                    "Keeps all stored timestamps, {{timestamp}}, and {{startup.occurred_at}} in UTC and adds explicitly named variables instead of silently changing existing API payloads.",
                    "Introduces no Python dependency, database migration, profile-format change, service-lifecycle change, permission change, command-line incompatibility, or operating-system configuration change.",
                    "Adds regression coverage for host fallback, explicit timezones, malformed settings, summer and winter offsets, administration and audit behavior, schedule defaults, startup identity, and rendered webhook values.",
                ),
            },
        ),
    },
    {
        "version": "0.16.6",
        "date": "2026-08-02",
        "title": "Production-scale diagnostics performance",
        "summary": (
            "Prevents large automation databases from holding System "
            "Diagnostics open and removes repeated schema work from the "
            "Automation workspace."
        ),
        "groups": (
            {
                "title": "Truthfully bounded database health",
                "items": (
                    "Stops scanning SQLite files larger than 64 MiB during a page request and labels them for an intentional maintenance-window integrity check instead.",
                    "Retains a progress deadline and thread-safe SQLite interrupt watchdog for smaller live quick checks, with explicit bounded or unavailable status rather than a stalled page.",
                    "Uses the existing compact automation history index for retention counts so large evidence payloads are not scanned merely to summarize storage health.",
                ),
            },
            {
                "title": "Faster Automation workspace",
                "items": (
                    "Loads reusable definitions, automation cards, recent checks and runs, and job counters through one consistent read-only snapshot.",
                    "Avoids re-running schema initialization, reusable-definition migration checks, and numbered migration setup for every card and library lookup.",
                    "Adds Automation workspace, context, rendering, and total Server-Timing metrics for direct performance attribution in browser developer tools.",
                ),
            },
            {
                "title": "Compatible production maintenance",
                "items": (
                    "Introduces no Python dependency, database migration, stored-data change, profile-format change, service-lifecycle change, permission change, or command-line incompatibility.",
                    "Preserves automation definitions and history, retention behavior, service ownership, instance data, audit records, managed listeners, and recovery guarantees.",
                    "Adds large-database regression coverage and validates the read path against a 446.7 MiB automation database containing 100,000 retained checks.",
                ),
            },
        ),
    },
    {
        "version": "0.16.5",
        "date": "2026-08-02",
        "title": "Fast and resilient system diagnostics",
        "summary": (
            "Makes System Diagnostics observational, bounded, and responsive, "
            "so one busy database or service manager cannot hold the entire "
            "administration page for ten seconds."
        ),
        "groups": (
            {
                "title": "Bounded live health snapshots",
                "items": (
                    "Reads managed iPerf3 listener status without initializing its schema or reconciling workers; the supervisor remains the sole owner of listener recovery and state changes.",
                    "Collects automation migrations, retention counts, and orphan-artifact evidence through one short read-only SQLite connection instead of repeatedly opening mutating store connections.",
                    "Bounds web-only service-manager, audit, and database waits and keeps the remaining page available with an explicit partial-diagnostics warning when one subsystem is busy.",
                ),
            },
            {
                "title": "Responsive and attributable diagnostics",
                "items": (
                    "Publishes per-section Server-Timing metrics for runtime mode, databases, dependencies, capabilities, audit history, storage, automation, template rendering, and total request time.",
                    "Contains long LaunchDaemon paths and other unbroken status text inside their cards, shifts shared status grids from four to two columns before they become cramped, and retains the existing one-column phone layout.",
                    "Removes empty heartbeat labels from services that do not publish heartbeat age while preserving PID and heartbeat evidence for managed processes that do.",
                ),
            },
            {
                "title": "Compatible maintenance update",
                "items": (
                    "Introduces no Python dependency, database migration, profile-format, server-setting, capability, BPF-policy, permission-policy, service-lifecycle, or command-line incompatibility.",
                    "Preserves service ownership, automation definitions and history, managed listeners, instance data, audit records, operational limits, and matched recovery guarantees.",
                    "Updates README, built-in Help, autostart documentation, continuity guidance, and regression coverage for the bounded observational diagnostics contract.",
                ),
            },
        ),
    },
    {
        "version": "0.16.4",
        "date": "2026-08-02",
        "title": "Automation fallback routing and runtime diagnostics",
        "summary": (
            "Adds failure-aware automation stage routes for backup actions and "
            "makes the active service mode, command integrations, and platform "
            "permissions visible in System Diagnostics."
        ),
        "groups": (
            {
                "title": "Failure-aware continuation",
                "items": (
                    "Adds Continue when one or more actions fail and Continue only when every action fails stage policies for deliberate fallback paths such as trying Discord first and sending email if Discord errors.",
                    "Treats partial action results separately from errors: success-or-partial accepts partial work, full-success rejects it, and failure routes activate only for action errors.",
                    "Includes uncaught action execution exceptions in failure routing while retaining the existing bounded, non-secret actions.failed context for later Webhook/API actions.",
                ),
            },
            {
                "title": "Actionable runtime diagnostics",
                "items": (
                    "Identifies manual versus boot-managed operation and reports the configured service account, installed definition, service-manager state, and live launcher/process health separately.",
                    "Inventories the external commands used by supported workflows without treating a found executable as proof of permission, and removes the stale OpenSSL dependency check.",
                    "Reports native macOS BPF readiness for the effective toolkit account and decodes Linux CAP_NET_RAW, CAP_NET_ADMIN, and CAP_NET_BIND_SERVICE grants as platform capabilities rather than dependencies.",
                ),
            },
            {
                "title": "Compatible operational update",
                "items": (
                    "Preserves the behavior and stored values of every existing automation stage; the two new policies are opt-in selections in the existing stage schema.",
                    "Introduces no Python dependency, database migration, profile-format, server-setting, capability, BPF-policy, permission-policy, service-lifecycle, or command-line incompatibility.",
                    "Updates README, Quick Start, built-in Help, automation and autostart documentation, continuity guidance, and regression coverage for the new routing and diagnostics behavior.",
                ),
            },
        ),
    },
    {
        "version": "0.16.3",
        "date": "2026-08-02",
        "title": "Safe service-managed upgrade finalization",
        "summary": (
            "Finalizes upgrades and recovery before systemd or launchd reloads "
            "the boot-managed launcher, preventing a successful installation "
            "from remaining stuck in validating state."
        ),
        "groups": (
            {
                "title": "Finalization before launcher reload",
                "items": (
                    "Keeps the existing boot-managed launcher paused while the replacement web process, automation scheduler, worker supervisor, enabled listeners, installed version, and SQLite databases are validated.",
                    "Records terminal status and audit evidence, cleans the staged request and bundle, and removes the operation lock before systemd or launchd reloads twn from the finalized files on disk.",
                    "Prevents systemd KillMode=mixed and equivalent service-job cleanup from terminating the detached updater before its final status and cleanup writes complete.",
                ),
            },
            {
                "title": "Rollback-safe service handoff",
                "items": (
                    "Prepares the deferred handoff before replacing or restoring application files and withholds launcher discovery even when a matched instance recovery point contains an older launcher PID file.",
                    "Suppresses the validation-only startup generation so the final OS-managed start emits exactly one toolkit-start automation event; a successful automatic rollback can instead let the matching original launcher adopt the validated restored processes.",
                    "Bounds the finalization wait, retains a healthy validated process set if handoff times out, and writes diagnostics to .twn-upgrades/service-reload.log.",
                ),
            },
            {
                "title": "Compatible v0.16.2 hotfix",
                "items": (
                    "Includes a request-scoped compatibility bridge that recognizes upgrades launched by the already-installed v0.16.2 updater before the new lifecycle code is available to it.",
                    "Introduces no Python dependency, database migration, profile-format, server-setting, capability, BPF-policy, or command-line incompatibility and supports direct upgrade from v0.16.2.",
                    "Preserves ordinary ./twn restart pause-and-resume behavior, synchronous manual installer reloads outside an active upgrade, service ownership, managed listeners, instance data, and matched rollback guarantees.",
                ),
            },
        ),
    },
    {
        "version": "0.16.2",
        "date": "2026-08-02",
        "title": "Reliable service-managed upgrades",
        "summary": (
            "Reloads the boot-managed launcher after application upgrades so "
            "systemd and launchd installations run the newly installed lifecycle "
            "code without a separate administrator service restart."
        ),
        "groups": (
            {
                "title": "Automatic launcher replacement",
                "items": (
                    "Marks installer-driven starts as code-changing restarts, while preserving the lightweight pause-and-resume behavior of an ordinary ./twn restart.",
                    "Makes a paused boot-service launcher exit deliberately after an upgrade so systemd or launchd starts a fresh copy of the newly installed twn script from disk.",
                    "Leaves manual installations on their existing lifecycle and does not install, remove, or rewrite an optional OS service definition.",
                ),
            },
            {
                "title": "Verified service continuity",
                "items": (
                    "Waits for the service launcher PID to change and for the web process, automation scheduler, worker supervisor, and endpoint metadata to become ready before installation succeeds.",
                    "Returns through the OS service manager with the configured normal account and existing Linux capability or macOS BPF policy instead of prompting for another administrator operation.",
                    "Bounds launcher-reload waiting and points failed upgrades to the existing service status and service logs commands for actionable diagnosis.",
                ),
            },
            {
                "title": "Compatible maintenance upgrade",
                "items": (
                    "Introduces no Python dependency, database migration, profile-format, server-setting, permission-policy, or command-line incompatibility and supports direct upgrade from v0.16.1.",
                    "Preserves startup automations, managed listeners, service ownership, optional network capabilities, instance data, and the verified matched recovery-point workflow.",
                    "Updates installer regression coverage, launcher lifecycle assertions, built-in Help, Quick Start, and service and upgrade documentation around the corrected behavior.",
                ),
            },
        ),
    },
    {
        "version": "0.16.1",
        "date": "2026-08-02",
        "title": "Startup announcements and system identity",
        "summary": (
            "Adds durable host-boot and toolkit-start automations with bounded "
            "system identity, making a boot-managed Raspberry Pi easy to find "
            "and announce after it receives a DHCP address."
        ),
        "groups": (
            {
                "title": "Startup-triggered automations",
                "items": (
                    "Adds Once per host boot and Every complete toolkit start run modes. Arming records the current startup as a baseline instead of firing immediately, and a scheduler-only restart does not create another startup event.",
                    "Commits each new startup generation and its execution job atomically, deduplicates delivery across scheduler crashes and restarts, and waits up to 120 seconds for a usable non-loopback address before running even if networking remains unavailable.",
                    "Adds a baseline-preserving Test now action plus startup-specific status and history, so a notification can be verified without consuming the next real boot or toolkit-start event.",
                ),
            },
            {
                "title": "Identity-aware notifications",
                "items": (
                    "Collects a bounded configured instance name, hostname, toolkit version, current IPv4 and IPv6 addresses, and reachable toolkit URLs without exposing credentials or internal startup generation IDs.",
                    "Makes toolkit.* and startup.* variables available to Webhook/API, Email, and Syslog templates; exact JSON address and URL tokens remain typed lists while embedded and text substitutions use compact JSON text.",
                    "Supports DHCP appliance announcements such as a Raspberry Pi posting its current address and access URL to Discord, email, another webhook, or a Syslog collector after boot.",
                ),
            },
            {
                "title": "Compatible, snapshot-backed upgrade",
                "items": (
                    "Adds toolkit migration 3 and automation schema migration 7 for durable startup-event state. The migration creates a pre-change database snapshot before changing the automation schema and preserves existing definitions, pipelines, history, and retained output.",
                    "Introduces no Python dependency, profile-format, server-setting, or command-line incompatibility and supports direct upgrade from v0.16.0 through the verified release-bundle workflow.",
                    "Keeps rollback paired with its matched recovery snapshot; do not run older v0.16.0 code directly against an instance after its automation database has migrated.",
                ),
            },
        ),
    },
    {
        "version": "0.16.0",
        "date": "2026-08-02",
        "title": "Boot-managed service and macOS network-tool parity",
        "summary": (
            "Adds a production-oriented boot service for systemd Linux and macOS, "
            "keeps powerful network access scoped to the service account, and makes "
            "the complete navigation usable across mobile browser viewport behavior."
        ),
        "groups": (
            {
                "title": "Cross-platform boot service",
                "items": (
                    "Adds ./twn service install, status, logs, start, stop, restart, and uninstall for systemd-based Linux—including Ubuntu and Raspberry Pi OS—and a system LaunchDaemon on macOS.",
                    "Runs the managed toolkit as the selected normal account, verifies the web process, scheduler, and supervisor before declaring macOS installation successful, restarts after an unexpected process failure, and returns automatically after reboot.",
                    "Keeps ordinary ./twn start, stop, restart, upgrade, rollback, and recovery coordinated with the loaded OS supervisor; uninstall removes only the service definition and retains instance data, Datastore files, captures, certificates, and logs.",
                ),
            },
            {
                "title": "Explicit, least-privilege network access",
                "items": (
                    "Offers an opt-in Linux --network-capabilities service mode bounded to CAP_NET_RAW, CAP_NET_ADMIN, and CAP_NET_BIND_SERVICE for packet capture, replay, DHCP client-port access, promiscuous mode, and low-numbered listeners without running the toolkit as root.",
                    "Keeps the macOS LaunchDaemon unprivileged and documents persistent administrator-managed BPF access, including Wireshark's optional ChmodBPF service and access_bpf group, for packet capture, Packet Replay, and DHCP Discover.",
                    "Moves macOS DHCP Discover to one BPF-transmitted Ethernet/IPv4/UDP Discover with matching Offer capture, avoiding a privileged port-68 bind while never sending a Request or accepting a lease.",
                ),
            },
            {
                "title": "Reliable responsive navigation",
                "items": (
                    "Keeps Help, release notes, the configured instance name, and installed version reachable at the bottom of the mobile sidebar under Android Chrome and other browsers whose visual viewport changes with zoom or browser controls.",
                    "Makes the desktop sidebar more compact without hiding instance identity and aligns direct tools with nested tools through the same indentation and guide treatment.",
                    "Refreshes the sidebar script by application version so upgraded browsers do not retain the older viewport behavior from cache.",
                ),
            },
            {
                "title": "Compatible, opt-in upgrade",
                "items": (
                    "Introduces no Python dependency, application-database schema, profile, configuration, or automation migration and supports direct upgrade from v0.15.1 through the verified release-bundle and matched rollback workflow.",
                    "Leaves existing manual installations manual until an administrator explicitly installs the OS service, and preserves existing toolkit data and high-port listener defaults.",
                    "Requires macOS service installations to live outside Desktop, Documents, Downloads, iCloud Drive, and ~/Library/CloudStorage; manual installations may remain there, while relocated checkouts need a rebuilt virtual environment because it contains absolute paths.",
                ),
            },
        ),
    },
    {
        "version": "0.15.1",
        "date": "2026-08-02",
        "title": "Reliable automation cadence and Datastore packet replay",
        "summary": (
            "Keeps fast automation Ping monitoring on a stable, non-overlapping "
            "cadence and lets authorized operators replay compatible captures "
            "directly from the contained Datastore."
        ),
        "groups": (
            {
                "title": "Reliable one-second automation monitoring",
                "items": (
                    "Anchors condition deadlines to their intended start-to-start cadence and prevents a due round from being claimed and discarded while the preceding check is still finishing.",
                    "Keeps rounds for one automation non-overlapping, starts a waiting round promptly after completion, resumes long pauses without replaying a backlog, and timestamps history when observation begins rather than after a timeout returns.",
                    "Brings Multi-Ping's capability-aware timeout validation to Automation Ping: a verified accelerated fping engine accepts 0.1–10 second values such as 0.9 seconds, while the standard compatibility engine retains its honest one-second minimum.",
                ),
            },
            {
                "title": "Packet Replay from retained captures",
                "items": (
                    "Adds a contained Datastore picker beside local upload and raw-frame hex so compatible classic .pcap and .cap files can be previewed without downloading and uploading them again.",
                    "Requires both Packet Replay and Datastore access for non-administrators, recursively lists only contained regular capture files, ignores symbolic links, and keeps the existing 256 KiB capture limit visible before selection.",
                    "Supports multi-packet captures and carries the prepared packet sequence into the confirmed send step, applying MAC rewriting, VLAN handling, fanout, repeat, frame-count, and scheduled-duration limits to every source packet.",
                ),
            },
            {
                "title": "Compatible maintenance upgrade",
                "items": (
                    "Introduces no application-database schema, dependency, profile, configuration, command-line, or automation migration and supports direct upgrade from v0.15.0.",
                    "Preserves upload and raw-hex Packet Replay sources, existing replay authorization confirmation, saved automation definitions and state, retained history, Datastore contents, and the host's current packet-transmit permission boundary.",
                    "Keeps PCAPNG available for retained capture inspection but explicitly limits replay selection to classic Ethernet PCAP until that parser is supported.",
                ),
            },
        ),
    },
    {
        "version": "0.15.0",
        "date": "2026-08-01",
        "title": "Multicast diagnostics and durable automation orchestration",
        "summary": (
            "Adds a purpose-built live multicast testing workspace and durable "
            "delayed automation stages, with bounded webhook retries plus "
            "stronger responsive and background-service behavior."
        ),
        "groups": (
            {
                "title": "Purpose-built multicast diagnostics",
                "items": (
                    "Adds authorized IPv4 ASM and SSM listening on an explicit interface with live packet, byte, rate, source, elapsed-time, and one-second timeline telemetry instead of a blocking loading screen.",
                    "Adds bounded Send and dual-interface End-to-end modes with controllable rate, payload, TTL, DSCP, and source port; TWN sequence reports expose loss, duplication, and reordering, while RTP inspection adds SSRC, payload-type, gap, ordering, and jitter evidence.",
                    "Provides protocol quick setups, reusable-port support, cancelable runs, bounded JSON reports, detailed interpretation guidance, and a separately authorized macOS PF helper that can detect, install, verify, update, and uninstall only TWN-managed IGMP compatibility rules.",
                ),
            },
            {
                "title": "Durable automation pacing and delivery evidence",
                "items": (
                    "Lets every automation stage after the first wait from zero seconds through 24 hours after its continuation policy succeeds, making planned recovery windows part of the saved pipeline.",
                    "Persists encrypted completed-stage progress, moves delayed jobs into a visible waiting state, releases the worker and lease instead of sleeping, and resumes the correct next stage after its due time or a toolkit restart.",
                    "Validates Webhook/API success statuses and adds optional bounded exponential-backoff retries for network failures or selected HTTP responses, retaining each endpoint's delivery attempts while keeping one attempt as the default.",
                ),
            },
            {
                "title": "Responsive diagnostics and reliable local services",
                "items": (
                    "Keeps Multi-Ping response graphs, statistics, status controls, and close actions inside their cards and redraws each canvas when its workspace changes width across wide, narrow, and phone layouts.",
                    "Adds exact readiness markers for TFTP, FTP, and SFTP/SCP workers so status and supervision distinguish a bound listener from a process that merely started, while stale and zombie processes no longer appear healthy.",
                    "Starts and stops independent transfer services concurrently, scopes daemon locks to the installation instance, avoids unnecessary Flask application imports in command-line workers, and coordinates supervisor recovery with active service operations.",
                ),
            },
            {
                "title": "Compatible, explicit upgrade behavior",
                "items": (
                    "Adds transactional automation migration 6 and toolkit migration 2 for encrypted delayed-stage progress, including the existing pre-change SQLite snapshot path and compatibility for older single-stage or staged definitions.",
                    "Uses native multicast sockets without adding a dependency and never changes the host firewall from the web interface or general installer; macOS PF changes occur only through the explicit privileged helper and remain independently removable.",
                    "Introduces no destructive profile or configuration conversion, preserves existing iPerf3, automation, transfer, dashboard, and diagnostic data, and supports direct upgrade from v0.14.4 through the verified release-bundle and rollback workflow.",
                ),
            },
        ),
    },
    {
        "version": "0.14.4",
        "date": "2026-07-27",
        "title": "iPerf3 diagnostics and supervised listeners",
        "summary": (
            "Adds bounded iPerf3 client testing plus a supervised background "
            "listener that survives navigation and toolkit restarts while "
            "collecting private, detailed results from sequential clients."
        ),
        "groups": (
            {
                "title": "Flexible, bounded client diagnostics",
                "items": (
                    "Adds authorization-confirmed TCP and UDP client tests using only an iPerf3 binary already installed on the toolkit host; the toolkit never installs the dependency.",
                    "Supports forward or reverse direction, IPv4 or IPv6 selection, an optional source address, as many as 20 parallel streams, and an explicit bounded UDP target rate.",
                    "Caps each client run at 60 seconds and presents normalized connection, throughput, transfer, retransmit or loss/jitter, interval, CPU, command, and bounded raw-JSON details.",
                ),
            },
            {
                "title": "A supervised background listener",
                "items": (
                    "Replaces one-shot server behavior with explicit On/Off management for a listener that accepts multiple sequential tests independently of the page.",
                    "Shows the owner’s active listener and completed-test count in Live tools, dashboard status, system diagnostics, toolkit status, and managed logs.",
                    "Restores enabled listeners after toolkit restarts and safely verifies and removes exact recorded worker or native iPerf3 processes before recovering from a crash or legacy orphan.",
                ),
            },
            {
                "title": "Private retained server results",
                "items": (
                    "Retains the newest 50 completed server tests per user as collapsed source-address cards with expandable endpoints, sender and receiver metrics, intervals, CPU use, and bounded full JSON.",
                    "Rejects busy bind addresses or ports synchronously, limits listener ports to 1024–65535, permits one managed listener per user, and caps each accepted server test at ten minutes.",
                    "Adds an owner-only iPerf3 SQLite database on first use without changing existing application databases, dependencies, profiles, configuration, or automation data, and supports direct upgrade from v0.14.3.",
                ),
            },
        ),
    },
    {
        "version": "0.14.3",
        "date": "2026-07-27",
        "title": "Ordered Favorites and DNS performance testing",
        "summary": (
            "Makes personal Favorites directly reorderable and rebuilds DNS "
            "testing as a clear comparison workspace with an explicitly "
            "authorized, bounded resolver load-test mode."
        ),
        "groups": (
            {
                "title": "Favorites in your preferred order",
                "items": (
                    "Adds always-available drag handles whenever two or more Favorites are visible, with automatic saving instead of a separate reorder mode or text link.",
                    "Supports pointer dragging plus keyboard up/down arrows on the same focused handles, while keeping each star action vertically aligned with its tool label.",
                    "Preserves user-specific and permission-filtered Favorites, safely retains temporarily hidden entries, and applies the saved order to dashboard Quick launch.",
                ),
            },
            {
                "title": "A clearer DNS testing workspace",
                "items": (
                    "Reorganizes DNS testing into matched query and resolver cards plus a full-width run configuration, eliminating the mismatched fields and action rows from the earlier page.",
                    "Keeps multi-resolver answer comparison while adding at-a-glance query, success, average-response, and slowest-response summaries before the detailed result table.",
                    "Moves saved-list management into compact expandable controls and carries profile selections, validation messages, and submitted values cleanly across each workflow.",
                ),
            },
            {
                "title": "Bounded DNS load diagnostics",
                "items": (
                    "Adds an authorization-gated load-test mode with per-resolver target rate, duration, global concurrency, and a live total-query estimate.",
                    "Caps each run at 500 QPS per resolver, 30 seconds, five resolvers, 100 concurrent queries, and 50,000 planned queries; saturated runs stop submitting at the requested deadline rather than creating a catch-up burst.",
                    "Reports achieved throughput, success rate, response statuses, and successful-query average, p50, p95, p99, and maximum latency without introducing an application-database, dependency, profile, configuration, command-line, or automation migration.",
                ),
            },
        ),
    },
    {
        "version": "0.14.2",
        "date": "2026-07-26",
        "title": "Operator workspace dashboard",
        "summary": (
            "Refocuses the dashboard into a calmer daily workspace for "
            "launching permitted tools, spotting work that needs attention, "
            "and reviewing recent activity without making team scores the "
            "center of the experience."
        ),
        "groups": (
            {
                "title": "A clearer daily starting point",
                "items": (
                    "Replaces the former command-center presentation with a compact operator workspace organized around quick launch, workspace health, and recent work.",
                    "Adds permission-aware dashboard search and a four-card quick launch that uses the current operator's Favorites first, then offers common diagnostics when no Favorites are set.",
                    "Summarizes the current operator's persistent live tools plus administrator-visible automation state and selected-range activity in one restrained status strip.",
                ),
            },
            {
                "title": "Activity without the leaderboard feel",
                "items": (
                    "Pairs a readable recent-activity timeline with a four-metric snapshot so the most useful operational context remains visible without presenting the full counter wall up front.",
                    "Keeps every existing metric, reset control, time range, and administrator-managed drag-and-drop layout in an expandable All activity metrics section.",
                    "Moves team comparison into an optional collapsed section that appears only when multiple operators or contributors make it relevant.",
                ),
            },
            {
                "title": "Responsive, compatible polish",
                "items": (
                    "Adds cohesive light and dark styling across desktop, narrow, and phone layouts, improves activity timestamps, and lets workspace status open the persistent live-tools tray directly.",
                    "Preserves permission filtering, personal Favorites, activity attribution, custom ranges, metric visibility, ranking choices, and existing dashboard backup behavior.",
                    "Introduces no application-database schema, dependency, profile, configuration, command-line, or automation migration and remains a direct upgrade from v0.14.1.",
                ),
            },
        ),
    },
    {
        "version": "0.14.1",
        "date": "2026-07-26",
        "title": "Unified Multi-SSH workflow and compact host import",
        "summary": (
            "Streamlines Multi-SSH into one preview-first target-matrix "
            "workflow while retaining friendly host lists and inclusive IP "
            "ranges through a compact importer that stays out of the way until "
            "needed."
        ),
        "groups": (
            {
                "title": "One clear Multi-SSH workflow",
                "items": (
                    "Removes the separate Basic and Advanced page modes so every run follows the same target-matrix, command-template, signed-preview, and credential-entry sequence.",
                    "Keeps the spreadsheet-style table, Raw Matrix editor, per-host variables, Stored Commandlets, result exports, and prompt-aware execution available without first choosing or loading a mode.",
                    "Continues supporting as many as 5,000 targets, submitted in batches of 50 with no more than 10 simultaneous SSH connections and bounded output capture.",
                ),
            },
            {
                "title": "Compact host and range import",
                "items": (
                    "Adds a deliberately understated host importer beneath the target table that expands friendly `Name = host` entries plus inclusive IPv4 and IPv6 ranges into editable matrix rows.",
                    "Lets an operator append imported targets or replace the current rows while preserving custom variable columns for the resulting matrix.",
                    "Reuses the existing validated host and range parser, reports malformed or descending ranges inline, and keeps importer requests out of the audit trail because they do not connect to or modify a target.",
                ),
            },
            {
                "title": "Safe compatibility",
                "items": (
                    "Redirects older Basic and Advanced mode links to the unified page while preserving requested Commandlet load and duplication parameters.",
                    "Converts a legacy Basic form submission into a signed command preview instead of executing immediately; its submitted password is neither retained nor rendered.",
                    "Introduces no application-database schema, dependency, profile, configuration, command-line, or automation migration and remains a direct upgrade from v0.14.0.",
                ),
            },
        ),
    },
    {
        "version": "0.14.0",
        "date": "2026-07-26",
        "title": "Variable-aware Multi-SSH Commandlets and fleet automation",
        "summary": (
            "Adds reusable SSH command templates, spreadsheet-style per-host "
            "variables, signed execution previews, and bounded fleet processing "
            "for interactive and automated diagnostics across as many as "
            "5,000 targets."
        ),
        "groups": (
            {
                "title": "Reusable command authoring",
                "items": (
                    "Adds Advanced Multi-SSH with a spreadsheet-style target table, fixed Name and Host columns, operator-defined variable columns, keyboard navigation, multi-cell paste, and a Raw Matrix editor for pipe-, tab-, or comma-separated data.",
                    "Renders literal `{{ variable }}` references independently for every target, provides built-in name, host, and row_number values, and supports an explicit escape when braces must remain literal.",
                    "Adds Stored Commandlets with a name, platform, description, commands, default timeout, duplication, and an optional saved target matrix; Commandlets are included in profile backup and restore but never contain credentials.",
                ),
            },
            {
                "title": "Preview-first fleet execution",
                "items": (
                    "Requires a signed per-host preview before Advanced Multi-SSH exposes credentials or permits execution, and invalidates that approval when the target matrix, rendered commands, or timeout changes.",
                    "Accepts up to 5,000 targets and processes them in batches of 50 with no more than 10 simultaneous SSH connections while preserving target order.",
                    "Applies bounded aggregate and per-host output capture so large diagnostic fleets cannot produce unbounded retained output; previews summarize oversized fleets without hiding the execution scale.",
                ),
            },
            {
                "title": "Automation action integration",
                "items": (
                    "Extends SSH collection actions with the same target matrix, per-host variable rendering, spreadsheet editor, fleet batching, and output limits used by interactive Multi-SSH.",
                    "Makes direct target and command authoring the default automation flow while offering Stored Commandlet loading as an explicitly optional shortcut.",
                    "Copies a loaded Commandlet into the action as an independent snapshot, keeps saved credentials encrypted and write-only, and continues accepting legacy SSH action host lists.",
                ),
            },
            {
                "title": "Compatibility and scope",
                "items": (
                    "Keeps Basic Multi-SSH as the default straightforward host-list workflow, including friendly names, inclusive IP ranges, prompt-aware completion, per-command timeouts, exports, and explicit legacy-algorithm exceptions.",
                    "Introduces no application-database schema, dependency, command-line, or existing configuration migration; the optional owner-only Commandlet profile file is created only when Commandlets are saved.",
                    "Retains guided ACME issuance, durable automation scheduling, packet workflows, safe CLI recovery, verified upgrades, and the existing pre-1.0 compatibility policy from v0.13.3.",
                ),
            },
        ),
    },
    {
        "version": "0.13.3",
        "date": "2026-07-26",
        "title": "Faster macOS CI and SMTP hostname handling",
        "summary": (
            "Removes unnecessary host-name resolution from SMTP Message-ID "
            "generation and isolates host-sensitive tests from transient CI "
            "runner names, cutting the macOS validation job from more than "
            "four minutes to under one minute."
        ),
        "groups": (
            {
                "title": "SMTP delivery reliability",
                "items": (
                    "Generates each SMTP Message-ID with the already validated sender-address domain instead of resolving the toolkit host's fully qualified domain name.",
                    "Avoids long DNS timeouts on macOS and other hosts whose local or transient hostname is intentionally absent from DNS.",
                    "Preserves the configured recipients, sender, authentication, encryption policy, message body, and per-recipient delivery reporting.",
                ),
            },
            {
                "title": "Faster, observable validation",
                "items": (
                    "Isolates managed-certificate route validation from the GitHub macOS runner's transient hostname while continuing to exercise real certificate generation and signing.",
                    "Avoids loading the macOS system trust store in the fully mocked SMTP transport test, where no real TLS connection is made.",
                    "Reports the 50 slowest tests in every CI job so future platform-specific performance regressions are visible in the job log.",
                ),
            },
            {
                "title": "Compatibility and scope",
                "items": (
                    "Introduces no application-database, profile, configuration, command-line, or dependency migration.",
                    "Retains safe CLI server recovery, guided ACME issuance, durable automation, packet capture, verified upgrades, and the existing pre-1.0 compatibility policy from v0.13.2.",
                ),
            },
        ),
    },
    {
        "version": "0.13.2",
        "date": "2026-07-26",
        "title": "Safe CLI recovery for orphaned servers",
        "summary": (
            "Adds a guarded `./twn recover` workflow that identifies orphaned "
            "web processes across Linux and macOS, escalates only when required, "
            "repairs sudo-created ownership, and restores service without "
            "terminating unrelated listeners."
        ),
        "groups": (
            {
                "title": "Server recovery workflow",
                "items": (
                    "Added `./twn recover` to restore a correctly running toolkit after a mismatched privileged start and unprivileged restart leaves Gunicorn bound to the configured port without a usable PID file.",
                    "Detects the saved or configured endpoint, stops managed services cleanly, removes verified orphaned toolkit servers, confirms the port is available, and starts the complete service set again.",
                    "Recognizes Linux and macOS listener tooling, with Linux `/proc` socket inspection as a fallback when `ss`, `lsof`, or `fuser` cannot provide process details.",
                ),
            },
            {
                "title": "Privilege and process safety",
                "items": (
                    "Verifies the Gunicorn application marker, installation-specific executable path or working directory, configured-port ownership, and stale PID-file target before sending a signal.",
                    "Requests sudo only when root-owned processes, hidden listener details, or runtime ownership require it; after cleanup it repairs `instance/`, updater workspace, and release-manifest ownership before restarting as the invoking user.",
                    "Refuses to terminate a listener that does not match the current toolkit installation and reports the host operating system plus available process details for manual diagnosis.",
                ),
            },
            {
                "title": "Compatibility and operations",
                "items": (
                    "Introduces no application-database, profile, configuration, or dependency migration; the recovery helper uses the Python standard library and host process-inspection facilities.",
                    "Documents the recovery command in the CLI usage, README, Quick Start, and built-in Help while retaining `./twn fix-permissions` for ownership-only repair.",
                    "Retains guided ACME issuance, durable automation, packet capture, upgrade recovery points, and the existing pre-1.0 compatibility policy from v0.13.1.",
                ),
            },
        ),
    },
    {
        "version": "0.13.1",
        "date": "2026-07-25",
        "title": "Guided ACME certificate automation",
        "summary": (
            "Adds a durable, browser-guided Certbot DNS-01 workflow for Let's "
            "Encrypt, makes resolver caching visible alongside authoritative DNS, "
            "and delivers protected certificate material without a time-sensitive "
            "terminal session."
        ),
        "groups": (
            {
                "title": "Guided Let's Encrypt issuance",
                "items": (
                    "Added a background Certbot DNS-01 workflow that pauses for each TXT challenge, survives normal page navigation, and lets operators resume, cancel, inspect, or download a request from retained history.",
                    "Supports Let's Encrypt staging and production, multiple DNS names and wildcards, ECDSA P-256 or RSA 2048 keys, explicit Subscriber Agreement acceptance, and bounded request validation.",
                    "Replaced the time-sensitive manual-auth terminal workflow with copy-ready record names and values, deliberate propagation checks, and an explicit continue action for each challenge.",
                ),
            },
            {
                "title": "DNS propagation clarity",
                "items": (
                    "Checks the workstation or server's configured recursive resolver and the domain's public authoritative nameservers separately so stale local cache answers are visible instead of blocking an otherwise propagated challenge.",
                    "Requires the expected TXT value from every reachable authoritative nameserver before reporting authoritative readiness, while retaining an explicit advisory override for operators who have verified propagation another way.",
                    "Preserves all displayed TXT challenge values until Certbot completes, including sequential challenges that share the same `_acme-challenge` record.",
                ),
            },
            {
                "title": "Protected artifacts and focused interface",
                "items": (
                    "Keeps Certbot account data, request state, logs, and certificate artifacts in owner-only toolkit storage; private keys use mode 0600 and downloads provide leaf, chain, full-chain, key, and combined PEM files in a ready-to-use ZIP.",
                    "Separated ACME and Microsoft AD CS into focused tabs, expanded certificate pages to the full application width, and reflowed the request wizard for narrow screens.",
                    "Graduated the tested ACME workflow from Beta while keeping the Beta label and production-validation guidance scoped to Microsoft AD CS.",
                ),
            },
            {
                "title": "Compatibility and operational safety",
                "items": (
                    "Pins Certbot in the toolkit runtime and invokes noninteractive manual hooks without requiring `/etc/letsencrypt`, sudo, DNS-provider credentials, or changes to operating-system permissions.",
                    "Introduces no application-database or configuration migration; ACME state remains in separate owner-only instance storage and is excluded from profile backups.",
                    "Generic DNS-01 renewal remains a guided workflow. Fully unattended renewal still requires a separately configured DNS-provider API integration with least-privilege credentials.",
                ),
            },
        ),
    },
    {
        "version": "0.13.0",
        "date": "2026-07-25",
        "title": "Reliable automation, packet capture, and email notifications",
        "summary": (
            "Strengthens automation scheduling and multi-condition workflows, "
            "adds bounded standalone and automated packet capture with lightweight "
            "inspection, and delivers metadata-only email notifications through "
            "installation-wide SMTP settings."
        ),
        "groups": (
            {
                "title": "Automation scheduling and conditions",
                "items": (
                    "Hardened scheduled execution with durable SQLite claims, renewable leases, expired-claim recovery, bounded infrastructure retries, overlap protection, queue limits, and explicit missed-schedule policy so restarts and competing schedulers do not silently lose or duplicate work.",
                    "Separated reusable Conditions from Schedules and clarified each automation's run mode, next evaluation, claim state, and scheduler health throughout the interface and documentation.",
                    "Added ALL and ANY condition groups that evaluate multiple reusable conditions in one claimed worker run, preserve per-condition evidence, and migrate existing automations as compatible one-condition ALL groups.",
                    "Added Ping Quality conditions for loss, latency, and jitter across multiple targets plus DNS Performance conditions for response time, failures, and answer consistency across hostname-and-resolver matrices.",
                ),
            },
            {
                "title": "Packet capture and incident evidence",
                "items": (
                    "Added a standalone Packet Capture tool for bounded PCAP collection from local or switch SPAN/mirror-connected interfaces, with validated BPF filters, duration, packet-count, file-size, snapshot-length, and promiscuous-mode controls.",
                    "Runs standalone captures in dedicated background workers that survive browser navigation, enforce one active capture per interface, report live progress, and provide collapsed retained-capture controls.",
                    "Added a reusable Packet Capture automation action backed by the same capture engine, with retained run artifacts or token-named, collision-safe output beneath a selected datastore folder.",
                    "Added a floating, minimizable live and retained PCAP header viewer with auto-scroll, showing bounded source/destination MAC and IP addresses, ports, protocols, VLANs, timestamps, and lengths without exposing packet payloads.",
                    "Added custom Save to datastore controls and direct Inspect PCAP actions beside `.pcap`, `.pcapng`, and `.cap` files in Local Datastore.",
                    "Counts standalone and automated PCAPs against the configured artifact quota and minimum free-disk reserve without installing tcpdump, invoking sudo, or changing host capture permissions.",
                ),
            },
            {
                "title": "Email notification actions",
                "items": (
                    "Added installation-wide SMTP delivery settings with STARTTLS, implicit TLS, or deliberate plaintext transport; encrypted write-only passwords; certificate verification; sender identity; bounded timeouts; and a metadata-free connection test.",
                    "Added templated Email Notification automation actions with validated To, Cc, and Bcc recipients plus subject, message, trigger, condition, timestamp, and earlier-action-result variables.",
                    "Email actions send plain text metadata only and never attach collected files or PCAPs; retained action results record delivery status, subject, recipient counts, and message ID rather than the message body.",
                ),
            },
            {
                "title": "Administration interface",
                "items": (
                    "Split System Settings into focused System, Email, Operations, and Accounts & access views while preserving the correct category after every save or validation error.",
                    "Reorganized Updates & Recovery into Updates, Recovery points, and Profile backups; moved local bundle installation behind progressive disclosure and collapsed individual recovery-point controls.",
                    "Polished responsive form sizing, panel spacing, empty states, status summaries, action buttons, and navigation ordering across administration and automation pages.",
                ),
            },
            {
                "title": "Compatibility and operational safety",
                "items": (
                    "Introduces compatible automation schema migrations for scheduling claims, run modes, schedules, and condition groups; existing definitions, actions, history, and profile data remain in place.",
                    "Packet capture depends on the host's existing packet/BPF access. The toolkit reports permission failures but never installs capture software, invokes sudo, or broadens operating-system privileges.",
                    "Retains verified release bundles, matched recovery points, automatic failed-upgrade restoration, secret-safe audit handling, and the existing pre-1.0 compatibility policy.",
                ),
            },
        ),
    },
    {
        "version": "0.12.0",
        "date": "2026-07-25",
        "title": "Persistent live monitoring and Wake-on-LAN workflows",
        "summary": (
            "Adds a bounded Wake-on-LAN sender and turns live Ping and SNMP "
            "monitoring into durable operator workspaces that continue through "
            "navigation, restore cleanly, and use wide screens more effectively."
        ),
        "groups": (
            {
                "title": "Wake-on-LAN",
                "items": (
                    "Added a grantable Wake-on-LAN tool with reusable device groups, normalized MAC-address entry, selectable IPv4 source interfaces, one to five bounded packets per device, UDP ports 7 and 9, and optional ping confirmation.",
                    "Supports local interface broadcasts plus custom directed-broadcast or relay destinations while clearly distinguishing successful local UDP delivery from proof that a router, relay, firmware, or powered device accepted the request.",
                    "Records secret-safe audit and activity summaries without retaining target MAC addresses or verification hosts in the audit database, and includes saved device groups in selectable profile backups.",
                    "Placed Wake-on-LAN under Services & Protocols throughout navigation, Help, README, and Quick Start guidance.",
                ),
            },
            {
                "title": "Persistent Ping and SNMP monitoring",
                "items": (
                    "Added owner-scoped live-tool sessions and worker-side scheduling so Multi-Ping and SNMP interface monitoring continue while operators navigate elsewhere in the toolkit.",
                    "Added a collapsed-by-default footer dock with rename, card-based restore, and compact stop controls; restored views reload bounded server-side history without storing SNMP credentials in the live-session database.",
                    "Anchored polling to monotonic round deadlines, avoided replaying missed work after long pauses, and increased visible-page refresh cadence so one-second Ping and SNMP intervals render smoothly without dropping collected samples.",
                    "Preserved selected Ping graphs across navigation and condensed each graph header into an adaptive single-row identity, statistics, state, and accessible close control.",
                ),
            },
            {
                "title": "Operator interface and field validation",
                "items": (
                    "Raised the shared page-content ceiling from 1180 to 1600 pixels so graphs, tables, and operational workspaces use wide displays while intentionally narrow forms retain their focused widths.",
                    "Validated the standard system-ping fallback on Linux without fping, then confirmed that installing fping and restarting the toolkit enables high-capacity mode through the existing capability check.",
                    "Completed real-device SNMP interface-monitor validation and retained Certificate Automation as the only explicitly labeled Beta workflow.",
                ),
            },
            {
                "title": "Compatibility and upgrade safety",
                "items": (
                    "Introduces no incompatible migration of existing application databases, profiles, or configuration; live monitoring uses a separate owner-only transient session store.",
                    "Keeps Multi-Ping functional without fping and does not install system packages or request elevated privileges automatically.",
                    "Retains the verified release-bundle, recovery-point, service validation, and rollback workflow successfully exercised by the v0.11.1 production upgrade.",
                ),
            },
        ),
    },
    {
        "version": "0.11.1",
        "date": "2026-07-17",
        "title": "Certificate automation beta and scalable network workflows",
        "summary": (
            "Introduces a clearly labeled beta certificate-lifecycle workflow, "
            "higher-capacity Multi-Ping, shared IP-range entry, and a cohesive "
            "interface component pass while providing the first production test "
            "of the verified in-app upgrade path."
        ),
        "groups": (
            {
                "title": "Certificate Automation beta",
                "items": (
                    "Added reusable encrypted enrollment credentials, PKI server profiles, certificate templates, managed private keys, CSR generation, AD CS Web Enrollment submission, pending-request collection, renewal tracking, and certificate/key export formats.",
                    "Labeled Certificate Automation as Beta throughout navigation, Help, and the tool itself because enrollment, renewal, and end-to-end RADIUS deployment have not completed broad production validation.",
                    "Kept HTTPS verification enabled by default with an explicit per-server exception, encrypted saved credentials and managed keys locally, and warned that downloaded archives contain unencrypted private-key material.",
                    "Excluded Certificate Automation data from profile backups so customer-specific PKI endpoints, identities, keys, and credentials cannot be unintentionally transported.",
                ),
            },
            {
                "title": "Multi-Ping capacity and target entry",
                "items": (
                    "Added an optional single-process fping engine for bounded high-capacity rounds up to 250 targets, with a tested 100-target system-ping compatibility fallback when fping is unavailable or unusable.",
                    "Exposed separate round interval and probe timeout controls, sub-second accelerated timeouts, engine and round-duration diagnostics, and adaptive browser-history retention.",
                    "Reworked live results into a searchable status navigator and uncapped user-selected response-time graphs while monitoring and history collection continue for every target.",
                    "Added shared inclusive IPv4 range expansion to Multi-Ping and other bounded host-entry workflows, including deterministic friendly names such as Name-0001.",
                ),
            },
            {
                "title": "Interface consistency",
                "items": (
                    "Standardized reusable profile collections, create/cancel controls, aligned action rows, nested surfaces, empty states, warning spacing, and calm green action styling across administration, Fortinet, SNMP, automation, PKI, and network-tool pages.",
                    "Corrected dashboard metric overflow, form-label alignment, responsive update/recovery layouts, TCP scanner profile alignment, and scroll containment for large Multi-Ping target lists.",
                    "Retained accessible text status alongside color, responsive stacking, dark-theme treatment, and user-controlled graph density without imposing an arbitrary chart limit.",
                ),
            },
            {
                "title": "Compatibility and upgrade validation",
                "items": (
                    "Introduced no incompatible migration of existing application databases or configuration; Certificate Automation uses a separate owner-only local data store.",
                    "Kept installation functional without fping and never invokes a system package manager or sudo automatically; diagnostics explain how to enable accelerated mode.",
                    "Prepared this release as the first production exercise of stable-release discovery, verified bundle installation, matched recovery-point creation, service restart validation, and rollback introduced in v0.11.0.",
                ),
            },
        ),
    },
    {
        "version": "0.11.0",
        "date": "2026-07-15",
        "title": "In-app upgrades, recovery points, and service lifecycle hardening",
        "summary": (
            "Adds a verified, user-facing upgrade and rollback path that does not "
            "depend on locally installed GitHub tools, while making background "
            "service ownership and restart behavior more reliable."
        ),
        "groups": (
            {
                "title": "Updates and recovery",
                "items": (
                    "Added Administration → Updates & Recovery and matching CLI commands to discover stable official releases, review notes, install verified bundles, inspect progress after a restart, and upload an official bundle manually for disconnected hosts.",
                    "Created matched code-and-instance recovery points before an upgrade, with bundle and per-file integrity checks, process/version/database validation, automatic rollback after failed validation, and explicit operator rollback.",
                    "Added release automation that builds the toolkit ZIP, internal file manifest, and external SHA-256 asset required by the updater.",
                    "Documented the bootstrap transition: v0.10.2 and older installations need one final conventional upgrade to v0.11.0; later releases can use the built-in workflow.",
                ),
            },
            {
                "title": "Service lifecycle reliability",
                "items": (
                    "Hardened singleton ownership for the automation scheduler, worker supervisor, and managed transfer services so concurrent starts cannot create duplicate workers or steal active ports.",
                    "Added ownership-aware PID and heartbeat handling plus exact-instance orphan cleanup for safer restarts and recovery validation.",
                    "Stopped installer subprocesses from retaining sensitive or inherited output channels and deferred FTP process resources until after daemonization to avoid macOS resource-tracker and kqueue failures.",
                ),
            },
            {
                "title": "Administration, audit, and interface",
                "items": (
                    "Recorded initiating administrators and terminal outcomes for upgrade, backup, and rollback operations without exposing secrets or bundle contents.",
                    "Exposed upgrade status, recovery points, and failure details consistently in the web interface and CLI so recovery remains available when the web service is restarting or unavailable.",
                    "Separated checkbox labels from supporting help text for readable spacing and accessible interaction across forms.",
                ),
            },
            {
                "title": "Compatibility",
                "items": (
                    "Introduced no database-schema or configuration incompatibility; existing instance data remains in place through a successful upgrade and is restored as a matched pair during rollback.",
                    "Kept secure defaults, legacy SSH exceptions, tool behavior, and existing user workflows unchanged outside the new update and recovery surfaces.",
                ),
            },
        ),
    },
    {
        "version": "0.10.2",
        "date": "2026-07-15",
        "title": "Legacy SSH compatibility controls",
        "summary": (
            "Restores deliberate access to trusted legacy SSH devices without "
            "weakening the toolkit's secure defaults for modern equipment."
        ),
        "groups": (
            {
                "title": "SSH and file-transfer compatibility",
                "items": (
                    "Added explicit legacy SSH compatibility controls to Multi-SSH, Multi-Transfer, SSH/SFTP/SCP automation actions, and the managed SFTP/SCP service.",
                    "Kept legacy algorithms disabled by default and scoped interactive exceptions to a single run; saved automations and service settings remain visibly enabled until an operator disables them.",
                    "Added actionable guidance when a peer rejects all offered host-key algorithms and recorded legacy compatibility use in the audit trail without retaining credentials or remote paths.",
                ),
            },
            {
                "title": "Engineering policy",
                "items": (
                    "Centralized SSH algorithm policy so every Paramiko client and server path follows the same secure-default and explicit-exception behavior.",
                    "Added regression coverage for scoped client exceptions, automation forwarding, managed-service persistence, UI routing, and audit annotations.",
                ),
            },
        ),
    },
    {
        "version": "0.10.1",
        "date": "2026-07-15",
        "title": "Login origin compatibility hotfix",
        "summary": (
            "A focused authentication fix for legitimate same-origin logins made "
            "through hostname aliases, alternate access URLs, or reverse proxies."
        ),
        "groups": (
            {
                "title": "Authentication and request security",
                "items": (
                    "Accepted browser-verified same-origin form submissions even when Flask's backend Host differs from the browser-visible origin.",
                    "Continued to reject browser-classified cross-site mutations and retained strict Origin/Referer comparison as the fallback for clients without same-origin fetch metadata.",
                    "Added a regression test for login through a host alias alongside an explicit cross-site rejection test.",
                ),
            },
            {
                "title": "Test coverage",
                "items": (
                    "Changed local and CI test execution to pytest so unittest classes and fixture-based authentication/server tests run together.",
                    "Activated 27 previously uncollected tests and pinned the development test runner separately from runtime dependencies.",
                    "Corrected an imported NTP helper's test-like alias and one obsolete backup-help assertion exposed by the complete suite.",
                ),
            },
        ),
    },
    {
        "version": "0.10.0",
        "date": "2026-07-15",
        "title": "SNMP interface monitoring, audit completeness, and release hardening",
        "summary": (
            "A pre-1.0 feature release centered on practical live SNMP interface "
            "monitoring, complete secret-safe audit coverage, and safer upgrades and "
            "high-impact operations."
        ),
        "groups": (
            {
                "title": "SNMP interface monitoring",
                "items": (
                    "Added a browser-lived monitor set for up to 20 standard IF-MIB interfaces across saved SNMP hosts, with adjustable 1–60 second polling and retained-window navigation.",
                    "Added compact mirrored download/upload graphs, nearest-sample inspection, observed peaks, link state, speed, errors, and discards.",
                    "Preferred 64-bit high-capacity counters, re-baselined safely after counter or device resets, and isolated sampling failures to the affected interface.",
                    "Improved responsive monitor controls with shared wrapping action rows, consistent spacing, and phone-width layouts without horizontal overflow.",
                ),
            },
            {
                "title": "Audit trail and safer workflows",
                "items": (
                    "Completed route-level audit classification so every mutating endpoint is intentionally annotated, conditionally recorded, suppressed as noise, or explicitly excluded with a reason.",
                    "Added bounded resource context and curated before/after values while recursively redacting credentials, tokens, keys, communities, authorization data, request payloads, and returned content.",
                    "Required explicit preview and confirmation before packet replay, FortiGate bulk rename, and managed-switch reorder changes, with clearer partial-success summaries.",
                    "Recorded deliberate SNMP monitor start and stop boundaries while suppressing high-frequency discovery and polling noise.",
                ),
            },
            {
                "title": "Reliability, upgrade, and recovery",
                "items": (
                    "Added representative v0.9.1 upgrade fixtures, migration compatibility coverage, and a documented backup, verification, and rollback procedure.",
                    "Changed installer upgrades to restart an active toolkit after dependency refresh so the running service cannot remain on stale code or libraries.",
                    "Bounded silent traceroutes, packet replay volume and duration, SCP idle time, and FortiAuthenticator pagination, with prompt cancellation and operator-facing failures.",
                    "Verified managed web, scheduler, supervisor, and transfer-service restart behavior against an existing installation.",
                ),
            },
            {
                "title": "Security and compatibility",
                "items": (
                    "Updated Flask, Requests, and Paramiko and added an audited dependency gate to release CI.",
                    "Rejected cross-origin state-changing requests and added defensive response headers and no-store behavior for authenticated pages.",
                    "Disabled legacy SHA-1 ssh-rsa keys by default across SSH and SFTP/SCP connections; a temporary environment-only compatibility override is available for controlled legacy devices.",
                    "Added documented, reviewed exceptions for dependency advisories whose affected features are disabled or unused by the toolkit.",
                ),
            },
        ),
    },
    {
        "version": "0.9.1",
        "date": "2026-07-13",
        "title": "Managed service reliability hotfix",
        "summary": (
            "A focused reliability update that prevents overlapping service restarts "
            "from orphaning transfer workers or losing their PID ownership state."
        ),
        "groups": (
            {
                "title": "Managed service lifecycle",
                "items": (
                    "Serialized start, stop, and restart operations for managed TFTP, SFTP/SCP, FTP, automation, and supervisor workers.",
                    "Made worker PID-file cleanup ownership-aware so a failed duplicate process cannot remove the active worker's PID file.",
                    "Added supervisor retry backoff and clearer current startup-error reporting when a managed service cannot start.",
                ),
            },
        ),
    },
    {
        "version": "0.9.0",
        "date": "2026-07-13",
        "title": "Local services, transfer workflows, and operational hardening",
        "summary": (
            "A release focused on contained local file services, reusable multi-host "
            "transfers, richer automation, and safer day-to-day operation."
        ),
        "groups": (
            {
                "title": "Datastore and local file services",
                "items": (
                    "Added a contained Datastore browser with list/grid views, drag-and-drop and bulk uploads, multi-select move/delete/download, folder drop targets, and collision-safe filenames.",
                    "Added managed TFTP, SFTP/SCP, and FTP services with selectable datastore roots or runtime-only one-file staging, trusted-client networks, bounded transfer history, and safe incoming filename templates.",
                    "Added atomic uploads, protocol-specific resource limits, persistent SSH host keys, hashed service passwords, passive FTP port controls, and explicit warnings for plaintext protocols.",
                ),
            },
            {
                "title": "Multi-host transfers and automation",
                "items": (
                    "Added Multi-Transfer for concurrent SFTP, SCP, and FTP collection from named hosts into the Datastore or an ephemeral ZIP with per-transfer results.",
                    "Added reusable SSH/FTP file-collection actions with per-host folders, token-based filenames, datastore output, or retained downloadable action artifacts.",
                    "Added user-defined action pipelines: actions run in parallel within each stage, stages run sequentially, and bounded earlier-stage results can feed later Webhook/API notifications.",
                    "Added per-host SNMP AND rules and calculated values, certificate-health conditions, calendar schedules, and richer ICMP/DNS/TCP condition evidence.",
                ),
            },
            {
                "title": "Operations and reliability",
                "items": (
                    "Added global automation worker and queue limits, overlap prevention, check/run retention, datastore and artifact quotas, and a configurable minimum free-disk reserve.",
                    "Added worker heartbeats and supervision, numbered transactional migrations with pre-change snapshots, System Diagnostics, and a structured secret-free administrative audit trail.",
                    "Improved launcher access URLs, hostname/FQDN identity, HTTPS-first fresh installs, permission repair, transfer-service recovery, and clearer partial/failure reporting.",
                    "Added validated and updatable Multi-Host Ping target snapshots so invalid entries do not block valid hosts or mutate an active run while typing.",
                ),
            },
            {
                "title": "Navigation, Help, and interface",
                "items": (
                    "Reorganized the sidebar into functional Network Tool groups, added meaningful icons, and made collapsed navigation hide completely instead of leaving an unusable icon rail.",
                    "Separated Automations, reusable Conditions, and reusable Actions into focused pages under one persistent Automation navigation group.",
                    "Expanded the built-in Help guide for automation, local services, transfers, operations, and release history, with improved search behavior and consistent topic cards.",
                    "Added a custom protocol-themed loading visualization with immediate motion, calmer rotating messages, stable text layout, and reduced-motion support.",
                    "Reorganized Administration settings into coherent system, operations, authentication, access-profile, user, backup, and recovery sections.",
                ),
            },
        ),
    },
    {
        "version": "0.8.0",
        "date": "2026-07-11",
        "title": "Operational dashboard and automation milestone",
        "summary": (
            "A major pre-1.0 milestone that turns the toolkit into a persistent, "
            "profile-aware operations and automation workspace."
        ),
        "groups": (
            {
                "title": "Navigation and dashboard",
                "items": (
                    "Replaced the tool-grid homepage with a persistent, responsive sidebar and operational dashboard.",
                    "Added personal Favorites, global dashboard layout editing, time-filtered metrics, recent activity, and user scoreboards.",
                    "Expanded the built-in Help page into a searchable field guide with release notes.",
                ),
            },
            {
                "title": "Accounts, profiles, and portability",
                "items": (
                    "Added reusable custom access profiles, multi-profile user assignment, and permission-aware navigation.",
                    "Added selectable encrypted backup/restore with combine or replace behavior; secret-bearing exports require encryption.",
                    "Added dashboard-layout and automation-definition backup support while excluding runtime history and captured output.",
                ),
            },
            {
                "title": "Automation",
                "items": (
                    "Added a dedicated scheduler process with reusable conditions, reusable actions, retained checks, and downloadable action runs.",
                    "Added manual, calendar, multi-host ICMP, DNS lookup, per-host TCP service, and saved-profile SNMP conditions.",
                    "Added prompt-aware multi-host SSH collection, RFC 5424 Syslog notifications, and encrypted templated Webhook/API notifications.",
                    "Added one-second monitoring intervals, trigger/recovery debounce, cooldowns, missed-schedule policies, and timezone-aware calendar rules.",
                ),
            },
            {
                "title": "Network, Fortinet, and platform",
                "items": (
                    "Expanded FortiGate/FortiAuthenticator workflows, managed-device exports, rename/reorder tasks, and wireless client history.",
                    "Added or expanded DNS, SNMP, RADIUS, NTP, traceroute, TCP scan, certificate, Path MTU, DHCP, Syslog, Webhook/API, speed-test, and Multi-SSH tools.",
                    "Made Packet Replay functional across macOS and Linux with multi-packet PCAP replay, VLAN fanout/ranges, rewrites, detailed preview, and profile-based access.",
                    "Moved activity tracking to SQLite and made generated self-signed HTTPS the default for fresh installations while preserving existing deployments.",
                ),
            },
        ),
    },
)
