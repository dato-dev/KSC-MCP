# KSC MCP

[Русский](README.md)

KSC MCP lets an MCP client query Kaspersky Security Center 15 for device inventory,
protection status, events and audit records. You can inspect a single host, compare
devices across administration groups and download reports as Excel workbooks.

FastAPI serves MCP over Streamable HTTP at `/mcp`. Each tool reads directly from
KSC using the configured account. The server requires no external database or
background jobs. It keeps generated workbooks in memory for ten minutes.

## Quick start

You need access to the KSC Open API, an account with read access to the sections
you want to query, and either uv with Python 3.15 or Docker with Compose.

### Configure the server

```sh
cp .env.example .env
openssl rand -hex 32
```

Save the generated value as `MCP_BEARER_TOKEN` in your local `.env`. Your MCP
client uses this token to connect to the server. Configure KSC credentials
separately. Keep the populated file out of version control.

| Setting | What to enter |
| --- | --- |
| `KSC_URL` | Open API endpoint, typically `https://ksc.example.org:13299`. Use the hostname on the certificate. |
| `KSC_USERNAME`, `KSC_PASSWORD` | Credentials for an account that can read the required KSC data. |
| `KSC_INTERNAL`, `KSC_DOMAIN` | Keep `KSC_INTERNAL=true` for an internal account. For a domain account, set it to `false` and supply the domain. |
| `KSC_TOKEN` | Alternative to username and password. Leave the password, username and domain empty when using a token. |
| `KSC_VIRTUAL_SERVER` | Optional virtual administration server name. |
| `KSC_CA_FILE` | Path to a trusted PEM certificate bundle if KSC uses a private certificate authority. |
| `KSC_SOFTWARE_PRODUCTS` | Optional JSON mapping of application keys to search terms. See [Software versions](#software-versions). |

KSC certificate verification is enabled by default. For temporary diagnostics,
`KSC_VERIFY_TLS=false` disables both hostname and certificate chain checks.
Configure the trusted CA and restore verification before routine use.

### Run with uv

```sh
uv sync --locked
uv run ksc-mcp
```

### Run with Docker Compose

If you use a private CA, enable the volume mount in [compose.yaml](compose.yaml).
Set the source to the PEM file on the host and `KSC_CA_FILE=/certs/ksc-ca.pem`
in `.env`. The container user (UID 10001) needs read access to the file.

```sh
docker build -t ksc-mcp:0.1.0 .
docker compose up -d
docker compose ps
docker compose logs -f ksc-mcp
```

### Connect an MCP client

1. Run `curl -fsS http://127.0.0.1:8000/healthz` to check that the process is up.
2. Select Streamable HTTP in your client and enter `http://127.0.0.1:8000/mcp`.
   Set the header to `Authorization: Bearer <MCP_BEARER_TOKEN>`, substituting the
   value you generated earlier.
3. Ask the client to call `get_ksc_server_info`. This checks the connection to
   KSC and reads the Administration Server version. The health endpoint only
   checks the MCP process.

For remote access, terminate TLS at a reverse proxy. Set `MCP_ALLOWED_HOSTS` to
a JSON array containing the external host, for example `["ksc-mcp.example.org"]`.
For browser clients, set `MCP_ALLOWED_ORIGINS` to the trusted browser origins,
for example `["https://client.example.org"]`. See [Excel downloads](#excel-downloads)
for proxy routing and the [deployment guide in Russian](docs/deployment.md)
for offline image transfer, HTTPS and client setup.

## Find a host

For a quick overview, call `get_host_card` with an exact name, FQDN or internal
KSC ID. The following JSON examples show the arguments to pass to each MCP tool.

```json
{
  "query": "srv-01.example.org",
  "include_hardware": true,
  "include_vulnerabilities": true
}
```

If several devices match, check their groups and FQDNs. Repeat the call with
the chosen candidate's `host_id` as `query`. For more candidates, pass
`next_candidate_offset` as `candidate_offset` with the original query.
Check `unavailable_sections` before interpreting an empty section.

Use `search_hosts` for partial names. The internal `KLHST_WKS_HOSTNAME` is the
`host_id` used by other tools. Use `list_groups` to obtain a numeric `group_id`.
For paginated results, pass `next_offset` as `offset` and keep the filters
unchanged. Each page reads KSC again, so results can change between calls.

| What you need | Tools |
| --- | --- |
| Administration Server version | `get_ksc_server_info` |
| Host identity, group membership and overview | `search_hosts`, `list_groups`, `get_host`, `get_host_card` |
| Processors, memory and disks | `list_host_hardware` |
| Installed applications and executable files | `list_host_software`, `search_host_executables` |
| Managed products and component versions | `list_host_ksc_products`, `list_host_ksc_components` |
| Group policies and active host profiles | `list_group_policies`, `list_host_policy_profiles` |
| Local and group tasks | `list_host_tasks`, `list_group_tasks` |
| Vulnerabilities on one device | `list_host_vulnerabilities` |

### Operating system, applications and services

Read `card.host.os_name`, `os_version`, `os_build` and `os_release_id` for OS
details. The Linux kernel version is the numeric version KSC recorded.
For a specific application, pass the host ID and a query such as
`Example Editor` to `list_host_software`. It searches display names, publishers
and product IDs. Check `DisplayVersion` and compare `inventory_count` with
the number of matches.

For service binaries, try `search_host_executables` with a filename or product
name such as `demoagent.service`. The search strips the `.service` suffix.
File and product versions describe the executable. Use the software registry
for package versions. Launch counts and last start times describe past activity.

## Group reports

Use the corresponding export tool with the same scope and filters to download
a workbook. Omit pagination arguments for full reports. Event exports have their
own pagination rules, described under [Events](#events).

| Subject | MCP report | Excel export |
| --- | --- | --- |
| Application versions | `report_group_software_versions` | `export_group_software_versions` |
| Endpoint protection | `report_group_protection` | `export_group_protection` |
| Vulnerabilities and CVEs | `report_group_vulnerabilities` | `export_group_vulnerabilities` |
| Patch installation | `report_group_patch_status` | `export_group_patch_status` |
| Task results by host | `report_group_task_status` | `export_group_task_status` |

### Software versions

To check an application without configuring a product list, call
`report_group_software_versions` with its name and a group ID.

```json
{"group_id": 7, "product": "Example Editor", "include_subgroups": false}
```

By default the report includes descendant groups. To track applications across
reports and host cards, set this variable in your local `.env` and restart the server.

```dotenv
KSC_SOFTWARE_PRODUCTS='{"editor":["Example Editor","example-edit"],"viewer":["Example Viewer"]}'
```

With this configuration, `product="editor"` matches either alias in the display
name or product ID. Matching ignores case and punctuation. Omit `product` to
scan all configured applications. With an empty configuration, supply a product
explicitly. Host cards use the configured list for `third_party_software_versions`.

| Status | How to interpret it |
| --- | --- |
| `found` | At least one inventory entry matched. |
| `not_found` | KSC returned inventory entries and none matched. |
| `no_data` | KSC returned no inventory entries. Installation is unknown. |
| `error` | The inventory request failed for this host. |

Each component and version pair counts distinct hosts. A host with two versions
can appear in both counts. Pagination affects host details only. Every call
recalculates the summary across the full scope.

### Endpoint protection

Use `report_group_protection` with `group_id` to review KSC status reasons,
Network Agent contact and protection components. Descendant groups are included
by default. To find devices with stale agent contact, pass these arguments.

```json
{"group_id": 7, "stale_after_hours": 24, "filters": {"agent_contact_quality": "stale"}}
```

The default 24-hour threshold applies independently to host information,
agent contact and database updates. Each can be `fresh`, `stale` or `unknown`.
KSC status reasons are reported separately. Check component availability
before drawing conclusions from an empty list.

### Vulnerabilities and CVEs

Start with `report_group_vulnerabilities` and `{"group_id": 7}`.
`filters.state` defaults to `current` and also accepts `historical` and `all`.
One finding can reference several CVEs. Use the distinct host counts to
estimate impact and the finding counts to review individual instances.

Check `coverage`, `partial` and `error_host_ids` before interpreting a zero.
Hosts without rows and hosts whose data could not be read need separate review.
The response previews up to 25 CVEs and 25 host IDs with errors. Export the
report for the full selection. If a batch of up to 50 hosts exceeds 50,000
source rows or the report exceeds 50,000 selected findings, narrow the scope.

### Patch installation

Use `report_group_patch_status` to follow a finding from task assignment to
installation. Filter by CVE, host, instance, severity or `installation_state`.
An assigned task can cover only part of the affected hosts. Check the recorded
installation result, reboot requirement and observation time before marking
a finding resolved. `missing_link` indicates that the report could not link the
records. Check `timestamp_quality` and `agent_contact_quality` independently.

### Task status and history

Find the task in `list_group_tasks` and pass its `strTask` value as `task_id`
to `report_group_task_status`. Filter by group, host or state to investigate
failures. `no_data` means KSC supplied no status for the host. For a single
host, call `get_task_host_history` with `task_id`, `host_id` and a `period`
containing `start_time` and `end_time`.

## Events, incidents and detections

Choose the time field that matches your question. Events use publication time,
incidents use creation time and detections use detection time. Supply timestamps
with a time zone. The start is inclusive and the end is exclusive.

### Events

To retrieve critical events published on a given UTC day, call `search_events`.
Replace the example dates and group ID with values from your environment.

```json
{
  "query": {
    "start_time": "2026-12-17T00:00:00Z",
    "end_time": "2026-12-18T00:00:00Z",
    "group_id": 7,
    "severity": "critical"
  },
  "offset": 0,
  "limit": 25
}
```

Use `event_type` for an exact KSC event type. Severity accepts `information`,
`warning`, `error` or `critical`. A group filter selects direct members.
Combining it with `host_id` selects the intersection. Compare publication and
registration times when reconstructing a timeline. Pass the same `query` to
`export_events` to download up to 10,000 rows per workbook. Use `offset` and
`limit` to select a smaller range and follow `next_offset` for additional rows.

### Incidents

Use `list_incidents` with a creation window and optional `host_id`, `severity`
or `handled` filters. For example, to find critical incidents awaiting review,
use the following arguments.

```json
{
  "query": {
    "start_time": "2026-12-17T00:00:00Z",
    "end_time": "2026-12-18T00:00:00Z",
    "severity": "critical",
    "handled": false
  }
}
```

Pass the chosen `incident_id` to `get_incident_card`. Check `unavailable_sections`
and `body_truncated` for missing context. Use `source_product` for explicit
attribution. The managed product list only describes software on the device.
Pass `event_context.timeline_query` to `search_events` to review nearby activity.
Check `explicit_event_ids` for direct links. Use `export_incidents` for the queue.

### Detections

Call `report_detections` with a time window and optional host, direct group or
outcome filters. For example, to review unresolved or ambiguous results, use
the following arguments.

```json
{
  "query": {
    "start_time": "2026-12-17T00:00:00Z",
    "end_time": "2026-12-18T00:00:00Z",
    "group_id": 7,
    "outcomes": ["not_cured", "unresolved", "unknown_result", "source_unavailable",
                 "conflicting_result", "multiple_results"]
  }
}
```

The report groups related rows before applying the outcome filter. A detection
with both `reported` and `blocked` matches a filter for `blocked` and counts once
under `multiple_results`. Inspect `source_quality`, `conflicting_fields` and
`unidentified_rows` when reconciling source rows with the detection count.
Use `export_detections` with the same query for a workbook.

## Access and revision audits

### Roles

Call `report_access_roles` without a group to list visible roles. Pass a direct
administration `group_id` to include aggregate assignment counts. The `areas`
summary counts explicit permissions and prohibitions by functional area.
A role can appear in both counts. Check `definition_status` before interpreting
the totals. A partial definition covers only the areas KSC returned.
Use `export_access_roles` with the same scope for Excel.

### Object revisions

Use `report_object_revisions` to read retained revision metadata for one object.
For example, to review a policy over one UTC day, pass the following arguments.

```json
{
  "query": {
    "object_type": "policy",
    "object_id": "42",
    "start_time": "2026-12-01T00:00:00Z",
    "end_time": "2026-12-02T00:00:00Z"
  }
}
```

Use `KLPOL_ID` from `list_group_policies` for a policy, `strTask` from
`list_group_tasks` for a task or `id` from `list_groups` for a group.
Pass the identifier as a string. Keep the query and `selection_id` when
requesting subsequent pages with `next_offset`. An empty result leaves
the audit recording status unknown. Use `export_object_revisions` to
download the selected revision metadata.

## Excel downloads

Open `download_url` within ten minutes. Anyone with the link can retrieve
the file while it is valid. To share the report, send the downloaded workbook.
Restarting the process clears its in-memory exports.

Route `/mcp` and `/exports/` to the same process. Preserve the external `Host`
and keep download tokens out of proxy logs. HTTP downloads are available on
`localhost`, `127.0.0.1` and `::1`. Other hosts require HTTPS. If a proxy
terminates TLS, forward `X-Forwarded-Proto: https` and set Uvicorn's
`FORWARDED_ALLOW_IPS` to the trusted proxy address.

## Logs and troubleshooting

The server writes one JSON object per line to stderr. Look in `record` for
the timestamp, level and English message, and in `record.extra` for event fields.

| Symptom | What to check |
| --- | --- |
| Health check succeeds but a tool fails | Call `get_ksc_server_info`. Check KSC credentials, API access and the account's permissions for the requested section. |
| KSC TLS connection fails | Inspect `error_chain` and `ksc_verify_tls`. Verify the hostname and the CA file path as seen by the running process. |
| A report has gaps | Review coverage, timestamps and per-host errors. Check whether KSC has recent inventory for the affected devices. |
| A download fails | Check link expiry, proxy routing and whether the serving process restarted. |

`LOG_LEVEL=INFO` records HTTP status, tool name, duration and KSC errors.
Use `LOG_LEVEL=DEBUG` for successful KSC calls and health probes.
Match the client's `X-Request-ID` to `request_id` and KSC's `X-KSC-RequestId`
to `ksc_request_id`. Logs omit credentials, tool arguments and KSC response bodies.

## Development

```sh
uv run ruff check .
uv run ruff format --check src tests
uv run ty check
uv run pytest -q
```

Tests simulate KSC HTTP responses and exercise the tools through MCP.
For the API method map and assumptions to check against a live server, see
the [KSC Open API notes](docs/ksc-api.md) and the
[security operations guide](docs/ksc-api-soc.md), both in Russian.
