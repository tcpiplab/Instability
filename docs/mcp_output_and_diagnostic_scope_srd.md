# SRD: MCP Tool Output and Diagnostic Scope

Status: implemented 2026-12-15.

## 1. Purpose

A language model that drives Instability through the MCP server is hampered by
two defects. Many tools return a result that the MCP server reduces to the
single word "Success" or to "Tool failed without providing error details", so
the model receives no data. Separately, the scope check rejects basic
connectivity diagnostics against any public IP address, so the model cannot run
`ping_host 8.8.8.8`.

This document specifies fixes for both defects, and for three smaller defects
found in the same code paths.

## 2. Background

### 2.1 How it was found

On 2026-12-15 the operator used a local Llama.cpp web UI chat connected to the
Instability STDIO MCP server. `resolve_hostname` returned "Success" with no
output, which confused the model. The model also behaved as though almost
nothing was in scope.

### 2.2 What was measured

The MCP handler `InstabilityChatbotMCPServer.call_tool` was called directly with
the scope file as it stood that morning. The handler returned the following.

| Call | Text returned to the MCP client |
| --- | --- |
| `ping_host 8.8.8.8` | Scope violation |
| `traceroute_host 1.1.1.1` | Scope violation |
| `test_port_connectivity 8.8.8.8 53` | Scope violation |
| `test_port_connectivity` against an unreachable port | `Error- Exit Code - 1` and nothing else |
| `resolve_hostname` when resolution fails | "Tool failed without providing error details" |
| `load_scope_config` | "Tool failed without providing error details" |
| `get_scope_summary` | Only the one listed public address, with no mention of the local network |

The success case of `resolve_hostname` was not observed live, because the test
environment had no network access. The empty "Success" follows from the code
described in section 2.3.

### 2.3 Why tool output is empty

`_handle_tool_execution` in `instability_mcp/mcp_server.py` prints a successful
result only from the keys `stdout`, `raw_output` or `parsed_data`. A failed
result is printed only from `error_message`, `stderr` and `exit_code`.

`resolve_hostname` returns its answer in the key `resolved_ips` and its failure
message in the key `error`. Neither key is read. The same is true of every tool
in `network/dns_diagnostics.py`, `network/email_diagnostics.py` and
`network/web_connectivity.py`, and of most tools in `network_tools/`.

Two further cases lose information:

- A result with the key `stdout` present but empty prints an empty code block,
  even when `parsed_data` holds the answer.
- A result dictionary with no `success` key, such as the one returned by
  `load_scope_config`, is reported as a failure.

### 2.4 Why diagnostics are blocked

`_enforce_scope` in `core/tools_registry.py` applies the scope policy to every
tool in the `NETWORK_DIAGNOSTICS` and `PENTESTING` categories. The scope policy
permits private addresses and the public addresses listed in
`memory/target_scope.md`. `ping_host`, `traceroute_host` and
`test_port_connectivity` are in the `NETWORK_DIAGNOSTICS` category, so the
policy written for port scanning also governs a single ping.

### 2.5 Three holes in the same check

- **Hostnames are never checked.** `is_target_in_scope` returns "in scope" for
  any target that is not an IPv4 address. `nmap_scan` therefore accepts any
  hostname on the internet.
- **The `network` parameter is never checked.** `_TARGET_PARAMS` does not
  contain the name `network`, so `network_discovery` accepts any public range.
- **Authorizations are read from the whole file.** `load_scope_config` collects
  ranges and bold list-line addresses wherever they appear. An address written
  in bold under "Out-of-Scope" in order to exclude it is therefore authorized.

### 2.6 The scope functions are exposed as tools by accident

`core/scope_enforcement.py` has no `get_module_tools` function, so the registry
falls back to exposing every public function in the module. The MCP client is
offered `load_scope_config`, `is_target_in_scope` and `get_scope_summary`.
`get_scope_summary` omits the local network whenever the scope type is not
exactly "local network only", so the summary understates the scope.

## 3. Scope

In scope:

- The result formatter in `instability_mcp/mcp_server.py`.
- The scope check in `core/tools_registry.py` and `core/scope_enforcement.py`.
- The matching scope check in `validate_tool_call` in `chatbot.py`.
- The description of `test_port_connectivity`.
- New tests under `tests/`.

Out of scope:

- The Llama.cpp tool-call parsing fault that merged the model's own reasoning
  text into a `target` argument. That fault is outside this repository.
- The colon replacement in `_sanitize_text_content`, which rewrites
  "Port 53/tcp: open" as "Port 53/tcp - open".
- IPv6 targets, which the target validator rejects.
- The audit log, which records "success" for a tool call that returned a
  failure and does not record the target of a call.
- Rewriting the individual tools to use the standard result format.

## 4. Goals

1. No tool call through the MCP server returns a bare "Success" or a bare
   "Tool failed without providing error details" when the tool returned data.
2. Connectivity diagnostics work against any address when the scope file says
   so, without an entry for each address.
3. Scanning tools are limited to the authorized scope whether the target is
   given as an address, a hostname or a network range.
4. The model can ask what the scope is and receive an accurate answer.

## 5. Architecture

### 5.1 One formatter function with a fallback

The formatting logic moves out of the `_handle_tool_execution` method into a
module-level function `format_tool_result(tool_name, result)` that returns the
text. A module-level function can be tested without constructing the server.

For a dictionary result, the function chooses the body as follows.

1. If the result has `success` set to true, the body is the first non-empty
   value among `stdout`, `raw_output` and `parsed_data`.
2. If the result has `success` set to false, the body is the error message taken
   from `error_message` or, when `error_message` is empty, from `error`. The
   existing lines for the error type, `stderr` and the exit code are kept. A
   non-empty `stdout` is appended, so that "Port 53/tcp: closed/filtered"
   reaches the model.
3. If step 1 or step 2 produced no body, or the result has no `success` key, the
   body is the whole result as JSON, with the bookkeeping keys removed. The
   bookkeeping keys are `success`, `silent`, `tool_name`, `timestamp`,
   `execution_time`, `command_executed` and `options_used`.

The existing branch for `security_restriction` results with manual commands is
unchanged. The existing sanitizing of text is unchanged.

### 5.2 The scope file sets a separate policy for diagnostics

Coding Style Rules v4.3 require every tool that makes a network connection to
validate its target against a scope defined in configuration. Diagnostic tools
therefore keep passing through `_enforce_scope`. The change is that the scope
file can declare a wider policy for diagnostic tools than for scanning tools.

`target_scope.md` gains one optional metadata line:

```
*Diagnostics scope: any host*
```

`load_scope_config` returns a new boolean key, `diagnostics_any_host`, which is
true only when that line is present with exactly that value. When the line is
absent, diagnostic tools are held to the scanning scope, which is the behavior
today.

`_enforce_scope` in `core/tools_registry.py` sorts each tool into one of two
tiers:

- **Scanning tools** are every tool in the `PENTESTING` category, plus the tools
  named in a new constant `_SCANNING_TOOLS`. The constant holds one name today,
  `scan_local_network`, which sweeps a whole network from the
  `NETWORK_DIAGNOSTICS` category. Scanning tools are always held to the
  scanning scope.
- **Diagnostic tools** are the remaining tools in the `NETWORK_DIAGNOSTICS`
  category. A diagnostic tool skips the address check when
  `diagnostics_any_host` is true.

`_TARGET_PARAMS` gains the name `network`.

`validate_tool_call` in `chatbot.py` uses the same rule through a new registry
method, `ToolRegistry.check_scope`, so the terminal chatbot stops asking the
operator to confirm a ping to a public address.

With the line present, `ping_host`, `ping_target`, `traceroute_host` and
`test_port_connectivity` accept any valid target. `nmap_scan`,
`quick_port_scan`, `network_discovery`, `service_version_scan`,
`os_detection_scan`, `comprehensive_scan` and `scan_local_network` remain
limited to private addresses and the hosts listed in the scope file.

### 5.3 Hostnames are checked literally for scanning tools

Coding Style Rules v4.3 require hostname scope to be applied to the literal
hostname the operator authorized, and not to the addresses the hostname resolves
to, because a resolved address can differ between the check and the scan.

For a scanning tool, a hostname is in scope only when the hostname appears in
`target_scope.md` in a list line of the form `- **hostname** - description`.
The hostname must contain a dot, so that a one-word bold label elsewhere in the
file is not read as a hostname. The comparison ignores case and a trailing dot.
The authorization check makes no DNS lookup. Section 5.4 describes the one case
in which a hostname is resolved.
`load_scope_config` returns the listed hostnames under a new key,
`explicit_hostnames`.

For a diagnostic tool, a hostname is in scope when `diagnostics_any_host` is
true or when the hostname is listed.

This change tightens the check for scanning tools. A scanning tool aimed at an
unlisted hostname is refused after the change and is accepted today. That
includes local names such as a router's hostname, which must be listed or
scanned by address.

### 5.4 Authorizations come from one section, and exclusions win

`load_scope_config` reads authorized ranges, addresses and hostnames only from
the body of the `## In-Scope Targets` section. A file with no such section
authorizes no public target.

The same three forms written in the body of the `## Out-of-Scope` section are
exclusions, returned under the keys `excluded_cidrs`, `excluded_ips` and
`excluded_hostnames`. `is_target_in_scope` checks exclusions before anything
else:

- An address or range is refused when it overlaps an excluded address or range.
  A sweep of a network that contains one excluded host is therefore refused.
- A hostname is refused when the literal hostname is excluded.

An exclusion applies to diagnostic tools as well as scanning tools, and applies
even when the same target is also listed under `## In-Scope Targets`.

Two further rules stop a target from reaching an excluded address by another
route. Both were added on 2026-12-15 after the first implementation was merged.

- **An address must be written canonically.** A numeric target that the Python
  `ipaddress` module does not accept is refused for every tool. Examples are
  `192.168.1.050` and `3232235816`, which `ping` reads as 192.168.1.40 while a
  string comparison does not. A target is treated as numeric when it contains a
  colon or when its last dot-separated label is a decimal, octal or hexadecimal
  number. An IPv4-mapped IPv6 address is compared as its IPv4 address.
- **A hostname is checked against excluded addresses.** When the scope file
  excludes any address or range, a hostname is resolved and is refused if any
  resolved address is excluded. A hostname that does not resolve is also
  refused, because it cannot be shown to avoid the exclusions. When the scope
  file excludes no address, no lookup is made and behavior is unchanged.

Targets mentioned in any other section of the file have no effect.

### 5.5 The model is offered one scope tool, and the tool is accurate

`core/scope_enforcement.py` gains a `get_module_tools` function that registers
`get_scope_summary` only. `load_scope_config` and `is_target_in_scope` are no
longer offered to the model.

`get_scope_summary` states three things in every case: whether connectivity
diagnostics may target any host, whether private addresses may be scanned, and
which public addresses and hostnames may be scanned. The summary also names the
excluded targets when the scope file has any.

### 5.6 Smaller corrections

- The description of `test_port_connectivity` becomes "Test whether a TCP port
  on a host accepts connections. UDP is not tested."
- The "Invalid target" error quotes at most 80 characters of the rejected value
  and quotes the value once. Today a malformed target is echoed twice in full.
- A range target such as `198.51.100.0/25` is in scope when a range listed in
  the scope file contains the whole of it. Today only single addresses are
  compared against listed ranges, which would refuse every listed public range
  once the `network` parameter is checked.

## 6. Configuration

No new constants in `config.py`. `memory/target_scope.md` gains two recognized
forms: the `*Diagnostics scope: any host*` line described in section 5.2 and the
bold hostname line described in section 5.3. The operator's scope file already
contains both forms. `create_default_target_scope` in `memory/memory_manager.py`
does not write the diagnostics line, so a fresh installation starts with
diagnostics restricted.

## 7. Failure modes

| Condition | Behavior |
| --- | --- |
| Scope file missing or unreadable | Every tool is limited to private addresses, as today. |
| Diagnostics line absent or misspelled | Diagnostic tools are held to the scanning scope, as today. |
| DNS is down and a scanning tool is given a listed hostname | In scope, because the check makes no DNS lookup. |
| A scanning tool is given an unlisted hostname | Out of scope, with a message naming the list format to use. |
| A target is listed under both In-Scope Targets and Out-of-Scope | Refused. The exclusion wins. |
| An address has a leading zero or is written as one integer | Refused for every tool, with a message asking for the plain dotted form. |
| DNS is down, the scope file excludes an address, and a tool is given a hostname | Refused, with a message saying the hostname could not be resolved. |
| DNS is down and the scope file excludes no address | Unchanged. The tool runs and reports the resolution failure itself. |
| The scope file has no In-Scope Targets section | No public target is authorized. Private addresses follow the scope type, as today. |
| A tool returns a value that is not JSON serializable | The formatter falls back to the string form of the result, as today. |
| A tool returns a dictionary with no recognized keys | The whole dictionary is printed as JSON. |

## 8. Testing

Two new test files run under `python instability.py run-tests`. Neither needs
network access.

`tests/test_mcp_result_format.py` covers `format_tool_result`:

- A success with only tool-specific keys, shaped like the `resolve_hostname`
  result, prints the resolved addresses.
- A success with an empty `stdout` and a populated `parsed_data` prints the
  parsed data.
- A failure that carries its message under `error` prints the message.
- A failure with a non-empty `stdout` prints the `stdout` text.
- A dictionary with no `success` key is printed as data and not as an error.

`tests/test_scope_enforcement.py` covers the scope rules with scope
configurations built in the test:

- `ping_host` metadata with a public address passes `_enforce_scope` when the
  diagnostics line is present and is refused when the line is absent.
- `nmap_scan` metadata with an unlisted public address is refused in both cases.
- `network_discovery` metadata with a public range is refused.
- `scan_local_network` metadata with a public range is refused even when the
  diagnostics line is present.
- A listed hostname is in scope for a scanning tool, regardless of case.
- An unlisted hostname is refused for a scanning tool and accepted for a
  diagnostic tool when the diagnostics line is present.
- An address, a range and a hostname written under Out-of-Scope authorize
  nothing and are refused for diagnostic and scanning tools alike.
- A private range that contains an excluded host is refused.
- An exclusion wins over an In-Scope listing of the same target.
- Targets written outside both sections are ignored.
- Addresses with a leading zero, in integer form and in three-part form are
  refused for both tiers, with and without exclusions.
- A hostname that resolves to an excluded address or into an excluded range is
  refused, including a hostname listed under In-Scope Targets. The resolver is
  replaced by a stub.
- A hostname that does not resolve is refused when an address is excluded.
- No lookup is made when the scope file excludes only hostnames.
- `get_scope_summary` mentions the local network in mixed scope.

Manual check by the operator after the change: restart the MCP server, then ask
the Llama.cpp chat to resolve a hostname, ping 8.8.8.8, and run a quick port
scan of 8.8.8.8. The first two must return data and the third must be refused.

## 9. Known limitations

- A listed hostname authorizes whatever address the hostname resolves to when
  the scan runs. The operator accepts that by listing the hostname, so only
  hostnames whose DNS the operator controls should be listed.
- The hostname check against excluded addresses resolves the hostname once, and
  the tool resolves it again when it runs. A hostname whose answer changes
  between the two lookups can still reach an excluded address.
- With an address excluded, each call that names a hostname waits for one DNS
  lookup before the tool starts. A dead resolver makes that wait as long as the
  system resolver's timeout.
- With the diagnostics line present, a model can ping or trace to any address on
  the internet. Each call sends a handful of packets, and the MCP rate limit
  still applies.
- Tools that return neither the standard keys nor readable tool-specific keys
  will print raw JSON. Raw JSON is less tidy than curated output and is still
  far more useful to a model than an empty result.
