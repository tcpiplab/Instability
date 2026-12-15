"""
Scope enforcement for Instability v3.

Loads the target scope from memory/target_scope.md and validates that
tool targets fall within the authorized engagement scope before execution.

Scope types understood:
  - "local network only"  : only RFC-1918 / loopback / link-local addresses
  - CIDR list             : any ranges listed under "## In-Scope Targets"

Two tiers of tool are checked. Scanning tools are always held to the scope
above. Diagnostic tools such as ping and traceroute are held to the same scope
unless the file carries the line "*Diagnostics scope: any host*".

Authorizations are read only from the "## In-Scope Targets" section. Anything
listed under "## Out-of-Scope" is refused for every tool, whatever else the file
says.
See docs/mcp_output_and_diagnostic_scope_srd.md.
"""

import ipaddress
import re
import socket
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from config import TARGET_SCOPE_FILE, PRIVATE_NETWORK_RANGES

# The only value of the "*Diagnostics scope: ...*" line that widens diagnostics
DIAGNOSTICS_ANY_HOST_VALUE = "any host"

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# A label that the system resolver would read as a number: decimal, octal or hex.
# No real hostname ends in such a label, but "192.168.1.050" and "3232235816" do,
# and ping reads both as addresses.
_NUMERIC_LABEL_PATTERN = re.compile(r'^(?:0[xX][0-9A-Fa-f]*|[0-9]+)$')

# Level-two headings of target_scope.md that the parser reads targets from
IN_SCOPE_HEADING = "In-Scope Targets"
OUT_OF_SCOPE_HEADING = "Out-of-Scope"

_IPV4_PATTERN = r'(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)'

# A range anywhere in a section, e.g. "192.168.1.0/24"
_CIDR_PATTERN = re.compile(r'\b' + _IPV4_PATTERN + r'/(?:[0-9]|[12]\d|3[0-2])\b')

# An address at the start of a list line in bold, e.g. "- **203.0.113.10** - note"
_LISTED_IP_PATTERN = re.compile(
    r'^\s*-\s*\*\*(' + _IPV4_PATTERN + r')\*\*', re.MULTILINE
)

# A hostname in the same list-line form. A dot is required so that a one-word
# bold label such as "- **Notes** - ..." is not read as a hostname.
_LISTED_HOSTNAME_PATTERN = re.compile(
    r'^\s*-\s*\*\*([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\.?\*\*', re.MULTILINE
)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def _section_text(scope_text: str, heading: str) -> str:
    """
    Return the body of one level-two section of the scope file.

    Args:
        scope_text: Full text of target_scope.md.
        heading   : Heading text without the leading "## ".

    Returns:
        The text from the heading to the next level-two heading or the end of
        the file, or an empty string when the heading is absent.
    """
    section_pattern = re.compile(
        r'^##[ \t]+' + re.escape(heading) + r'[ \t]*$(.*?)(?=^##[ \t]|\Z)',
        re.MULTILINE | re.DOTALL | re.IGNORECASE,
    )
    match = section_pattern.search(scope_text)
    return match.group(1) if match else ""


def _parse_listed_targets(section_text: str) -> Tuple[List[str], List[str], List[str]]:
    """
    Extract the ranges, addresses and hostnames written in one section.

    Args:
        section_text: Body of one section, from _section_text().

    Returns:
        Tuple of (cidr_ranges, ip_addresses, hostnames). Hostnames are lowercase
        without a trailing dot.
    """
    cidr_ranges = _CIDR_PATTERN.findall(section_text)
    ip_addresses = _LISTED_IP_PATTERN.findall(section_text)
    hostnames = [
        _normalize_hostname(name)
        for name in _LISTED_HOSTNAME_PATTERN.findall(section_text)
        if name not in ip_addresses
    ]
    return cidr_ranges, ip_addresses, hostnames


def load_scope_config() -> Dict:
    """
    Parse target_scope.md and return a structured scope configuration.

    Authorized targets are read only from the "## In-Scope Targets" section, so
    a host that is merely mentioned elsewhere in the file authorizes nothing.
    Targets written under "## Out-of-Scope" are returned as exclusions.

    Returns:
        Dict with keys:
            scope_type           : str  - raw scope type string from the file header
            cidr_ranges          : list - authorized CIDR ranges
            explicit_ips         : list - individually authorized IPv4 addresses
            explicit_hostnames   : list - individually authorized hostnames, lowercase
            excluded_cidrs       : list - CIDR ranges that are always refused
            excluded_ips         : list - IPv4 addresses that are always refused
            excluded_hostnames   : list - hostnames that are always refused, lowercase
            diagnostics_any_host : bool - True when diagnostic tools may target any host
            local_only           : bool - True when scope_type is "local network only"
            loaded               : bool - False if the file could not be read
    """
    config = {
        "scope_type": "local network only",
        "cidr_ranges": [],
        "explicit_ips": [],
        "explicit_hostnames": [],
        "excluded_cidrs": [],
        "excluded_ips": [],
        "excluded_hostnames": [],
        "diagnostics_any_host": False,
        "local_only": True,
        "loaded": False,
    }

    try:
        scope_text = Path(TARGET_SCOPE_FILE).read_text()
        config["loaded"] = True

        # Extract scope type from metadata line e.g. "*Scope type: local network only*"
        scope_type_match = re.search(r'\*Scope type:\s*(.+?)\*', scope_text)
        if scope_type_match:
            config["scope_type"] = scope_type_match.group(1).strip().lower()

        config["local_only"] = "local network only" == config["scope_type"]

        (
            config["cidr_ranges"],
            config["explicit_ips"],
            config["explicit_hostnames"],
        ) = _parse_listed_targets(_section_text(scope_text, IN_SCOPE_HEADING))

        (
            config["excluded_cidrs"],
            config["excluded_ips"],
            config["excluded_hostnames"],
        ) = _parse_listed_targets(_section_text(scope_text, OUT_OF_SCOPE_HEADING))

        diagnostics_match = re.search(
            r'^\*Diagnostics scope:\s*(.+?)\*\s*$', scope_text, re.MULTILINE
        )
        if diagnostics_match:
            declared = diagnostics_match.group(1).strip().lower()
            config["diagnostics_any_host"] = declared == DIAGNOSTICS_ANY_HOST_VALUE

    except (FileNotFoundError, PermissionError):
        # File missing or unreadable - default to local-only as safe fallback
        pass

    return config


def _normalize_hostname(hostname: str) -> str:
    """
    Reduce a hostname to the form used for scope comparison.

    Args:
        hostname: Hostname as written by the operator or supplied to a tool.

    Returns:
        The hostname in lowercase without a trailing dot.
    """
    return hostname.strip().lower().rstrip(".")


def _is_private_address(target: str) -> Tuple[bool, Optional[str]]:
    """
    Check whether a target resolves to a private / loopback / link-local address.

    Args:
        target: IP address or CIDR string.

    Returns:
        Tuple of (is_private, canonical_form).  canonical_form is None on parse
        failure.
    """
    try:
        # Try as a plain IP first
        addr = ipaddress.ip_address(target)
        return addr.is_private or addr.is_loopback or addr.is_link_local, str(addr)
    except ValueError:
        pass

    try:
        # Try as a network (CIDR)
        net = ipaddress.ip_network(target, strict=False)
        private = net.is_private or net.is_loopback or net.is_link_local
        return private, str(net)
    except ValueError:
        return False, None


def _is_in_cidr_list(target: str, cidr_ranges: List[str]) -> bool:
    """
    Return True if *target* falls within any of *cidr_ranges*.

    A target that is itself a range is in the list only when one listed range
    contains the whole of it.

    Args:
        target     : IP address or CIDR string.
        cidr_ranges: List of CIDR strings.
    """
    try:
        target_network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False
    for cidr in cidr_ranges:
        try:
            authorized = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if target_network.version == authorized.version and target_network.subnet_of(authorized):
            return True
    return False


def _parse_address_target(target: str) -> Optional[IPNetwork]:
    """
    Parse a target that is written as a canonical address or range.

    Only the forms that the ipaddress module accepts are parsed. An address
    with a leading zero, or one written as a single integer, is not parsed,
    because the scope check and the tool would disagree about which host it
    names. An IPv4-mapped IPv6 address is returned as its IPv4 address.

    Args:
        target: Target supplied to a tool.

    Returns:
        The target as a network, where a single address is a one-address
        network, or None when the target is not a canonical address or range.
    """
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return None

    if isinstance(network, ipaddress.IPv6Network):
        mapped = network.network_address.ipv4_mapped
        if mapped is not None and network.prefixlen >= 96:
            return ipaddress.ip_network(f"{mapped}/{network.prefixlen - 96}", strict=False)
    return network


def _looks_like_malformed_address(target: str) -> bool:
    """
    Report whether a target that failed to parse is still address-like.

    Such a target must be refused rather than treated as a hostname, because
    the system resolver would turn it into an address the scope check never saw.

    Args:
        target: Target that _parse_address_target() could not parse.

    Returns:
        True when the target contains a colon or its last dot-separated label
        is a decimal, octal or hexadecimal number.
    """
    if ":" in target:
        return True
    last_label = target.rstrip(".").rsplit(".", 1)[-1]
    return bool(_NUMERIC_LABEL_PATTERN.match(last_label))


def _overlapping_exclusion(network: IPNetwork, scope_config: Dict[str, Any]) -> Optional[str]:
    """
    Find the Out-of-Scope address or range that a network overlaps, if any.

    Overlap is used rather than containment, so a sweep of a network that
    contains one excluded host is matched.

    Args:
        network     : Canonical target from _parse_address_target().
        scope_config: Scope config dict from load_scope_config().

    Returns:
        The matching Out-of-Scope entry as written in the file, or None.
    """
    excluded = scope_config.get("excluded_ips", []) + scope_config.get("excluded_cidrs", [])
    for entry in excluded:
        try:
            excluded_network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if network.version == excluded_network.version and network.overlaps(excluded_network):
            return entry
    return None


def _resolve_hostname(hostname: str) -> List[IPNetwork]:
    """
    Resolve a hostname to every address the system resolver returns for it.

    Args:
        hostname: Hostname supplied to a tool.

    Returns:
        The resolved addresses as one-address networks.

    Raises:
        OSError: If the hostname does not resolve.
        UnicodeError: If the hostname cannot be encoded for a DNS query.
    """
    address_info = socket.getaddrinfo(hostname, None)
    addresses = sorted({str(info[4][0]).split("%", 1)[0] for info in address_info})
    parsed = [_parse_address_target(address) for address in addresses]
    return [network for network in parsed if network is not None]


def _exclusion_reason(
    target: str,
    network: Optional[IPNetwork],
    scope_config: Dict[str, Any],
) -> Optional[str]:
    """
    Explain why the Out-of-Scope section refuses a target, if it does.

    An address or range is refused when it overlaps an excluded address or
    range. A hostname is refused when the literal hostname is excluded. When
    the scope file excludes any address, a hostname is also resolved and is
    refused if any resolved address is excluded or if it does not resolve,
    because an unresolved hostname cannot be shown to avoid the exclusions.
    No DNS lookup is made when the scope file excludes no addresses.

    Args:
        target      : IP address, CIDR, or hostname supplied to a tool.
        network     : The target parsed by _parse_address_target(), or None for
                      a hostname.
        scope_config: Scope config dict from load_scope_config().

    Returns:
        The reason for refusal, or None when no exclusion applies.
    """
    if network is not None:
        entry = _overlapping_exclusion(network, scope_config)
        if entry is None:
            return None
        return (
            f"Target '{target}' is refused because target_scope.md lists "
            f"'{entry}' under 'Out-of-Scope'"
        )

    if _normalize_hostname(target) in scope_config.get("excluded_hostnames", []):
        return (
            f"Target '{target}' is refused because target_scope.md lists "
            f"'{_normalize_hostname(target)}' under 'Out-of-Scope'"
        )

    if not (scope_config.get("excluded_ips") or scope_config.get("excluded_cidrs")):
        return None

    try:
        resolved = _resolve_hostname(target)
    except (OSError, UnicodeError):
        resolved = []
    if not resolved:
        return (
            f"Hostname '{target}' could not be resolved by DNS, so it cannot be checked "
            f"against the addresses that target_scope.md lists under 'Out-of-Scope'"
        )

    for address in resolved:
        entry = _overlapping_exclusion(address, scope_config)
        if entry is not None:
            return (
                f"Hostname '{target}' resolves to {address.network_address}, and "
                f"target_scope.md lists '{entry}' under 'Out-of-Scope'"
            )
    return None


def _is_hostname_in_scope(hostname: str, scope_config: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Check a hostname against the hostnames the operator listed in the scope file.

    The literal hostname is compared and no DNS lookup is made here. An address
    that a hostname resolves to can change between the check and the scan, so a
    resolved address is not evidence that the hostname was authorized.

    Args:
        hostname    : Hostname supplied to a tool.
        scope_config: Scope config dict from load_scope_config().

    Returns:
        Tuple of (in_scope: bool, reason: str).
    """
    if _normalize_hostname(hostname) in scope_config.get("explicit_hostnames", []):
        return True, f"Hostname '{hostname}' is an explicitly authorized host"
    return False, (
        f"Hostname '{hostname}' is not listed in target_scope.md. A hostname is in scope "
        f"only when it is listed under 'Authorized External Targets' as "
        f"'- **hostname** - description'. Use an IP address for a host on the local network."
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def is_target_in_scope(
    target: str,
    scope_config: Optional[Dict] = None,
    diagnostic: bool = False,
) -> Tuple[bool, str]:
    """
    Determine whether *target* is within the authorized engagement scope.

    A target listed under "Out-of-Scope" is refused first, for every caller. A
    hostname is authorized only when the operator listed that hostname under
    "In-Scope Targets". A hostname is resolved only to check it against excluded
    addresses, and only when the scope file excludes any.

    An address must be written canonically. A numeric target that the ipaddress
    module does not accept, such as "192.168.1.050" or "3232235816", is refused
    for every caller, because ping and nmap would read it as an address that
    this check never compared.

    Args:
        target      : IP address, CIDR, or hostname to check.
        scope_config: Pre-loaded scope config dict (from load_scope_config()).
                      Loaded fresh if not supplied.
        diagnostic  : True when the caller is a connectivity diagnostic such as
                      ping or traceroute. A diagnostic may target any host when
                      the scope file says so. False holds the target to the
                      scanning scope, which is the stricter and default check.

    Returns:
        Tuple of (in_scope: bool, reason: str).
    """
    if scope_config is None:
        scope_config = load_scope_config()

    target = target.strip()
    if not target:
        return False, "The target is empty"

    network = _parse_address_target(target)
    if network is None and _looks_like_malformed_address(target):
        return False, (
            f"Target '{target}' is not a canonical address. Write an IPv4 address as four "
            f"decimal numbers without leading zeros, for example 192.168.1.40."
        )

    exclusion = _exclusion_reason(target, network, scope_config)
    if exclusion is not None:
        return False, exclusion

    if diagnostic and scope_config.get("diagnostics_any_host"):
        return True, (
            f"Target '{target}' is allowed for diagnostics because target_scope.md "
            f"sets the diagnostics scope to any host"
        )

    if network is None:
        return _is_hostname_in_scope(target, scope_config)

    if isinstance(network, ipaddress.IPv6Network):
        return False, (
            f"Target '{target}' is an IPv6 address. target_scope.md authorizes IPv4 "
            f"addresses and hostnames only."
        )

    # Compare the canonical form, so "192.168.1.5/32" and "192.168.1.5" are one target
    canonical = str(network.network_address) if network.prefixlen == 32 else str(network)

    # --- Explicit individual IP allowlist (highest priority) ---
    if canonical in scope_config.get("explicit_ips", []):
        return True, f"Target '{target}' is an explicitly authorized host"

    # --- Explicit CIDR allowlist ---
    if scope_config["cidr_ranges"]:
        if _is_in_cidr_list(canonical, scope_config["cidr_ranges"]):
            return True, f"Target '{target}' is within authorized CIDR range"
        # Only deny here if there are no other authorization paths
        if not scope_config.get("explicit_ips"):
            return False, (
                f"Target '{target}' is outside the authorized scope. "
                f"Authorized ranges: {', '.join(scope_config['cidr_ranges'])}"
            )

    # --- Local network check (applies when scope type contains "local network") ---
    if "local network" in scope_config["scope_type"]:
        is_private, _ = _is_private_address(canonical)
        if is_private:
            return True, f"Target '{target}' is within private/local address space"
        if scope_config["local_only"]:
            return False, (
                f"Target '{target}' is a public/external address and the current "
                f"scope is 'local network only'. Update target_scope.md to authorize "
                f"external targets."
            )
        # Mixed scope (local + explicit externals): public IP not in explicit list is denied
        return False, (
            f"Target '{target}' is a public/external address not in the explicit "
            f"host allowlist. Add it to target_scope.md under 'Authorized External Targets'."
        )

    # Scope type not recognized - deny by default (fail secure)
    return False, (
        f"Scope type '{scope_config['scope_type']}' is not recognized. "
        f"Update target_scope.md with a supported scope type or explicit CIDR ranges."
    )


def _join_names(names: List[str]) -> str:
    """
    Join names into an English list.

    Args:
        names: One or more names.

    Returns:
        "a", "a and b", or "a, b and c".
    """
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + " and " + names[-1]


def get_scope_summary() -> str:
    """
    Describe which targets the tools may be used against.

    Call this before scanning to learn what is authorized. The answer covers
    connectivity diagnostics and scanning tools separately, because the scope
    file can allow diagnostics against any host while limiting scans.

    Returns:
        Sentences describing the diagnostics scope and the scanning scope. The
        text avoids colons, which the MCP server rewrites.
    """
    config = load_scope_config()

    allowed = []
    if config["local_only"] or "local network" in config["scope_type"]:
        allowed.append("private and local network addresses")
    if config["cidr_ranges"]:
        allowed.append(f"the ranges {_join_names(config['cidr_ranges'])}")
    if config["explicit_ips"]:
        allowed.append(f"the hosts {_join_names(config['explicit_ips'])}")
    if config["explicit_hostnames"]:
        allowed.append(f"the hostnames {_join_names(config['explicit_hostnames'])}")

    if allowed:
        scanning = (
            f"Scanning tools such as nmap and network sweeps may target {_join_names(allowed)}. "
            f"Any other scanning target is refused."
        )
    else:
        scanning = "Scanning tools such as nmap and network sweeps have no authorized targets."

    if config["diagnostics_any_host"]:
        diagnostics = (
            "Connectivity diagnostics such as ping, traceroute and single-port tests "
            "may target any host."
        )
    else:
        diagnostics = (
            "Connectivity diagnostics such as ping, traceroute and single-port tests "
            "are limited to the same targets as scanning tools."
        )

    summary = f"{diagnostics} {scanning}"

    excluded = config["excluded_cidrs"] + config["excluded_ips"] + config["excluded_hostnames"]
    if excluded:
        summary += f" Every tool is refused for the excluded targets {_join_names(excluded)}."
    if not config["loaded"]:
        summary += " The file target_scope.md could not be read, so the default scope applies."
    return summary


def get_module_tools() -> Dict[str, Any]:
    """
    Register the one scope function that is useful to a chatbot or MCP client.

    Without this function the registry would expose every public function in
    this module, including load_scope_config and is_target_in_scope, which are
    internal.

    Returns:
        Dict mapping the tool name to its ToolMetadata.
    """
    from core.tools_registry import ToolMetadata, ToolCategory, RiskLevel

    return {
        "get_scope_summary": ToolMetadata(
            name="get_scope_summary",
            function_name="get_scope_summary",
            module_path="core.scope_enforcement",
            description=(
                "Describe which targets are authorized. Reports the scope for "
                "connectivity diagnostics and for scanning tools separately."
            ),
            category=ToolCategory.SECURITY,
            parameters={},
            modes=["manual", "chatbot"],
            aliases=["scope", "show_scope"],
            examples=["get_scope_summary"],
            function_ref=get_scope_summary,
            risk_level=RiskLevel.LOW,
        )
    }
