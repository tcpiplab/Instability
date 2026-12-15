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
See docs/mcp_output_and_diagnostic_scope_srd.md.
"""

import ipaddress
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config import TARGET_SCOPE_FILE, PRIVATE_NETWORK_RANGES

# The only value of the "*Diagnostics scope: ...*" line that widens diagnostics
DIAGNOSTICS_ANY_HOST_VALUE = "any host"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def load_scope_config() -> Dict:
    """
    Parse target_scope.md and return a structured scope configuration.

    Returns:
        Dict with keys:
            scope_type           : str  - raw scope type string from the file header
            cidr_ranges          : list - explicit CIDR ranges extracted from the doc
            explicit_ips         : list - individually authorized IPv4 addresses
            explicit_hostnames   : list - individually authorized hostnames, lowercase
            diagnostics_any_host : bool - True when diagnostic tools may target any host
            local_only           : bool - True when scope_type is "local network only"
            loaded               : bool - False if the file could not be read
    """
    config = {
        "scope_type": "local network only",
        "cidr_ranges": [],
        "explicit_ips": [],
        "explicit_hostnames": [],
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

        # Extract explicit CIDR ranges (e.g. "192.168.1.0/24")
        cidr_pattern = re.compile(
            r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
            r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)'
            r'/(?:[0-9]|[12]\d|3[0-2])\b'
        )
        config["cidr_ranges"] = cidr_pattern.findall(scope_text)

        # Extract standalone IP addresses (without CIDR suffix) listed as targets.
        # Only captures IPs that appear on lines under "Authorized External Targets"
        # or "Specific Targets" sections to avoid matching IPs in the Out-of-Scope
        # or other metadata sections.
        plain_ip_pattern = re.compile(
            r'^\s*-\s*\*\*'
            r'((?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?))'
            r'\*\*',
            re.MULTILINE,
        )
        config["explicit_ips"] = plain_ip_pattern.findall(scope_text)

        # Hostnames use the same list-line form as addresses: "- **host.example** - note".
        # A dot is required so that a one-word bold label is not read as a hostname.
        hostname_line_pattern = re.compile(
            r'^\s*-\s*\*\*([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\.?\*\*',
            re.MULTILINE,
        )
        config["explicit_hostnames"] = [
            _normalize_hostname(name)
            for name in hostname_line_pattern.findall(scope_text)
            if name not in config["explicit_ips"]
        ]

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


def _is_hostname_in_scope(hostname: str, scope_config: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Check a hostname against the hostnames the operator listed in the scope file.

    The literal hostname is compared and no DNS lookup is made. An address that
    a hostname resolves to can change between the check and the scan, so a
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

    A hostname is in scope only when the operator listed that hostname in the
    scope file. Hostnames are never resolved here.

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

    if diagnostic and scope_config.get("diagnostics_any_host"):
        return True, (
            f"Target '{target}' is allowed for diagnostics because target_scope.md "
            f"sets the diagnostics scope to any host"
        )

    ip_pattern = re.compile(
        r'^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
        r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:/\d{1,2})?$'
    )
    if not ip_pattern.match(target):
        return _is_hostname_in_scope(target, scope_config)

    # --- Explicit individual IP allowlist (highest priority) ---
    if target in scope_config.get("explicit_ips", []):
        return True, f"Target '{target}' is an explicitly authorized host"

    # --- Explicit CIDR allowlist ---
    if scope_config["cidr_ranges"]:
        if _is_in_cidr_list(target, scope_config["cidr_ranges"]):
            return True, f"Target '{target}' is within authorized CIDR range"
        # Only deny here if there are no other authorization paths
        if not scope_config.get("explicit_ips"):
            return False, (
                f"Target '{target}' is outside the authorized scope. "
                f"Authorized ranges: {', '.join(scope_config['cidr_ranges'])}"
            )

    # --- Local network check (applies when scope type contains "local network") ---
    if "local network" in scope_config["scope_type"]:
        is_private, canonical = _is_private_address(target)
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
