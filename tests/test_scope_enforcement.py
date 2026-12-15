#!/usr/bin/env python3
"""
Tests for the target scope policy.

The policy has two tiers. Scanning tools are always held to the hosts the
operator authorized. Diagnostic tools such as ping are held to the same hosts
unless the scope file allows diagnostics against any host. These tests cover
both tiers, the literal hostname check, the precedence of the Out-of-Scope
section, and the scope summary.

Offline: scope files are written to a temporary directory and no tool is
executed. See docs/mcp_output_and_diagnostic_scope_srd.md.
"""

import os
import socket
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if parent_dir not in sys.path:
    sys.path.append(parent_dir)

from core import scope_enforcement
from core import tools_registry
from core.tools_registry import ToolCategory, ToolMetadata

SCOPE_FILE_TEMPLATE = """# Pentesting Target Scope

*Last updated: 2026-12-15*
*Scope type: local network and authorized external targets*
{diagnostics_line}
## In-Scope Targets

### Authorized External Targets
- **203.0.113.10** - Test server
- **Scan.Example.org** - Test server by name

### Monitored Websites
- www.example.com resolves to 198.51.100.7 on a shared front end.

## Out-of-Scope
- **Neighbor networks** - No authorization
- **Notes** - A one-word bold label that is not a hostname
- **192.0.2.50** - A host that must never be touched
- **vpn.corp.example** - Separate authorization required
The lab range 198.18.0.0/24 is also excluded.

## Notes and Comments
- **192.0.2.99** - An address that is only mentioned
- **mentioned.example.net** - A hostname that is only mentioned
"""

DIAGNOSTICS_LINE = "*Diagnostics scope: any host*\n"


def make_config(diagnostics_any_host: bool) -> Dict[str, Any]:
    """Build a scope config like the one load_scope_config returns."""
    return {
        "scope_type": "local network and authorized external targets",
        "cidr_ranges": [],
        "explicit_ips": ["203.0.113.10"],
        "explicit_hostnames": ["scan.example.org"],
        "excluded_cidrs": [],
        "excluded_ips": [],
        "excluded_hostnames": [],
        "diagnostics_any_host": diagnostics_any_host,
        "local_only": False,
        "loaded": True,
    }


def make_metadata(name: str, category: ToolCategory) -> ToolMetadata:
    """Build the minimum tool metadata the scope check reads."""
    return ToolMetadata(
        name=name,
        function_name=name,
        module_path="tests.fake",
        description="",
        category=category,
    )


def violation(
    name: str,
    category: ToolCategory,
    parameters: Dict[str, Any],
    diagnostics_any_host: bool,
) -> Optional[str]:
    """Run the registry's scope check against a scope config built in the test."""
    config = make_config(diagnostics_any_host)
    with mock.patch.object(scope_enforcement, "load_scope_config", return_value=config):
        return tools_registry._find_scope_violation(parameters, make_metadata(name, category))


class ScopeFileParsingTests(unittest.TestCase):
    """load_scope_config must read the forms the operator writes."""

    def load(self, diagnostics_line: str) -> Dict[str, Any]:
        with tempfile.TemporaryDirectory() as directory:
            scope_path = os.path.join(directory, "target_scope.md")
            with open(scope_path, "w", encoding="utf-8") as scope_file:
                scope_file.write(SCOPE_FILE_TEMPLATE.format(diagnostics_line=diagnostics_line))
            with mock.patch.object(scope_enforcement, "TARGET_SCOPE_FILE", scope_path):
                return scope_enforcement.load_scope_config()

    def test_listed_address_and_hostname_are_read(self) -> None:
        config = self.load(DIAGNOSTICS_LINE)
        self.assertEqual(config["explicit_ips"], ["203.0.113.10"])
        self.assertEqual(config["explicit_hostnames"], ["scan.example.org"])

    def test_unbolded_website_line_authorizes_nothing(self) -> None:
        config = self.load(DIAGNOSTICS_LINE)
        self.assertNotIn("198.51.100.7", config["explicit_ips"])
        self.assertNotIn("www.example.com", config["explicit_hostnames"])

    def test_out_of_scope_entries_authorize_nothing(self) -> None:
        config = self.load(DIAGNOSTICS_LINE)
        self.assertNotIn("192.0.2.50", config["explicit_ips"])
        self.assertNotIn("vpn.corp.example", config["explicit_hostnames"])
        self.assertEqual(config["cidr_ranges"], [])

    def test_out_of_scope_entries_are_read_as_exclusions(self) -> None:
        config = self.load(DIAGNOSTICS_LINE)
        self.assertEqual(config["excluded_ips"], ["192.0.2.50"])
        self.assertEqual(config["excluded_hostnames"], ["vpn.corp.example"])
        self.assertEqual(config["excluded_cidrs"], ["198.18.0.0/24"])

    def test_entries_outside_both_sections_are_ignored(self) -> None:
        config = self.load(DIAGNOSTICS_LINE)
        everything = (
            config["explicit_ips"] + config["explicit_hostnames"]
            + config["excluded_ips"] + config["excluded_hostnames"]
        )
        self.assertNotIn("192.0.2.99", everything)
        self.assertNotIn("mentioned.example.net", everything)

    def test_file_without_in_scope_section_authorizes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scope_path = os.path.join(directory, "target_scope.md")
            with open(scope_path, "w", encoding="utf-8") as scope_file:
                scope_file.write("*Scope type: local network only*\n- **203.0.113.10** - Stray\n")
            with mock.patch.object(scope_enforcement, "TARGET_SCOPE_FILE", scope_path):
                config = scope_enforcement.load_scope_config()
        self.assertEqual(config["explicit_ips"], [])

    def test_diagnostics_line_is_read(self) -> None:
        self.assertTrue(self.load(DIAGNOSTICS_LINE)["diagnostics_any_host"])

    def test_diagnostics_are_restricted_without_the_line(self) -> None:
        self.assertFalse(self.load("")["diagnostics_any_host"])

    def test_misspelled_diagnostics_value_does_not_widen_scope(self) -> None:
        config = self.load("*Diagnostics scope: anyhost*\n")
        self.assertFalse(config["diagnostics_any_host"])

    def test_missing_file_restricts_everything(self) -> None:
        with mock.patch.object(scope_enforcement, "TARGET_SCOPE_FILE", "/nonexistent/scope.md"):
            config = scope_enforcement.load_scope_config()
        self.assertFalse(config["loaded"])
        self.assertFalse(config["diagnostics_any_host"])
        self.assertTrue(config["local_only"])


class DiagnosticTierTests(unittest.TestCase):
    """Diagnostics follow the diagnostics line in the scope file."""

    def test_ping_to_public_address_passes_with_the_line(self) -> None:
        reason = violation("ping_host", ToolCategory.NETWORK_DIAGNOSTICS,
                           {"target": "8.8.8.8"}, diagnostics_any_host=True)
        self.assertIsNone(reason)

    def test_ping_to_public_address_is_refused_without_the_line(self) -> None:
        reason = violation("ping_host", ToolCategory.NETWORK_DIAGNOSTICS,
                           {"target": "8.8.8.8"}, diagnostics_any_host=False)
        self.assertIsNotNone(reason)

    def test_ping_to_unlisted_hostname_passes_with_the_line(self) -> None:
        reason = violation("ping_host", ToolCategory.NETWORK_DIAGNOSTICS,
                           {"target": "www.example.com"}, diagnostics_any_host=True)
        self.assertIsNone(reason)

    def test_private_address_passes_without_the_line(self) -> None:
        reason = violation("ping_host", ToolCategory.NETWORK_DIAGNOSTICS,
                           {"target": "192.168.1.1"}, diagnostics_any_host=False)
        self.assertIsNone(reason)

    def test_dns_category_tool_is_not_scope_checked(self) -> None:
        reason = violation("reverse_dns_lookup", ToolCategory.DNS,
                           {"ip_address": "8.8.8.8"}, diagnostics_any_host=False)
        self.assertIsNone(reason)


class ScanningTierTests(unittest.TestCase):
    """Scanning tools are held to the authorized hosts whatever the diagnostics line says."""

    def test_unlisted_public_address_is_refused(self) -> None:
        for diagnostics_any_host in (True, False):
            reason = violation("nmap_scan", ToolCategory.PENTESTING,
                               {"target": "8.8.8.8"}, diagnostics_any_host)
            self.assertIsNotNone(reason)

    def test_listed_address_passes(self) -> None:
        reason = violation("nmap_scan", ToolCategory.PENTESTING,
                           {"target": "203.0.113.10"}, diagnostics_any_host=True)
        self.assertIsNone(reason)

    def test_private_address_passes(self) -> None:
        reason = violation("nmap_scan", ToolCategory.PENTESTING,
                           {"target": "192.168.1.50"}, diagnostics_any_host=True)
        self.assertIsNone(reason)

    def test_public_range_in_network_parameter_is_refused(self) -> None:
        reason = violation("network_discovery", ToolCategory.PENTESTING,
                           {"network": "8.8.8.0/24"}, diagnostics_any_host=True)
        self.assertIsNotNone(reason)

    def test_private_range_in_network_parameter_passes(self) -> None:
        reason = violation("network_discovery", ToolCategory.PENTESTING,
                           {"network": "192.168.1.0/24"}, diagnostics_any_host=True)
        self.assertIsNone(reason)

    def test_sweep_tool_in_diagnostics_category_is_held_to_scanning_scope(self) -> None:
        reason = violation("scan_local_network", ToolCategory.NETWORK_DIAGNOSTICS,
                           {"network": "8.8.8.0/24"}, diagnostics_any_host=True)
        self.assertIsNotNone(reason)

    def test_listed_hostname_passes_regardless_of_case(self) -> None:
        for hostname in ("scan.example.org", "SCAN.Example.ORG", "scan.example.org."):
            reason = violation("nmap_scan", ToolCategory.PENTESTING,
                               {"target": hostname}, diagnostics_any_host=False)
            self.assertIsNone(reason, hostname)

    def test_unlisted_hostname_is_refused(self) -> None:
        reason = violation("nmap_scan", ToolCategory.PENTESTING,
                           {"target": "scanme.nmap.org"}, diagnostics_any_host=True)
        self.assertIsNotNone(reason)
        self.assertIn("not listed", reason or "")

    def test_address_range_written_with_a_hyphen_is_refused(self) -> None:
        reason = violation("nmap_scan", ToolCategory.PENTESTING,
                           {"target": "8.8.8.1-254"}, diagnostics_any_host=True)
        self.assertIsNotNone(reason)

    def test_hostname_check_makes_no_dns_lookup(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("DNS lookup made")), \
                mock.patch("socket.gethostbyname", side_effect=AssertionError("DNS lookup made")):
            in_scope, _ = scope_enforcement.is_target_in_scope(
                "scan.example.org", make_config(False)
            )
        self.assertTrue(in_scope)


class OutOfScopeTests(unittest.TestCase):
    """An Out-of-Scope entry is refused for every tool, whatever else is listed."""

    def setUp(self) -> None:
        self.config = make_config(True)
        self.config["excluded_ips"] = ["192.0.2.50", "192.168.1.77"]
        self.config["excluded_hostnames"] = ["vpn.corp.example"]
        self.config["excluded_cidrs"] = ["198.18.0.0/24"]

    def refused(self, target: str, diagnostic: bool) -> bool:
        in_scope, _ = scope_enforcement.is_target_in_scope(target, self.config, diagnostic)
        return not in_scope

    def test_excluded_address_is_refused_even_for_diagnostics(self) -> None:
        self.assertTrue(self.refused("192.0.2.50", diagnostic=True))
        self.assertTrue(self.refused("192.0.2.50", diagnostic=False))

    def test_excluded_hostname_is_refused_even_for_diagnostics(self) -> None:
        self.assertTrue(self.refused("VPN.corp.example", diagnostic=True))
        self.assertTrue(self.refused("vpn.corp.example", diagnostic=False))

    def test_address_inside_excluded_range_is_refused(self) -> None:
        self.assertTrue(self.refused("198.18.0.9", diagnostic=True))

    def test_private_range_containing_an_excluded_host_is_refused(self) -> None:
        self.assertTrue(self.refused("192.168.1.0/24", diagnostic=False))

    def test_other_private_addresses_still_pass(self) -> None:
        self.assertFalse(self.refused("192.168.1.78", diagnostic=False))

    def test_exclusion_beats_an_in_scope_listing(self) -> None:
        self.config["explicit_ips"].append("192.0.2.50")
        self.config["explicit_hostnames"].append("vpn.corp.example")
        self.assertTrue(self.refused("192.0.2.50", diagnostic=False))
        self.assertTrue(self.refused("vpn.corp.example", diagnostic=False))

    def test_summary_names_the_exclusions(self) -> None:
        with mock.patch.object(scope_enforcement, "load_scope_config", return_value=self.config):
            text = scope_enforcement.get_scope_summary()
        self.assertIn("vpn.corp.example", text)
        self.assertIn("192.0.2.50", text)


class CanonicalAddressTests(unittest.TestCase):
    """An address the scope check cannot read the way the tool would is refused."""

    NON_CANONICAL = (
        "192.168.1.050",   # octal last octet, which ping reads as 192.168.1.40
        "3232235816",      # 192.168.1.40 as one decimal integer
        "0xC0A80128",      # 192.168.1.40 as one hexadecimal integer
        "192.168.296",     # three-part form of 192.168.1.40
        "8.8.8.08",
        "::ffff:192.168.1.050",
        "fe80::zz",
    )

    def test_non_canonical_forms_are_refused_for_every_tool(self) -> None:
        for diagnostics_any_host in (True, False):
            config = make_config(diagnostics_any_host)
            for target in self.NON_CANONICAL:
                for diagnostic in (True, False):
                    in_scope, _ = scope_enforcement.is_target_in_scope(target, config, diagnostic)
                    self.assertFalse(in_scope, f"{target} diagnostic={diagnostic}")

    def test_non_canonical_forms_cannot_reach_an_excluded_address(self) -> None:
        config = make_config(True)
        config["excluded_ips"] = ["192.168.1.40"]
        for target in ("192.168.1.40", "192.168.1.050", "3232235816", "::ffff:192.168.1.40"):
            in_scope, _ = scope_enforcement.is_target_in_scope(target, config, diagnostic=True)
            self.assertFalse(in_scope, target)

    def test_single_address_range_is_compared_as_the_address(self) -> None:
        in_scope, _ = scope_enforcement.is_target_in_scope("203.0.113.10/32", make_config(False))
        self.assertTrue(in_scope)

    def test_ipv4_mapped_address_is_compared_as_ipv4(self) -> None:
        config = make_config(False)
        in_scope, _ = scope_enforcement.is_target_in_scope("::ffff:192.168.1.9", config)
        self.assertTrue(in_scope)
        in_scope, _ = scope_enforcement.is_target_in_scope("::ffff:8.8.8.8", config)
        self.assertFalse(in_scope)

    def test_ipv6_address_is_refused_for_scanning(self) -> None:
        in_scope, _ = scope_enforcement.is_target_in_scope("2001:db8::1", make_config(True))
        self.assertFalse(in_scope)

    def test_empty_target_is_refused(self) -> None:
        in_scope, _ = scope_enforcement.is_target_in_scope("  ", make_config(True), True)
        self.assertFalse(in_scope)

    def test_ordinary_hostname_with_digits_is_still_a_hostname(self) -> None:
        config = make_config(True)
        for target in ("1.2.3.4.example.com", "host-9.example.org", "8.8.8.1-254"):
            in_scope, _ = scope_enforcement.is_target_in_scope(target, config, diagnostic=True)
            self.assertTrue(in_scope, target)


def fake_address_info(*addresses: str) -> List[Tuple[Any, ...]]:
    """Build a socket.getaddrinfo() result for the given addresses."""
    return [
        (socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "",
         (address, 0))
        for address in addresses
    ]


class ResolvedExclusionTests(unittest.TestCase):
    """A hostname must not reach an excluded address through DNS."""

    def setUp(self) -> None:
        self.config = make_config(True)
        self.config["excluded_ips"] = ["192.0.2.50"]
        self.config["excluded_cidrs"] = ["198.18.0.0/24"]

    def check(self, hostname: str, diagnostic: bool, *addresses: str) -> Tuple[bool, str]:
        with mock.patch.object(scope_enforcement.socket, "getaddrinfo",
                               return_value=fake_address_info(*addresses)):
            return scope_enforcement.is_target_in_scope(hostname, self.config, diagnostic)

    def test_hostname_resolving_to_excluded_address_is_refused(self) -> None:
        in_scope, reason = self.check("alias.example.net", True, "192.0.2.50")
        self.assertFalse(in_scope)
        self.assertIn("192.0.2.50", reason)

    def test_hostname_resolving_into_excluded_range_is_refused(self) -> None:
        in_scope, _ = self.check("alias.example.net", True, "198.18.0.77")
        self.assertFalse(in_scope)

    def test_one_excluded_address_among_several_is_enough(self) -> None:
        in_scope, _ = self.check("alias.example.net", True, "203.0.113.80", "192.0.2.50")
        self.assertFalse(in_scope)

    def test_ipv4_mapped_resolution_is_compared_as_ipv4(self) -> None:
        in_scope, _ = self.check("alias.example.net", True, "::ffff:192.0.2.50")
        self.assertFalse(in_scope)

    def test_listed_hostname_resolving_to_excluded_address_is_refused(self) -> None:
        in_scope, _ = self.check("scan.example.org", False, "192.0.2.50")
        self.assertFalse(in_scope)

    def test_hostname_resolving_elsewhere_passes(self) -> None:
        in_scope, _ = self.check("www.example.com", True, "203.0.113.80", "2001:db8::80")
        self.assertTrue(in_scope)
        in_scope, _ = self.check("scan.example.org", False, "203.0.113.10")
        self.assertTrue(in_scope)

    def test_unresolvable_hostname_is_refused_when_addresses_are_excluded(self) -> None:
        with mock.patch.object(scope_enforcement.socket, "getaddrinfo",
                               side_effect=socket.gaierror(8, "not known")):
            in_scope, reason = scope_enforcement.is_target_in_scope(
                "nowhere.example.net", self.config, diagnostic=True
            )
        self.assertFalse(in_scope)
        self.assertIn("could not be resolved", reason)

    def test_no_lookup_is_made_when_only_hostnames_are_excluded(self) -> None:
        config = make_config(True)
        config["excluded_hostnames"] = ["vpn.corp.example"]
        with mock.patch.object(scope_enforcement.socket, "getaddrinfo",
                               side_effect=AssertionError("DNS lookup made")):
            in_scope, _ = scope_enforcement.is_target_in_scope(
                "www.example.com", config, diagnostic=True
            )
        self.assertTrue(in_scope)


class ListedRangeTests(unittest.TestCase):
    """A range written in the scope file authorizes the addresses inside it."""

    def setUp(self) -> None:
        self.config = make_config(False)
        self.config["cidr_ranges"] = ["198.51.100.0/24"]

    def test_address_inside_listed_range_passes(self) -> None:
        in_scope, _ = scope_enforcement.is_target_in_scope("198.51.100.20", self.config)
        self.assertTrue(in_scope)

    def test_subrange_of_listed_range_passes(self) -> None:
        in_scope, _ = scope_enforcement.is_target_in_scope("198.51.100.0/25", self.config)
        self.assertTrue(in_scope)

    def test_range_wider_than_listed_range_is_refused(self) -> None:
        in_scope, _ = scope_enforcement.is_target_in_scope("198.51.0.0/16", self.config)
        self.assertFalse(in_scope)


class ScopeSummaryTests(unittest.TestCase):
    """The summary offered to the model must describe the whole scope."""

    def summary(self, diagnostics_any_host: bool) -> str:
        config = make_config(diagnostics_any_host)
        with mock.patch.object(scope_enforcement, "load_scope_config", return_value=config):
            return scope_enforcement.get_scope_summary()

    def test_mixed_scope_mentions_the_local_network(self) -> None:
        text = self.summary(True)
        self.assertIn("private and local network addresses", text)
        self.assertIn("203.0.113.10", text)
        self.assertIn("scan.example.org", text)

    def test_summary_reports_the_diagnostics_policy(self) -> None:
        self.assertIn("may target any host", self.summary(True))
        self.assertIn("limited to the same targets", self.summary(False))

    def test_summary_has_no_colon_for_the_mcp_server_to_rewrite(self) -> None:
        self.assertNotIn(":", self.summary(True))


class ToolExposureTests(unittest.TestCase):
    """Only the summary is registered as a tool from the scope module."""

    def test_only_the_summary_is_registered(self) -> None:
        self.assertEqual(list(scope_enforcement.get_module_tools()), ["get_scope_summary"])


def main() -> int:
    """Run this file's tests and return a process exit status.

    Returns:
        0 when every test passes, 1 otherwise.
    """
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    outcome = unittest.TextTestRunner(verbosity=1).run(suite)
    return 0 if outcome.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
