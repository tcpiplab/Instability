#!/usr/bin/env python3
"""
Tests for the target scope policy.

The policy has two tiers. Scanning tools are always held to the hosts the
operator authorized. Diagnostic tools such as ping are held to the same hosts
unless the scope file allows diagnostics against any host. These tests cover
both tiers, the literal hostname check, and the scope summary.

Offline: scope files are written to a temporary directory and no tool is
executed. See docs/mcp_output_and_diagnostic_scope_srd.md.
"""

import os
import sys
import tempfile
import unittest
from typing import Any, Dict, Optional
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
"""

DIAGNOSTICS_LINE = "*Diagnostics scope: any host*\n"


def make_config(diagnostics_any_host: bool) -> Dict[str, Any]:
    """Build a scope config like the one load_scope_config returns."""
    return {
        "scope_type": "local network and authorized external targets",
        "cidr_ranges": [],
        "explicit_ips": ["203.0.113.10"],
        "explicit_hostnames": ["scan.example.org"],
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
