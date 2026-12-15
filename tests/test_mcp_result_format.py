#!/usr/bin/env python3
"""
Tests for the text the MCP server returns for a tool result.

Many tools return their findings under tool-specific keys. The MCP server used
to print only three standard keys, so a client received a bare "Success" or
"Tool failed without providing error details". These tests hold the formatter to
the rule that a result which carries data always shows data.

Offline: no tool is executed. See docs/mcp_output_and_diagnostic_scope_srd.md.
"""

import os
import sys
import unittest

parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if parent_dir not in sys.path:
    sys.path.append(parent_dir)

from instability_mcp.mcp_server import format_tool_result


class SuccessfulResultTests(unittest.TestCase):
    """A successful result must show what the tool found."""

    def test_tool_specific_keys_are_shown(self) -> None:
        result = {
            "success": True,
            "hostname": "example.com",
            "record_type": "A",
            "resolved_ips": ["93.184.215.14"],
            "resolution_time_ms": 12.5,
            "error": None,
        }
        text = format_tool_result("resolve_hostname", result)
        self.assertIn("**Result-** Success", text)
        self.assertIn("93.184.215.14", text)
        self.assertIn("example.com", text)

    def test_empty_stdout_falls_through_to_parsed_data(self) -> None:
        result = {"success": True, "stdout": "", "parsed_data": {"status": "open"}}
        text = format_tool_result("some_tool", result)
        self.assertIn('"status"', text)
        self.assertIn("open", text)
        self.assertNotIn("**Output-**", text)

    def test_stdout_is_preferred_when_present(self) -> None:
        result = {"success": True, "stdout": "Port 53/tcp open", "parsed_data": {"port": 53}}
        text = format_tool_result("test_port_connectivity", result)
        self.assertIn("**Output-**", text)
        self.assertIn("Port 53/tcp open", text)

    def test_raw_output_is_shown(self) -> None:
        result = {"success": True, "raw_output": "Nmap scan report for 192.168.1.1"}
        text = format_tool_result("nmap_scan", result)
        self.assertIn("Nmap scan report for 192.168.1.1", text)

    def test_bookkeeping_keys_are_left_out_of_the_fallback(self) -> None:
        result = {
            "success": True,
            "silent": True,
            "execution_time": 0.25,
            "command_executed": "lookup",
            "answer": "found",
        }
        text = format_tool_result("some_tool", result)
        self.assertIn("found", text)
        self.assertNotIn("execution_time", text)
        self.assertNotIn("command_executed", text)
        self.assertNotIn("silent", text)


class FailedResultTests(unittest.TestCase):
    """A failed result must say why it failed."""

    def test_message_under_error_key_is_shown(self) -> None:
        result = {"success": False, "hostname": "nope.invalid", "error": "No records found"}
        text = format_tool_result("resolve_hostname", result)
        self.assertIn("**Error-**", text)
        self.assertIn("No records found", text)
        self.assertNotIn("without providing error details", text)

    def test_message_inside_error_dict_is_shown(self) -> None:
        result = {"success": False, "error": {"message": "Target unreachable"}}
        text = format_tool_result("some_tool", result)
        self.assertIn("Target unreachable", text)

    def test_error_message_key_is_preferred(self) -> None:
        result = {
            "success": False,
            "error_message": "Scope violation",
            "error": {"message": "something else"},
            "error_type": "input",
            "exit_code": 1,
        }
        text = format_tool_result("nmap_scan", result)
        self.assertIn("Message - Scope violation", text)
        self.assertIn("Type - input", text)
        self.assertIn("Exit Code - 1", text)

    def test_stdout_of_a_failure_is_shown(self) -> None:
        result = {
            "success": False,
            "exit_code": 1,
            "stdout": "Port 53/tcp closed/filtered",
            "stderr": "",
            "error_message": None,
        }
        text = format_tool_result("test_port_connectivity", result)
        self.assertIn("Port 53/tcp closed/filtered", text)

    def test_failure_with_only_an_exit_code_shows_the_whole_result(self) -> None:
        result = {"success": False, "exit_code": 3, "servers_tested": 4, "working_servers": 0}
        text = format_tool_result("test_dns_servers", result)
        self.assertIn("working_servers", text)
        self.assertIn("exit_code", text)

    def test_security_restriction_shows_manual_commands(self) -> None:
        result = {
            "success": False,
            "error_type": "security_restriction",
            "manual_commands_markdown": "Run nmap yourself",
        }
        text = format_tool_result("nmap_scan", result)
        self.assertIn("Security Restriction Detected", text)
        self.assertIn("Run nmap yourself", text)


class OtherResultTests(unittest.TestCase):
    """Results that are not standard success or failure dicts."""

    def test_dict_without_success_key_is_data_not_an_error(self) -> None:
        result = {"scope_type": "local network only", "loaded": True}
        text = format_tool_result("some_tool", result)
        self.assertNotIn("**Error-**", text)
        self.assertIn("scope_type", text)
        self.assertIn("local network only", text)

    def test_plain_string_result_is_shown(self) -> None:
        text = format_tool_result("get_local_ip", "192.168.1.20")
        self.assertIn("192.168.1.20", text)

    def test_value_that_json_cannot_represent_is_still_shown(self) -> None:
        result = {"success": True, "addresses": {"10.0.0.1", }}
        text = format_tool_result("some_tool", result)
        self.assertIn("10.0.0.1", text)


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
