"""
Main MCP server implementation for Instability chatbot.

Provides MCP tools that expose chatbot functionality while leveraging
the existing v3 architecture and tool registry.
"""

import asyncio
import json
import logging
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional, List

try:
    from mcp import server, types
    from mcp.server import Server, stdio
except ImportError:
    raise ImportError("MCP package not installed. Install with: pip install mcp")

from instability_mcp.session_manager import SessionManager
from instability_mcp.auth import setup_mcp_auth, create_auth_error_response, MCPAuthError
from core.tools_registry import get_tool_registry
from core.startup_checks import run_startup_sequence
from config import MCP_RATE_LIMIT_REQUESTS, MCP_RATE_LIMIT_WINDOW, MCP_AUDIT_LOG_FILE


# ---------------------------------------------------------------------------
# Rate limiting (T5 hardening)
# ---------------------------------------------------------------------------

# Per-session request timestamps: {session_id: [timestamp, ...]}
_rate_limit_store: Dict[str, List[float]] = defaultdict(list)


def _check_rate_limit(session_id: str) -> bool:
    """
    Token-bucket rate limiter: allow at most MCP_RATE_LIMIT_REQUESTS requests
    per MCP_RATE_LIMIT_WINDOW seconds per session.

    Args:
        session_id: Identifier for the requesting session (or "anonymous").

    Returns:
        True if the request is within the allowed rate, False if it should
        be denied.
    """
    now = time.monotonic()
    window_start = now - MCP_RATE_LIMIT_WINDOW

    # Discard timestamps outside the current window
    _rate_limit_store[session_id] = [
        ts for ts in _rate_limit_store[session_id] if ts > window_start
    ]

    if len(_rate_limit_store[session_id]) >= MCP_RATE_LIMIT_REQUESTS:
        return False

    _rate_limit_store[session_id].append(now)
    return True


# ---------------------------------------------------------------------------
# Audit logging (T5 hardening)
# ---------------------------------------------------------------------------

_audit_logger = logging.getLogger("mcp.audit")
_audit_handler_installed = False


def _ensure_audit_handler() -> None:
    """Attach a file handler to the audit logger on first call."""
    global _audit_handler_installed
    if _audit_handler_installed:
        return
    try:
        log_path = Path(MCP_AUDIT_LOG_FILE)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_path, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        _audit_logger.addHandler(handler)
        _audit_logger.setLevel(logging.INFO)
        _audit_logger.propagate = False
        _audit_handler_installed = True
    except OSError:
        pass  # Audit log unavailable - degrade gracefully


def _audit_log(session_id: str, tool_name: str, result_status: str) -> None:
    """
    Write a single audit record to the MCP audit log.

    Args:
        session_id   : Session that made the request.
        tool_name    : Name of the tool called.
        result_status: "success", "blocked", or "error".
    """
    _ensure_audit_handler()
    _audit_logger.info(
        f"session={session_id} tool={tool_name} status={result_status}"
    )


# ---------------------------------------------------------------------------
# Result formatting
# See docs/mcp_output_and_diagnostic_scope_srd.md section 5.1.
# ---------------------------------------------------------------------------

# Result keys that describe the call rather than what the tool found. They are
# left out of the JSON fallback so the client sees the findings and little else.
_BOOKKEEPING_KEYS = frozenset({
    "success", "silent", "tool_name", "timestamp", "execution_time",
    "command_executed", "options_used",
})


def _sanitize_text_content(text: Any) -> str:
    """Replace colons in text, which have crashed the Claude desktop UI.

    Args:
        text: Value to sanitize. A value that is not a string is converted first.

    Returns:
        The text with colons replaced by hyphens.
    """
    if not isinstance(text, str):
        text = str(text)

    if ":" in text and len(text.split(":")) >= 6:
        # Likely contains MAC addresses
        text = text.replace(":", "-")
    elif ":" in text:
        if "::" in text:  # IPv6
            text = text.replace("::", "--").replace(":", "-")
        else:
            text = text.replace(":", " -")

    return text


def _sanitize_response_data(data: Any) -> Any:
    """Apply _sanitize_text_content to every string inside nested tool data.

    Args:
        data: A dict, list, string or scalar taken from a tool result.

    Returns:
        A copy of the data with every string value sanitized.
    """
    if isinstance(data, dict):
        return {key: _sanitize_response_data(value) for key, value in data.items()}
    if isinstance(data, list):
        return [_sanitize_response_data(item) for item in data]
    if isinstance(data, str):
        return _sanitize_text_content(data)
    return data


def _has_content(value: Any) -> bool:
    """Report whether a result field holds something worth showing.

    Args:
        value: Field value from a tool result.

    Returns:
        False for None, blank strings and empty containers, True otherwise.
    """
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (dict, list, tuple, set)):
        return bool(value)
    return True


def _data_block(data: Any) -> str:
    """Render tool data as a fenced JSON block.

    Args:
        data: JSON-like tool data.

    Returns:
        A "Data" section. Values that JSON cannot represent are shown through str().
    """
    try:
        rendered = json.dumps(
            _sanitize_response_data(data), ensure_ascii=True, indent=2, default=str
        )
    except (TypeError, ValueError):
        return f"**Data-** {_sanitize_text_content(str(data))}"
    return f"**Data-**\n```json\n{rendered}\n```"


def _format_success_body(result: Dict[str, Any]) -> str:
    """Build the body of a successful result from the standard output keys.

    Args:
        result: Tool result with "success" set to True.

    Returns:
        The first non-empty value among stdout, raw_output and parsed_data, or
        an empty string when all three are empty or absent.
    """
    for key in ("stdout", "raw_output"):
        if _has_content(result.get(key)):
            return f"**Output-**\n```\n{_sanitize_text_content(result[key])}\n```"
    if _has_content(result.get("parsed_data")):
        return _data_block(result["parsed_data"])
    return ""


def _error_message_from(result: Dict[str, Any]) -> str:
    """Find the error message in a failed result.

    Standard results carry it under "error_message". Older tools carry it under
    "error", either as a string or as a dict with a "message" key.

    Args:
        result: Tool result with "success" set to False.

    Returns:
        The error message, or an empty string when the result has none.
    """
    message = result.get("error_message")
    if isinstance(message, str) and message.strip():
        return message
    error = result.get("error")
    if isinstance(error, str) and error.strip():
        return error
    if isinstance(error, dict) and _has_content(error.get("message")):
        return str(error["message"])
    return ""


def _format_failure_body(result: Dict[str, Any]) -> str:
    """Build the body of a failed result.

    Args:
        result: Tool result with "success" set to False.

    Returns:
        Lines for the message, error type, stderr, stdout and exit code. An empty
        string when the result explains nothing beyond an exit code, so that the
        caller falls back to showing the whole result.
    """
    message = _error_message_from(result)
    stderr = result.get("stderr")
    stdout = result.get("stdout")
    if not (message or _has_content(stderr) or _has_content(stdout)):
        return ""

    lines = []
    if message:
        lines.append(f"Message - {_sanitize_text_content(message)}")
    if _has_content(result.get("error_type")):
        lines.append(f"Type - {result['error_type']}")
    if _has_content(stderr):
        lines.append(f"Details - {_sanitize_text_content(stderr)}")
    if _has_content(stdout):
        lines.append(f"Output - {_sanitize_text_content(stdout)}")
    if result.get("exit_code") is not None:
        lines.append(f"Exit Code - {result['exit_code']}")
    return "\n".join(lines)


def format_tool_result(tool_name: str, result: Any) -> str:
    """Render a tool result as the text returned to the MCP client.

    A dict result always yields its data. When the standard output keys are
    empty, or the dict has no "success" key, the remaining fields are shown as
    JSON, so a client never receives a bare "Success" or an unexplained failure.

    Args:
        tool_name: Name of the tool that produced the result.
        result: Value returned by the tool, normally a dict.

    Returns:
        Text for the MCP client.
    """
    if not isinstance(result, dict):
        return f"**Tool-** {tool_name}\n**Result-** {_sanitize_text_content(str(result))}"

    succeeded = result.get("success")
    manual_commands = result.get("manual_commands_markdown")

    if not succeeded and manual_commands and result.get("error_type") == "security_restriction":
        return f"**Tool-** {tool_name}\n**Security Restriction Detected**\n\n{manual_commands}"

    if succeeded is True:
        heading = "**Result-** Success\n"
        body = _format_success_body(result)
    elif succeeded is False:
        heading = "**Error-**\n"
        body = _format_failure_body(result)
    else:
        heading = ""
        body = ""

    if not body:
        remaining = {key: value for key, value in result.items() if key not in _BOOKKEEPING_KEYS}
        body = _data_block(remaining)

    result_text = f"**Tool-** {tool_name}\n{heading}{body}"
    if succeeded is False and manual_commands:
        result_text += f"\n\n{manual_commands}"
    return result_text


class InstabilityChatbotMCPServer(Server):
    """MCP server exposing Instability chatbot functionality"""
    
    def __init__(self, max_sessions: int = 10):
        super().__init__("instability-chatbot", version="1.0.0")
        self.session_manager = SessionManager(max_sessions=max_sessions)
        self.tool_registry = get_tool_registry()
        self.startup_context = None
        self._logger = logging.getLogger(__name__)
        
        # Initialize authentication
        self.authenticator = setup_mcp_auth()
        
        # Register request handlers
        self._register_handlers()
    
    def _register_handlers(self):
        """Register MCP request handlers"""
        
        # Register tools/list handler
        async def handle_list_tools(request: types.ListToolsRequest) -> types.ListToolsResult:
            return await self.list_tools()
        
        # Register tools/call handler  
        async def handle_call_tool(request: types.CallToolRequest) -> types.CallToolResult:
            content = await self.call_tool(request.params.name, request.params.arguments or {})
            return types.CallToolResult(content=content)
        
        # Add handlers to the registry
        self.request_handlers[types.ListToolsRequest] = handle_list_tools
        self.request_handlers[types.CallToolRequest] = handle_call_tool
    
        
    async def list_tools(self) -> types.ListToolsResult:
        """List available tools"""
        try:
            tools = self.tool_registry.get_available_tools(mode="chatbot")
            
            # Convert to MCP tool format
            mcp_tools = []
            for name, metadata in tools.items():
                # Convert parameters to MCP format with proper JSON Schema types
                parameters = {}
                for param_name, param_info in metadata.parameters.items():
                    # Map Python type names to JSON Schema type names
                    type_mapping = {
                        "str": "string",
                        "int": "integer", 
                        "float": "number",
                        "bool": "boolean",
                        "list": "array",
                        "dict": "object"
                    }
                    
                    json_schema_type = type_mapping.get(param_info.param_type.value, "string")
                    
                    param_schema = {
                        "type": json_schema_type,
                        "description": param_info.description
                    }
                    
                    # Add items property for array types (required by JSON Schema spec)
                    if json_schema_type == "array":
                        # Determine item type based on parameter name and context
                        if param_name in ["servers", "dns_servers"] or "server" in param_name.lower():
                            # DNS server IP addresses
                            param_schema["items"] = {"type": "string"}
                        elif param_name in ["urls", "endpoints"] or "url" in param_name.lower():
                            # URLs
                            param_schema["items"] = {"type": "string"}
                        elif param_name in ["targets", "hosts"] or "target" in param_name.lower():
                            # Target objects
                            param_schema["items"] = {"type": "object"}
                        elif param_name in ["tools", "commands"] or "tool" in param_name.lower():
                            # Tool names
                            param_schema["items"] = {"type": "string"}
                        elif param_name in ["ports", "port_list"] or "port" in param_name.lower():
                            # Port numbers
                            param_schema["items"] = {"type": "integer"}
                        else:
                            # Default to string items for unknown array types
                            param_schema["items"] = {"type": "string"}
                    
                    # Add default value if provided
                    if param_info.default is not None:
                        param_schema["default"] = param_info.default
                    
                    # Add constraints if provided  
                    if param_info.choices:
                        param_schema["enum"] = param_info.choices
                    if param_info.min_value is not None:
                        param_schema["minimum"] = param_info.min_value
                    if param_info.max_value is not None:
                        param_schema["maximum"] = param_info.max_value
                    
                    parameters[param_name] = param_schema
                
                mcp_tool = types.Tool(
                    name=name,
                    description=metadata.description,
                    inputSchema={
                        "type": "object",
                        "properties": parameters,
                        "required": [p for p, info in metadata.parameters.items() if info.required]
                    }
                )
                mcp_tools.append(mcp_tool)
            
            # Add chat tool
            chat_tool = types.Tool(
                name="chat",
                description="Send a message to the Instability pentesting assistant",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "prompt": {
                            "type": "string",
                            "description": "User message to process"
                        },
                        "session_id": {
                            "type": "string",
                            "description": "Optional session ID for conversation continuity"
                        },
                        "include_thinking": {
                            "type": "boolean",
                            "description": "Include LLM reasoning in response",
                            "default": True
                        }
                    },
                    "required": ["prompt"]
                }
            )
            mcp_tools.append(chat_tool)
            
            # Add session management tools
            start_session_tool = types.Tool(
                name="start_session",
                description="Initialize a new chatbot session",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "run_startup": {
                            "type": "boolean",
                            "description": "Run startup sequence",
                            "default": True
                        }
                    }
                }
            )
            mcp_tools.append(start_session_tool)
            
            return types.ListToolsResult(tools=mcp_tools)
            
        except Exception as e:
            self._logger.error(f"Error listing tools: {e}")
            return types.ListToolsResult(tools=[])
    
    async def call_tool(self, name: str, arguments: Dict[str, Any]) -> List[types.TextContent]:
        """Execute a tool call"""
        # Derive a session identifier for rate limiting / audit logging
        session_id = arguments.get("session_id", "anonymous")

        # Rate limiting (T5)
        if not _check_rate_limit(session_id):
            _audit_log(session_id, name, "blocked-rate-limit")
            return [types.TextContent(
                type="text",
                text=f"Rate limit exceeded - too many requests. Retry after {MCP_RATE_LIMIT_WINDOW}s."
            )]

        try:
            self._logger.info(f"Calling tool: {name} with args: {arguments}")

            if name == "chat":
                result = await self._handle_chat(arguments)
            elif name == "start_session":
                result = await self._handle_start_session(arguments)
            else:
                result = await self._handle_tool_execution(name, arguments)

            _audit_log(session_id, name, "success")
            return result

        except Exception as e:
            self._logger.error(f"Error calling tool {name}: {e}")
            _audit_log(session_id, name, "error")
            return [types.TextContent(
                type="text",
                text=f"Error executing tool {name} - {str(e)}"
            )]
    
    async def _handle_chat(self, arguments: Dict[str, Any]) -> List[types.TextContent]:
        """Handle chat tool calls"""
        prompt = arguments.get("prompt", "")
        session_id = arguments.get("session_id")
        include_thinking = arguments.get("include_thinking", True)
        
        if not prompt:
            return [types.TextContent(type="text", text="Error - prompt is required")]
        
        try:
            session = await self.session_manager.get_or_create_session(session_id)
            response = await session.process_message(prompt, include_thinking, timeout=30.0)
            
            result_text = f"**Response-** {response.content}\n"
            if response.thinking and include_thinking:
                result_text += f"\n**Thinking-** {response.thinking}\n"
            if response.tools_used:
                result_text += f"\n**Tools Used-** {', '.join([t.get('tool', 'unknown') for t in response.tools_used])}\n"
            result_text += f"\n**Session ID-** {session.id}"
            
            return [types.TextContent(type="text", text=result_text)]
            
        except Exception as e:
            return [types.TextContent(type="text", text=f"Chat error - {str(e)}")]
    
    async def _handle_start_session(self, arguments: Dict[str, Any]) -> List[types.TextContent]:
        """Handle start session tool calls"""
        run_startup = arguments.get("run_startup", True)
        
        try:
            session = await self.session_manager.create_session()
            
            if run_startup and not self.startup_context:
                # Run startup sequence once for the server
                self.startup_context = run_startup_sequence(silent=True)
            
            result_text = f"**Session Created-** {session.id}\n"
            if run_startup and self.startup_context:
                status = "SUCCESS" if self.startup_context.get("success") else "DEGRADED"
                result_text += f"**Startup Status-** {status}\n"
                
                phases = self.startup_context.get("phases", {})
                if phases:
                    result_text += "**System Status-**\n"
                    for phase_name, phase_data in phases.items():
                        phase_status = "OK" if phase_data.get("success") else "WARN"
                        result_text += f"- {phase_name.replace('_', ' ').title()} - {phase_status}\n"
            
            return [types.TextContent(type="text", text=result_text)]
            
        except Exception as e:
            return [types.TextContent(type="text", text=f"Session creation error - {str(e)}")]
    
    async def _handle_tool_execution(self, tool_name: str, arguments: Dict[str, Any]) -> List[types.TextContent]:
        """Handle direct tool execution"""
        try:
            # Suppress stdout during tool execution to prevent MCP JSON protocol interference
            import contextlib
            import io
            
            # Capture stdout during tool execution to prevent MCP JSON protocol interference
            stdout_capture = io.StringIO()
            stderr_capture = io.StringIO()
            
            with contextlib.redirect_stdout(stdout_capture), \
                 contextlib.redirect_stderr(stderr_capture):
                # Force silent=True for MCP executions to prevent stdout interference
                arguments = arguments.copy()
                arguments["silent"] = True
                
                # Execute tool using registry
                result = self.tool_registry.execute_tool(tool_name, arguments, mode="chatbot")
                
            # Capture any stdout/stderr that might contain useful debug info
            captured_stdout = stdout_capture.getvalue()
            captured_stderr = stderr_capture.getvalue()
            
            # If the result indicates failure but has no error details, include captured output
            if isinstance(result, dict) and result.get("success") is False:
                if not result.get("error_message") and not result.get("stderr"):
                    if captured_stderr:
                        result["stderr"] = captured_stderr
                    elif captured_stdout:
                        result["stderr"] = captured_stdout
            
            result_text = format_tool_result(tool_name, result)

            return [types.TextContent(type="text", text=result_text)]
            
        except Exception as e:
            return [types.TextContent(type="text", text=f"Tool execution error - {str(e)}")]
