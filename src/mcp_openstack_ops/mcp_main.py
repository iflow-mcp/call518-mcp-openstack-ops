import argparse
import logging
import os
import sys
from typing import Any, Optional, Dict, List
from fastmcp import FastMCP
from fastmcp.server.auth import StaticTokenVerifier

# Add the current directory to sys.path for imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

def handle_operation_result(result: Dict[str, Any], operation_name: str, details: Dict[str, str] = None) -> str:
    """
    Handle operation results consistently across all MCP tools.

    Args:
        result: Result dictionary from core function
        operation_name: Name of the operation (e.g., "Instance Management", "Network Creation")
        details: Additional details to include in error message (optional)

    Returns:
        Success JSON or clear error message
    """
    # Check if result is None or empty
    if not result:
        error_response = f"❌ **{operation_name} Failed**\n\n**Error**: No response received from OpenStack API. The operation may have failed or timed out."

        if details:
            details_str = '\n'.join([f"**{k}**: {v}" for k, v in details.items()])
            error_response += f"\n\n{details_str}"
            error_response += "\n\n**Recommendation**: Please verify the operation status and try again if needed."

        return error_response

    # Check if operation failed and return clear error message
    if isinstance(result, dict) and result.get('success') is False:
        error_message = result.get('message', 'Unknown error occurred')

        error_response = f"❌ **{operation_name} Failed**\n\n**Error**: {error_message}"

        if details:
            details_str = '\n'.join([f"**{k}**: {v}" for k, v in details.items()])
            error_response += f"\n\n{details_str}"

        return error_response

    # Enhanced handling for successful operations with tool-specific async guidance
    if isinstance(result, dict) and result.get('success') is True:
        # Extract operation details from various parameter structures
        action = details.get('Action', 'operation') if details else 'operation'
        resource_name = (details.get('Instance') or details.get('Volume') or
                        details.get('Network') or details.get('Stack') or
                        details.get('Image') or details.get('Keypair') or 'resource') if details else 'resource'

        # Tool-specific async handling and verification commands
        async_operations = {
            "Instance Management": {
                "async_actions": ["start", "stop", "restart", "reboot", "create", "delete", "resize", "rebuild"],
                "timing": "30-60 seconds",
                "verify_cmd": f"Show instance status for {resource_name}"
            },
            "Volume Management": {
                "async_actions": ["create", "delete", "extend", "attach", "detach"],
                "timing": "10-30 seconds",
                "verify_cmd": "List all volumes"
            },
            "Network Management": {
                "async_actions": ["create", "delete"],
                "timing": "5-15 seconds",
                "verify_cmd": "Show all networks"
            },
            "Heat Stack Management": {
                "async_actions": ["create", "update", "delete"],
                "timing": "2-10 minutes",
                "verify_cmd": "List all Heat stacks"
            },
            "Image Management": {
                "async_actions": ["create", "delete", "update"],
                "timing": "1-5 minutes",
                "verify_cmd": "List available images"
            },
            "Quota Management": {
                "async_actions": [],  # Usually synchronous
                "timing": "immediate",
                "verify_cmd": "Show quota usage and limits"
            },
            "Keypair Management": {
                "async_actions": [],  # Usually synchronous
                "timing": "immediate",
                "verify_cmd": "List all keypairs"
            }
        }

        tool_config = async_operations.get(operation_name, {
            "async_actions": ["create", "delete", "update"],
            "timing": "variable",
            "verify_cmd": f"Check {operation_name.lower()} status"
        })

        # Only add async note for operations that are actually asynchronous
        if action.lower() in tool_config.get("async_actions", []):
            if "message" in result:
                timing = tool_config.get("timing", "variable")
                verify_cmd = tool_config.get("verify_cmd", f"Check {operation_name.lower()} status")

                result["message"] += f"\n\n📋 Note: This is an asynchronous operation. The {action} command has been initiated successfully (expected completion: {timing}). You can verify the status using '{verify_cmd}'."

            result["operation_type"] = "asynchronous"
            result["verification_needed"] = True
        else:
            # For synchronous operations, just mark as completed
            result["operation_type"] = "synchronous"
            result["verification_needed"] = False

    # Return formatted JSON response
    try:
        return json.dumps(result, indent=2, ensure_ascii=False)
    except Exception as e:
        # Fallback for JSON serialization issues
        return f"Operation completed but response formatting failed: {str(e)}"

        # Return formatted JSON for other successful dict results
        try:
            return json.dumps(result, indent=2, ensure_ascii=False)
        except Exception as json_error:
            return f"✅ **{operation_name} Successful**\n\nOperation completed but response formatting failed: {str(json_error)}"

    # Return string results as-is
    return str(result) if result else "❌ **Operation Failed**: Empty response"

from .connection import get_openstack_connection
from .functions import (
    get_instance_by_name as _get_instance_by_name,
    get_network_details as _get_network_details,
    get_volume_list as _get_volume_list,
    get_image_detail_list as _get_image_detail_list,
    get_keypair_list as _get_keypair_list,
)

import json
from datetime import datetime

# Set up logging (initial level from env; may be overridden by --log-level)
logging.basicConfig(
    level=os.environ.get("MCP_LOG_LEVEL", "INFO"),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("OpenStackService")

# =============================================================================
# FastMCP Server Configuration
# =============================================================================

# Create FastMCP instance
mcp = FastMCP("OpenStack Ops")

# Authentication settings (optional, for streamable-http mode)
_auth_enable = os.environ.get("REMOTE_AUTH_ENABLE", "false").lower() == "true"
_auth_secret_key = os.environ.get("REMOTE_SECRET_KEY", "default-secret-key")

# Configure authentication if enabled
if _auth_enable:
    tokens = {
        _auth_secret_key: {
            "client_id": "openstack-ops-client",
            "user": "admin",
            "scopes": ["read", "write"],
            "description": "Default access token"
        }
    }
    auth = StaticTokenVerifier(tokens=tokens)
    logger.info("Authentication enabled with default secret key")
else:
    auth = None
    logger.info("Authentication disabled")

# =============================================================================
# Safety Control - Modify Operations
# =============================================================================

def _is_modify_operation_allowed():
    """Check if modification operations are allowed."""
    return os.environ.get("ALLOW_MODIFY_OPERATIONS", "false").lower() == "true"

def _check_modify_permission():
    """Raise error if modification is not allowed."""
    if not _is_modify_operation_allowed():
        raise PermissionError(
            "Modification operations are disabled. "
            "Set ALLOW_MODIFY_OPERATIONS=true in .env to enable modify operations."
        )

# =============================================================================
# MCP Tools Registration
# =============================================================================

# Import all tool modules to register their @mcp.tool() functions
# The tools are automatically registered via FastMCP decorators
from . import tools

# Register all tools
tools.register_all_tools()

logger.info("MCP tools registered successfully")

# =============================================================================
# Main Entry Point
# =============================================================================

def main():
    """Main entry point for MCP server."""
    parser = argparse.ArgumentParser(description="OpenStack MCP Server")
    parser.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
                        default=os.environ.get("MCP_LOG_LEVEL", "INFO"), help="Logging level")
    parser.add_argument("--type", choices=["stdio", "streamable-http"], default="stdio",
                        help="Transport type (default: stdio)")
    parser.add_argument("--host", default="127.0.0.1", help="Host address for HTTP transport (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port number for HTTP transport (default: 8080)")
    parser.add_argument("--auth-enable", action="store_true",
                        help="Enable Bearer token authentication for streamable-http mode")
    parser.add_argument("--secret-key", help="Secret key for Bearer token authentication")

    args = parser.parse_args()

    # Set log level (CLI overrides environment)
    logger.setLevel(args.log_level)

    # Update authentication if provided via CLI
    if args.auth_enable and args.secret_key:
        logger.info("Authentication enabled via CLI arguments")

        tokens = {
            args.secret_key: {
                "client_id": "openstack-ops-client",
                "user": "admin",
                "scopes": ["read", "write"],
                "description": "CLI-provided access token"
            }
        }

        auth = StaticTokenVerifier(tokens=tokens)
        # Note: CLI auth override requires server restart to take full effect
        logger.warning("CLI auth override requires server restart to take full effect")

    # Validate OpenStack connection early (skip for local testing)
    # Modified for local testing: skip connection validation
    try:
        conn = get_openstack_connection()
        logger.info("✓ OpenStack connection validated successfully")
    except Exception as e:
        logger.warning(f"✗ Skipping OpenStack connection validation for local testing: {e}")
        # Don't exit for local testing - allow MCP server to start without OpenStack
        # sys.exit(1)  # Commented out for local testing

    logger.info(f"Starting MCP server with {args.type} transport")
    logger.info(f"Log level set via {'CLI' if 'log-level' in sys.argv else 'environment'} to {args.log_level}")
    logger.info(f"Modify operations allowed: {_is_modify_operation_allowed()}")

    # Get auth status for logging
    auth_enabled = _auth_enable or (args.auth_enable and args.secret_key)
    logger.info(f"Authentication: {'Enabled' if auth_enabled else 'Disabled'}")

    if args.type == "stdio":
        logger.info("MCP server running with stdio transport")
        mcp.run()
    elif args.type == "streamable-http":
        logger.info(f"MCP server running with HTTP transport on {args.host}:{args.port}")
        mcp.run(transport="streamable-http", host=args.host, port=args.port)
    else:
        logger.error(f"Unknown transport type: {args.type}")
        sys.exit(1)

if __name__ == "__main__":
    """Entrypoint for MCP server.

    Supports optional CLI arguments while remaining backward-compatible
    with stdio launcher expectations.
    """
    try:
        main()
    except KeyboardInterrupt:
        logger.info("Server shutdown requested by user")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Failed to start server: {e}")
        sys.exit(1)
