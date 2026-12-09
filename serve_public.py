"""Run the check-only connector over HTTP, for hosting."""
import os

os.environ["NSS_PUBLIC"] = "1"  # must be set before server is imported

from mcp.server.transport_security import TransportSecuritySettings  # noqa: E402

from server import mcp  # noqa: E402

mcp.settings.host = "0.0.0.0"
mcp.settings.port = int(os.environ.get("PORT", "8000"))
mcp.settings.stateless_http = True  # hosts restart, so keep no sessions
# The host checks meant for local servers reject real website names (HTTP 421).
mcp.settings.transport_security = TransportSecuritySettings(
    enable_dns_rebinding_protection=False)
mcp.run(transport="streamable-http")
