"""Run the check-only connector over HTTPS-ready HTTP, for hosting."""
import os

os.environ["NSS_PUBLIC"] = "1"  # must be set before server is imported

from server import mcp  # noqa: E402

mcp.settings.host = "0.0.0.0"
mcp.settings.port = int(os.environ.get("PORT", "8000"))
mcp.settings.stateless_http = True  # hosts restart, so keep no sessions
mcp.run(transport="streamable-http")
