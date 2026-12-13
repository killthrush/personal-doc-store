"""The docstore agent: runs on a device, applies the index policy locally, and talks to the docstore server.

Dependency rule (enforced by a unit test): standard library only, plus `docstore.policy` (itself standard library
only). Nothing here may need native compilation, so the agent installs the same way on Windows, macOS and Linux.
"""

AGENT_VERSION = "0.1.0"
PROTOCOL = 1
