"""Run the agent API server from the environment: `python -m docstore.server` (used by the container).

DOCSTORE_SERVER_HOST defaults to loopback. The container sets it to 0.0.0.0 *inside* the container's own network;
what the outside world can reach is decided solely by the port mapping in docker-compose.yml (loopback unless
AGENT_BIND is set). Imports only what the server needs, so the container stays small.
"""

import os

import uvicorn

from docstore.db.session import make_engine
from docstore.server.app import create_app

if __name__ == "__main__":
    uvicorn.run(
        create_app(make_engine()),
        host=os.environ.get("DOCSTORE_SERVER_HOST", "127.0.0.1"),
        port=int(os.environ.get("DOCSTORE_SERVER_PORT", "8765")),
        log_level="info",
    )
