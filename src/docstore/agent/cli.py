"""Command line for the agent: `enroll`, `hello`, `status`. Standard library only."""

import argparse
import sys
from collections.abc import Sequence

from docstore.agent import AGENT_VERSION, PROTOCOL, config
from docstore.agent.client import ApiError, Client


def _enroll(args: argparse.Namespace) -> int:
    server = config.check_server_url(args.server, args.insecure_http)
    reply = Client(server).enroll(args.code)
    path = config.save(config.Config(server=server, name=reply["name"], token=reply["token"]))
    print(f"enrolled as '{reply['name']}'; credentials saved to {path}")
    return 0


def _hello(_: argparse.Namespace) -> int:
    saved = config.load()
    reply = Client(saved.server, saved.token).hello()
    rules = reply["rules"]
    print(f"connected to {saved.server} as '{reply['name']}'")
    print(f"server {reply['server_version']}, protocol {reply['protocol']}")
    print(f"policy: {sum(len(values) for values in rules.values())} rules in {len(rules)} sections")
    if reply["protocol"] != PROTOCOL:
        print(f"warning: this agent speaks protocol {PROTOCOL}; update it", file=sys.stderr)
        return 1
    return 0


def _status(_: argparse.Namespace) -> int:
    saved = config.load()
    print(f"agent {AGENT_VERSION}: enrolled as '{saved.name}' with {saved.server} (config {config.config_path()})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="docstore-agent", description="Docstore agent")
    commands = parser.add_subparsers(dest="command", required=True)
    enroll = commands.add_parser("enroll", help="register this device with the server using a one-time code")
    enroll.add_argument("--server", required=True, help="e.g. http://my-mac.my-tailnet.ts.net:8765")
    enroll.add_argument("--code", required=True, help="the one-time code from `task agent -- enroll <name>`")
    enroll.add_argument("--insecure-http", action="store_true", help="allow plain http beyond loopback/tailnet")
    enroll.set_defaults(handler=_enroll)
    commands.add_parser("hello", help="check the connection and fetch the policy").set_defaults(handler=_hello)
    commands.add_parser("status", help="show where this agent is enrolled").set_defaults(handler=_status)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.handler(args))
    except (config.ConfigError, ApiError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
