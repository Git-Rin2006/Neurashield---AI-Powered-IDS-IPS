#!/usr/bin/env python3
"""Gateway launcher: prompt privately for an API key, never take it in argv."""
import argparse
import errno
import getpass
import ipaddress
import os
import socket
import sys


DEVELOPMENT_KEY = "neurashield-admin-key"
MIN_API_KEY_LENGTH = 16


def is_loopback_host(host: str) -> bool:
    if host.casefold() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_private_api_key(value: str) -> bool:
    return isinstance(value, str) and len(value) >= MIN_API_KEY_LENGTH and value != DEVELOPMENT_KEY


def assert_port_available(host: str, port: int) -> None:
    """Fail before starting capture/IPS workers if the dashboard port is busy."""
    try:
        candidates = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"cannot resolve dashboard host {host!r}: {exc}") from exc
    last_error = None
    for family, socktype, proto, _, address in candidates:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.bind(address)
            return
        except OSError as exc:
            # A test or a reverse-proxy hostname may resolve to an address
            # that is not assigned on this machine. Let Uvicorn report that
            # bind error; it is not evidence that the port is occupied.
            if exc.errno == errno.EADDRNOTAVAIL:
                return
            last_error = exc
        finally:
            sock.close()
    raise ValueError(f"dashboard port {port} is unavailable on {host}: {last_error}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ips", action="store_true", help="Enable real automatic firewall prevention")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback is safest; tunnel for remote access")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--interfaces", default=None,
                        help="Capture interfaces (otherwise preserve NEURASHIELD_INTERFACES)")
    parser.add_argument("--management-allowlist", default=None,
                        help="Management IPv4 allowlist (otherwise preserve NEURASHIELD_MANAGEMENT_ALLOWLIST)")
    parser.add_argument("--tls-certfile", "--ssl-certfile", dest="tls_certfile",
                        help="PEM certificate required for remote binds")
    parser.add_argument("--tls-keyfile", "--ssl-keyfile", dest="tls_keyfile",
                        help="PEM private key required for remote binds")
    parser.add_argument("--read-only", action="store_true", help="Do not prompt; disable admin endpoints without an environment key")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port must be 1..65535")
    if not args.read_only and not os.environ.get("NEURASHIELD_API_KEY"):
        if not sys.stdin.isatty():
            parser.error("Launch in a terminal for the private key prompt, or set NEURASHIELD_API_KEY in the environment")
        value = getpass.getpass("New private admin API key (hidden input; do not use the published development key): ")
        if len(value) < 16 or value == "neurashield-admin-key":
            parser.error("Use a private key with at least 16 characters")
        os.environ["NEURASHIELD_API_KEY"] = value
    configured_key = os.environ.get("NEURASHIELD_API_KEY", "").strip()
    if configured_key and configured_key != DEVELOPMENT_KEY and not is_private_api_key(configured_key):
        parser.error(f"NEURASHIELD_API_KEY must be at least {MIN_API_KEY_LENGTH} characters")
    if not is_loopback_host(args.host) and configured_key == DEVELOPMENT_KEY:
        parser.error("The published development key cannot be used on a remote bind; configure a private key")
    if not is_loopback_host(args.host) and not args.read_only and not configured_key:
        parser.error("Remote administration requires a private NEURASHIELD_API_KEY")
    if args.read_only and not configured_key:
        # Do not let api.py's local development fallback silently create an
        # administrative session for an explicitly read-only launch.
        os.environ["NEURASHIELD_API_KEY"] = ""
    if os.environ.get("NEURASHIELD_DB_PATH") == ":memory:":
        parser.error("NEURASHIELD_DB_PATH=:memory: is unsupported; use a file-backed deployment database")
    os.environ["NEURASHIELD_IPS_ENABLED"] = "true" if args.ips else "false"
    os.environ["NEURASHIELD_CAPTURE_ENABLED"] = "true"
    if args.interfaces is not None:
        os.environ["NEURASHIELD_INTERFACES"] = args.interfaces
    elif "NEURASHIELD_INTERFACES" not in os.environ:
        os.environ["NEURASHIELD_INTERFACES"] = "ens33,ens37,ens38"
    if args.management_allowlist is not None:
        os.environ["NEURASHIELD_MANAGEMENT_ALLOWLIST"] = args.management_allowlist
    elif "NEURASHIELD_MANAGEMENT_ALLOWLIST" not in os.environ:
        os.environ["NEURASHIELD_MANAGEMENT_ALLOWLIST"] = "10.1.1.1/32"
    if bool(args.tls_certfile) != bool(args.tls_keyfile):
        parser.error("--tls-certfile and --tls-keyfile must be supplied together")
    remote = not is_loopback_host(args.host)
    if remote and not (args.tls_certfile and args.tls_keyfile):
        parser.error("Remote binds require explicit --tls-certfile and --tls-keyfile")
    try:
        assert_port_available(args.host, args.port)
    except ValueError as exc:
        parser.error(str(exc))
    uvicorn_options = dict(reload=False, access_log=False)
    if args.tls_certfile:
        uvicorn_options.update(ssl_certfile=args.tls_certfile, ssl_keyfile=args.tls_keyfile)
    import api
    import uvicorn
    scheme = "https" if args.tls_certfile else "http"
    print(f"Dashboard: {scheme}://{args.host}:{args.port}; mode={'IPS' if args.ips else 'IDS-only'}")
    # Query-key compatibility exists for older clients; do not put credentials
    # into access logs where they would be exposed through request URLs.
    uvicorn.run(api.app, host=args.host, port=args.port, **uvicorn_options)


if __name__ == "__main__":
    main()
