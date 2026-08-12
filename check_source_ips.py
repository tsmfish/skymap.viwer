#!/usr/bin/env python3
"""
Check website availability from a set of source IP addresses.

For each IP address from the file, the script:
  1. adds the address to the given network interface;
  2. performs a GET request to the site from that exact address (SSL
     certificate verification is skipped);
  3. records success for 2xx/3xx response codes, failure otherwise;
  4. removes the added address from the interface (even if the request failed).

Requires root privileges (manipulates network interfaces via `ip`).
"""

import argparse
import csv
import http.client
import ipaddress
import os
import signal
import ssl
import subprocess
import sys
import types
import urllib.error
import urllib.request
from typing import Any


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check site availability from different source IP addresses"
    )
    parser.add_argument(
        "-f", "--file",
        default="client_ip.csv",
        help="File with a list of IP addresses, one per line (default: client_ip.csv)",
    )
    parser.add_argument(
        "-i", "--interface",
        default="ens32",
        help="Network interface name (default: ens32)",
    )
    parser.add_argument(
        "-u", "--url",
        default="http://192.168.22.73:1141",
        help="Site URL for the GET request (default: http://192.168.22.73:1141)",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=10.0,
        help="HTTP request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "-p", "--prefix",
        type=int,
        default=32,
        help="Prefix length for the added address, e.g. 32 for IPv4 /32 (default: 32)",
    )
    return parser.parse_args()


def check_root() -> None:
    if os.geteuid() != 0:
        sys.exit("Error: this script must be run as root.")


def read_ip_list(filename: str) -> list[str]:
    ips: list[str] = []
    try:
        with open(filename, newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            for row_num, row in enumerate(reader, start=1):
                if not row:
                    continue
                candidate = row[0].strip()
                if not candidate or candidate.startswith("#"):
                    continue
                try:
                    ipaddress.ip_address(candidate)
                except ValueError:
                    print(
                        f"[Warning] Line {row_num}: '{candidate}' is not a valid IP address, skipping",
                        file=sys.stderr,
                    )
                    continue
                ips.append(candidate)
    except FileNotFoundError:
        sys.exit(f"Error: file '{filename}' not found.")
    except OSError as e:
        sys.exit(f"Error reading file '{filename}': {e}")

    if not ips:
        sys.exit(f"Error: no valid IP addresses found in file '{filename}'.")

    return ips


def run_ip_cmd(args: list[str]) -> tuple[bool, str]:
    """Runs an `ip ...` command. Returns (success, error_message)."""
    try:
        subprocess.run(
            ["ip"] + args,
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return True, ""
    except FileNotFoundError:
        return False, "'ip' command not found on the system (iproute2 package)"
    except subprocess.TimeoutExpired:
        return False, "'ip' command timed out"
    except subprocess.CalledProcessError as e:
        msg = e.stderr.strip() if e.stderr else str(e)
        return False, msg


def add_ip(interface: str, ip: str, prefix: int) -> tuple[bool, str]:
    return run_ip_cmd(["addr", "add", f"{ip}/{prefix}", "dev", interface])


def del_ip(interface: str, ip: str, prefix: int) -> tuple[bool, str]:
    return run_ip_cmd(["addr", "del", f"{ip}/{prefix}", "dev", interface])


def build_opener(source_ip: str, ssl_context: ssl.SSLContext) -> urllib.request.OpenerDirector:
    """Builds a urllib opener that binds the outgoing connection to source_ip."""

    class BoundHTTPConnection(http.client.HTTPConnection):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.source_address = (source_ip, 0)

    class BoundHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
            return self.do_open(BoundHTTPConnection, req)

    class BoundHTTPSConnection(http.client.HTTPSConnection):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            kwargs["context"] = ssl_context
            super().__init__(*args, **kwargs)
            self.source_address = (source_ip, 0)

    class BoundHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
            return self.do_open(BoundHTTPSConnection, req)

    return urllib.request.build_opener(BoundHTTPHandler, BoundHTTPSHandler)


def check_url(url: str, source_ip: str, timeout: float) -> tuple[bool, str]:
    """GET request bound to source_ip, without SSL certificate verification.
    Returns (success, description)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    opener = build_opener(source_ip, ctx)
    req = urllib.request.Request(url, method="GET")

    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            ok = 200 <= status < 400
            return ok, f"HTTP {status}"
    except urllib.error.HTTPError as e:
        # HTTPError also carries the response code (including 4xx/5xx)
        ok = 200 <= e.code < 400
        return ok, f"HTTP {e.code}"
    except urllib.error.URLError as e:
        return False, f"connection error: {e.reason}"
    except OSError as e:
        return False, f"network error: {e}"
    except Exception as e:
        return False, f"unexpected error: {e}"


def main() -> None:
    check_root()
    args = parse_args()
    ips = read_ip_list(args.file)

    total = len(ips)
    success_count = 0
    fail_count = 0

    print(f"Found {total} IP address(es) in '{args.file}'")
    print(f"Interface: {args.interface}, URL: {args.url}\n")

    current_ip: str | None = None

    def cleanup_current(signum: int | None = None, frame: types.FrameType | None = None) -> None:
        if current_ip is not None:
            del_ip(args.interface, current_ip, args.prefix)
        if signum is not None:
            print("\nInterrupted by user, stopping.", file=sys.stderr)
            sys.exit(130)

    signal.signal(signal.SIGINT, cleanup_current)
    signal.signal(signal.SIGTERM, cleanup_current)

    for idx, ip in enumerate(ips, start=1):
        print(f"[{idx}/{total}] {ip}: ", end="", flush=True)

        added, err = add_ip(args.interface, ip, args.prefix)
        if not added:
            print(f"FAILED to add address to interface: {err}")
            fail_count += 1
            continue

        current_ip = ip
        try:
            ok, detail = check_url(args.url, ip, args.timeout)
            if ok:
                print(f"SUCCESS ({detail})")
                success_count += 1
            else:
                print(f"FAILED ({detail})")
                fail_count += 1
        finally:
            removed, del_err = del_ip(args.interface, ip, args.prefix)
            current_ip = None
            if not removed:
                print(
                    f"    [Warning] failed to remove address {ip} from {args.interface}: {del_err}",
                    file=sys.stderr,
                )

    print(f"\nDone. Success: {success_count}, Failed: {fail_count}, Total: {total}")
    sys.exit(0 if fail_count == 0 else 1)


if __name__ == "__main__":
    main()
