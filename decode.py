#!/usr/bin/env python3
"""
T3 T628L Router Configuration Decoder

Decodes .dt backup files from T3 T628L routers (and similar Sagemcom/BFW Solutions devices).

File format:
- 40-byte header XOR'd with 0x6A
- Remaining bytes XOR'd with 0x68, then gzip compressed
- Decompressed data is a TAR archive containing UCI-style config files
"""

import argparse
import base64
import gzip
import io
import os
import re
import sys
import tarfile
from pathlib import Path


HEADER_XOR_KEY = 0x6A
BODY_XOR_KEY = 0x68
HEADER_LENGTH = 40


def xor_decode(data: bytes, key: int) -> bytes:
    """XOR decode data with a single-byte key."""
    return bytes([b ^ key for b in data])


def decode_config_file(file_path: Path) -> tuple[str, dict[str, bytes]]:
    """
    Decode a T3 T628L .dt config file.

    Returns:
        Tuple of (header_string, dict of filename -> content)
    """
    with open(file_path, 'rb') as f:
        raw_data = f.read()

    if len(raw_data) < HEADER_LENGTH + 10:
        raise ValueError(f"File too small to be a valid config: {len(raw_data)} bytes")

    # Decode header
    header = xor_decode(raw_data[:HEADER_LENGTH], HEADER_XOR_KEY)
    header_str = header.decode('utf-8', errors='replace')

    # Decode and decompress body
    body_xored = xor_decode(raw_data[HEADER_LENGTH:], BODY_XOR_KEY)

    # Verify gzip signature
    if body_xored[:2] != b'\x1f\x8b':
        raise ValueError("Invalid file format: expected gzip signature after XOR decode")

    try:
        tar_data = gzip.decompress(body_xored)
    except gzip.BadGzipFile as e:
        raise ValueError(f"Failed to decompress gzip data: {e}")

    # Extract TAR contents
    files = {}
    with tarfile.open(fileobj=io.BytesIO(tar_data), mode='r') as tar:
        for member in tar.getmembers():
            if member.isfile():
                f = tar.extractfile(member)
                if f:
                    files[member.name] = f.read()

    return header_str, files


def decode_base64_values(content: str) -> str:
    """Decode base64 values in config and add decoded comments."""
    lines = content.split('\n')
    result = []

    # Pattern for base64-encoded values (letters, numbers, +, /, =)
    b64_pattern = re.compile(r"'([A-Za-z0-9+/=]{8,})'")

    for line in lines:
        result.append(line)
        match = b64_pattern.search(line)
        if match:
            b64_value = match.group(1)
            try:
                decoded = base64.b64decode(b64_value).decode('utf-8', errors='replace')
                # Only add comment if it looks like readable text
                if decoded.isprintable() and len(decoded) > 0:
                    indent = len(line) - len(line.lstrip())
                    result.append(f"{' ' * indent}# ^ decoded: {decoded}")
            except Exception:
                pass

    return '\n'.join(result)


def extract_wifi_info(content: str) -> list[dict]:
    """Extract WiFi SSID and password information."""
    wifi_networks = []
    current_section = None
    current_data = {}

    for line in content.split('\n'):
        line = line.strip()

        if line.startswith("config interface 'InternetGatewayDevice__LANDevice__1__WLANConfiguration__"):
            if current_data.get('SSID'):
                wifi_networks.append(current_data)
            current_data = {}
            # Extract the config number
            match = re.search(r'WLANConfiguration__(\d+)__\'', line)
            if match:
                current_data['config_num'] = match.group(1)

        if 'option SSID ' in line:
            match = re.search(r"option SSID '([^']*)'", line)
            if match:
                current_data['SSID'] = match.group(1)

        if 'option X_PT_PWD ' in line or 'option PreSharedKey ' in line or 'option KeyPassphrase ' in line:
            match = re.search(r"option \S+ '([^']*)'", line)
            if match and match.group(1) not in ('UCI_NULL', '12345678'):
                current_data['password'] = match.group(1)

        if 'option X_PT_SSIDAlias ' in line:
            match = re.search(r"option X_PT_SSIDAlias '([^']*)'", line)
            if match:
                current_data['band'] = match.group(1)

    if current_data.get('SSID'):
        wifi_networks.append(current_data)

    return wifi_networks


def extract_lan_info(content: str) -> dict:
    """Extract LAN/DHCP configuration."""
    lan_info = {}

    patterns = {
        'router_ip': r"option IPInterfaceIPAddress '([^']*)'",
        'subnet_mask': r"option SubnetMask '([^']*)'",
        'dhcp_start': r"option MinAddress '([^']*)'",
        'dhcp_end': r"option MaxAddress '([^']*)'",
        'dns_servers': r"option DNSServers '([^']*)'",
        'dhcp_lease': r"option DHCPLeaseTime '([^']*)'",
    }

    for key, pattern in patterns.items():
        match = re.search(pattern, content)
        if match:
            lan_info[key] = match.group(1)

    return lan_info


def extract_pppoe_info(content: str) -> dict:
    """Extract PPPoE credentials (base64 decoded)."""
    pppoe = {}

    username_match = re.search(r"WANPPPConnection.*?option Username '([^']*)'", content, re.DOTALL)
    password_match = re.search(r"WANPPPConnection.*?option Password '([^']*)'", content, re.DOTALL)

    if username_match:
        try:
            pppoe['username'] = base64.b64decode(username_match.group(1)).decode('utf-8')
        except Exception:
            pppoe['username_b64'] = username_match.group(1)

    if password_match:
        try:
            pppoe['password'] = base64.b64decode(password_match.group(1)).decode('utf-8')
        except Exception:
            pppoe['password_b64'] = password_match.group(1)

    return pppoe


def extract_static_dhcp(content: str) -> list[dict]:
    """Extract static DHCP reservations."""
    reservations = []
    current = {}

    for line in content.split('\n'):
        line = line.strip()

        if 'DHCPStaticAddress' in line and line.startswith('config'):
            if current.get('mac'):
                reservations.append(current)
            current = {}

        if 'option Chaddr ' in line:
            match = re.search(r"option Chaddr '([^']*)'", line)
            if match:
                current['mac'] = match.group(1)

        if 'option Yiaddr ' in line:
            match = re.search(r"option Yiaddr '([^']*)'", line)
            if match:
                current['ip'] = match.group(1)

    if current.get('mac'):
        reservations.append(current)

    return reservations


def print_summary(files: dict[str, bytes]):
    """Print a human-readable summary of the configuration."""
    if 'usrconfig_conf' not in files:
        print("Warning: usrconfig_conf not found in archive")
        return

    content = files['usrconfig_conf'].decode('utf-8', errors='replace')

    print("\n" + "=" * 60)
    print("CONFIGURATION SUMMARY")
    print("=" * 60)

    # WiFi
    wifi = extract_wifi_info(content)
    if wifi:
        print("\n[WiFi Networks]")
        for w in wifi:
            band = w.get('band', 'Unknown')
            ssid = w.get('SSID', 'N/A')
            pwd = w.get('password', 'N/A')
            print(f"  {band}: SSID={ssid}, Password={pwd}")

    # LAN
    lan = extract_lan_info(content)
    if lan:
        print("\n[LAN Settings]")
        if 'router_ip' in lan:
            print(f"  Router IP: {lan['router_ip']}")
        if 'dhcp_start' in lan and 'dhcp_end' in lan:
            print(f"  DHCP Range: {lan['dhcp_start']} - {lan['dhcp_end']}")
        if 'dns_servers' in lan:
            print(f"  DNS Servers: {lan['dns_servers']}")

    # PPPoE
    pppoe = extract_pppoe_info(content)
    if pppoe:
        print("\n[PPPoE Credentials]")
        if 'username' in pppoe:
            print(f"  Username: {pppoe['username']}")
        if 'password' in pppoe:
            print(f"  Password: {pppoe['password']}")

    # Static DHCP
    static = extract_static_dhcp(content)
    if static:
        print("\n[Static DHCP Reservations]")
        for s in static:
            print(f"  {s.get('mac', 'N/A')} -> {s.get('ip', 'N/A')}")

    print("\n" + "=" * 60)


def main():
    parser = argparse.ArgumentParser(
        description='Decode T3 T628L router configuration backup files (.dt)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s config.dt                    # Show summary
  %(prog)s config.dt -o ./output        # Extract all files to ./output
  %(prog)s config.dt --raw              # Print raw config content
  %(prog)s config.dt --decode-base64    # Print config with decoded base64 values
        '''
    )

    parser.add_argument('input_file', type=Path, help='Input .dt config file')
    parser.add_argument('-o', '--output', type=Path, help='Output directory for extracted files')
    parser.add_argument('--raw', action='store_true', help='Print raw config content')
    parser.add_argument('--decode-base64', action='store_true', help='Decode base64 values in output')
    parser.add_argument('--list', action='store_true', help='List files in archive')
    parser.add_argument('-q', '--quiet', action='store_true', help='Suppress summary output')

    args = parser.parse_args()

    if not args.input_file.exists():
        print(f"Error: File not found: {args.input_file}", file=sys.stderr)
        sys.exit(1)

    try:
        header, files = decode_config_file(args.input_file)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    if args.list:
        print("Files in archive:")
        for name, content in files.items():
            print(f"  {name} ({len(content)} bytes)")
        return

    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            out_path = args.output / name
            out_path.write_bytes(content)
            print(f"Extracted: {out_path}")
        print(f"\nExtracted {len(files)} files to {args.output}")
        return

    if args.raw:
        for name, content in files.items():
            print(f"\n{'=' * 20} {name} {'=' * 20}")
            text = content.decode('utf-8', errors='replace')
            if args.decode_base64:
                text = decode_base64_values(text)
            print(text)
        return

    if not args.quiet:
        print_summary(files)


if __name__ == '__main__':
    main()
