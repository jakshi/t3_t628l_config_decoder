# T3 T628L Router Configuration Decoder

Decodes `.dt` backup files from T3 T628L routers (and similar Sagemcom/BFW Solutions devices).

## File Format

The `.dt` config backup uses a simple obfuscation scheme:

1. **Header** (40 bytes): XOR'd with `0x6A`
2. **Body** (remaining bytes): XOR'd with `0x68`, then gzip compressed
3. **Decompressed data**: TAR archive containing UCI-style config files

## Installation

No dependencies required - uses Python 3 standard library only.

```bash
chmod +x decode.py
```

## Usage

```bash
# Show configuration summary
./decode.py config.dt

# Extract all files to a directory
./decode.py config.dt -o ./output

# List files in archive
./decode.py config.dt --list

# Print raw config content
./decode.py config.dt --raw

# Print config with base64 values decoded as comments
./decode.py config.dt --raw --decode-base64
```

## Example Output

```
============================================================
CONFIGURATION SUMMARY
============================================================

[WiFi Networks]
  2.4G-1: SSID=MyNetwork24, Password=secretpass
  5G-1: SSID=MyNetwork5, Password=secretpass

[LAN Settings]
  Router IP: 192.168.1.1
  DHCP Range: 192.168.1.33 - 192.168.1.127
  DNS Servers: 8.8.8.8,8.8.4.4

[PPPoE Credentials]
  Username: user@isp.com
  Password: mypassword

[Static DHCP Reservations]
  aa:bb:cc:dd:ee:ff -> 192.168.1.100

============================================================
```

## Supported Routers

- T3 T628L
- Other routers using BFW Solutions firmware with `.dt` backup format

## License

MIT
