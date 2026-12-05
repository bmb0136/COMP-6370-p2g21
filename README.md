# Intrusion Detection System

Repo: https://github.com/bmb0136/COMP-6370-p2g21

Authors:
- Brandon Buckley
- Jarod Jernigan
- Izayah Tubigon

A basic IDS implemented in Python.

Uses `libpcap` to sniff packets on an interface, and matches them against a list of rules.

When a packet matches a rule, it sends an alert, which can be configured.

See the `docs/` folder for how to configure the IDS.

This IDS has been tested on Linux only, but there are not any platform-specific features, so it might work on Mac/Windows.

## Usage

### Requirements

To run the IDS, install the following dependencies:
- `python` (Tested on 3.14)
- `gcc`
- `make`
- `libpcap`
    - May be called `libpcap-dev` depending on your package manager

> For Nix users, a use the provided `shell.nix` to get a devshell with these packages installed

### Building

Then, build the sniffer library:
```sh
cd lib/
make
```

> Note: we wrote this small wrapper instead of using `libpcap` directly via `ctypes` because it simplified the code on the python side, and because the existing python wrappers we found had broken typing information (which caused our LSP to spit out tons of errors for all of the `libpcap` functions).

### Configuring

To configure the IDS, create a JSON file using the format described in `docs/config.md`:

```json
{
    "interface": "wlo1",
    "rules": [
        {
            "name": "Social Security Number",
            "kind": "regex",
            "pattern": "\\d{3}-?\\d{2}-?\\d{4}"
        }
    ],
    "alerts": [
        {
            "kind": "stdout"
        }
    ]
}
```

### Running

To run the IDS, run `main.py` *as root*, passing the config file path:
```sh
sudo python3 main.py config.json
```

If you have the sniffer library built to a different location other than `$(pwd)/lib/sniffer.so`, you can change the path it is loaded from using the `IDS_SNIFFER_LIB_PATH` environment variable.

## Results

Implemented features:
- [x] Simple JSON configuration
- [x] Sniffs packets from an interface
- [x] IP Rule (match source/destination against CIDR range)
- [x] Regex Rule (match payload against a regex)
- [x] Port rule (match source/destination TCP/UDP ports)
- [x] And/Or Rules for conditional logic
- [x] Added the ability to invert rules (makes all possible binary logic expressions representable)
- [x] Added console (stdout) alerts
- [x] Added file alerts
- [x] Rules/Alerts can be enabled/disabled without deleting them from the config

Not implemented / future work:
- [ ] Cross-packet analysis / TCP stream tracing
- [ ] Sniffing multiple interfaces at once (this can be emulated by run multiple instances with one on each interface)

Known issues / Limitations:
- Virtual network adapters (e.g., VPN, Docker, Tailscale, ZeroTier) may not work
    - Bind to a physical device instead
- Packets are assumed to have the following stack, so packets with other protocols in between will be skipped:
    - Link Layer: Ethernet
    - Network Layer: IPv4 or IPv6
    - Transport Layer: TCP or UDP
