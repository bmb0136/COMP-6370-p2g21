# Intrusion Detection System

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

> For Nix users, a use the provided `shell.nix` to get a devshell with these packages installed

### Building

Then, build the sniffer library:
```sh
cd lib/
make
```

### Configuring

To configure the IDS, create a JSON file using the format described in `docs/config.md`:

```json
{
    "interface": "wlo1",
    "rules": [
        {
            "name": "from localhost",
            "kind": "ip",
            "source": "127.0.0.0/8"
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
