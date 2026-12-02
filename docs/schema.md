# IDS Configuration Schema

This document describes the JSON Schema for configuring the IDS. The schema defines how to capture packets, define matching rules, and control alerting behavior.

## Table of Contents

1. [Overview](#overview)
2. [Top-Level Structure](#top-level-structure)
3. [Capture Configuration](#capture-configuration)
4. [Logging Configuration](#logging-configuration)
5. [Rules](#rules)
6. [Field Reference](#field-reference)

## Overview

The configuration consists of:

- **`capture`**: Where to get packets (live interface or pcap file)
- **`logging`**: Where and how to write alerts/records
- **`rules`**: List of detection rules, evaluated in order

Each rule specifies packet criteria (`match`) that determine when a rule applies.

---

## Top-Level Structure

```json
{
  "version": "1.0",           // Schema format version (required)
  "capture": {...},           // Packet source config (required)
  "logging": {...},          // Output destinations (optional)
  "rules": [...]             // Rule list, min 1 rule (required)
}
```

The required fields at the root are `version`, `capture`, and `rules`. Extra properties are not allowed.

---

## Capture Configuration

The `capture` section specifies where packets come from. Exactly **one** of `interface` or `pcap_file` must be provided.

### Options

| Field         | Type    | Description                                    |
| ------------- | ------- | ---------------------------------------------- |
| `interface`   | string  | Live network interface name (e.g., `"eth0"`)   |
| `pcap_file`   | string  | Path to an offline `.pcap` file                |
| `filter`      | string  | Optional BPF filter applied before rules match |
| `snaplen`     | integer | Max bytes per packet (default: 65535)          |
| `promiscuous` | boolean | Enable promiscuous mode (default: true)        |

**Example - live capture:**
```json
{
  "capture": {
    "interface": "eth0",
    "snaplen": 262144,
    "promiscuous": true,
    "filter": "host 192.168.1.0/24"
  }
}
```

**Example - offline capture:**
```json
{
  "capture": {
    "pcap_file": "/path/to/recording.pcap"
  }
}
```

---

## Logging Configuration

The `logging` section controls where alerts and diagnostics go. All fields are optional.

| Field        | Type   | Description                                                   |
| ------------ | ------ | ------------------------------------------------------------- |
| `level`      | enum   | Log verbosity: `"debug"` \| `"info"` \| `"warn"` \| `"error"` |
| `format`     | enum   | Output format: `"text"` (default) or `"json"`                 |
| `file`       | string | File path for log output                                      |
| `alert_file` | string | Separate file for alerts only                                 |

**Example:**
```json
{
  "logging": {
    "level": "warn",
    "format": "text",
    "file": "/var/log/ids.log"
  }
}
```

---

## Rules

The `rules` array contains detection rules. Each rule must have an `id` and `match`. All other fields are optional.

### Rule Structure

```json
{
  "id": "RULE-ID",                // Required: unique identifier
  "name": "Display name",         // Optional: human-readable name
  "description": "...",           // Optional: detailed description
  "enabled": true,                // Optional: disable rule (default true)
  "match": {...},                 // Required: packet criteria
  "threshold": {...}              // Optional: fire after N matches in window
}
```

### Threshold Matching

The `threshold` field enables rate-based detection. A rule fires only after the specified number of matches occur within the time window.

| Field    | Type    | Description                         |
| -------- | ------- | ----------------------------------- |
| `count`  | integer | Number of matches required (min: 1) |
| `window` | integer | Time window in seconds (min: 1)     |

**Example:**
```json
{
  "threshold": {
    "count": 5,
    "window": 60
  }
}
```


---

## Field Reference

### Protocol Types

Supported protocols for matching:
- `tcp`, `udp`, `icmp`, `icmpv6`, `arp`, `ip`, `ipv6`, `any`

---

## Example Configuration

```json
{
  "version": "1.0",
  "capture": {
    "interface": "eth0",
    "snaplen": 262144
  },
  "logging": {
    "level": "info",
    "file": "/var/log/ids.log"
  },
  "rules": [
    {
      "id": "SCAN-001",
      "name": "Port Scanning Detection",
      "description": "Detect TCP SYN scans on common ports",
      "match": {
        "protocol": ["tcp"],
        "source_port": {"min": 1024, "max": 65535},
        "destination_port": [22, 80, 443, 8080],
        "tcp_flags": ["SYN"]
      }
    }
  ]
}
```
