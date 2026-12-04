# IDS Rule Schema

## Rules

### Common

Every rule shares the following common fields:

```json
{
    "kind": "foo",   // What kind of rule this is (required)
    "enabled": true, // Whether to enable this rule (default true)
    "name": "foo",   // The name of the rule to show in logs (required)
    "invert": false  // Whether to trigger this rule when a packet does NOT match (default false)
}
```

### IP

The IP rule matches packets based on the source and destination IP address using CIDR notation.

It has the following fields:

```json
{
    // One of the following or both must be specified:
    // (If both are provided, the packet matches only if both addresses match)
    "source": "x.y.z.w/a", // Match the source IP address against this CIDR string
    "dest": "x.y.z.w/a",   // Match the destination IP address against this CIDR string
}
```

### Regex

The regex rule matches the packet's payload against a regular expression.

It has the following fields:

```json
{
    "pattern": "foo|bar" // The pattern to match against (required)
}
```

### And

The and rule matches a packet if all of its child rules match the packet.

It has the following fields:

```json
{
    "children": [...] // The child rules (required)
}
```

### Or

The or rule matches a packet if any of its child rules match the packet.

It has the following fields:

```json
{
    "children": [...] // The child rules (required)
}
```
