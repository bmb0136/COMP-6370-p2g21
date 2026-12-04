# IDS Alert Schema

## Alerts

### Common

All alerts share the following fields:

```json
{
    "kind": "foo",  // What kind of alert this is (required)
    "enabled": true // Whether to enable this alert (default true)
}
```

### Stdout

Alert packet matches via stdout.

It has no fields.

### File

Alert packet matches via a log file.

It has the following fields:

```json
{
    "path": "/var/lib/ids/matches.log" // The path to the log file (required)
}
```
