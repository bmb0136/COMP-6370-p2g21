# IDS Config Schema

The IDS is configured in JSON like the following:

```json
{
    "interface": "wlo1", // The network interface to listen on (required)
    "rules": [           // The list of rules to match (required)
        /* see rules.md */
    ],
    "alerts": [           // The list of alerts to send when a packet is matched (required)
        /* see alerts.md */
    ]
}
```
