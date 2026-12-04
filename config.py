from collections.abc import Mapping
from dataclasses import dataclass
from config_types import JSON, ConfigError, has_no_errors
from rules import RuleBase
from alerts import AlertBase

@dataclass(frozen=True)
class IDSConfig:
    interface: str
    rules: list[RuleBase]
    alerts: list[AlertBase]

    @classmethod
    def parse(cls, json: JSON) -> list[ConfigError] | IDSConfig:
        trace = "root"
        if not isinstance(json, Mapping):
            return [ConfigError("Expected object", trace)]

        if not "interface" in json:
            return [ConfigError("Missing 'interface'", trace)]
        interface = json["interface"]
        if not isinstance(interface, str):
            return [ConfigError("'interface' should be a string", f"{trace}.string")]

        if not "rules" in json:
            return [ConfigError("Missing 'rules'", trace)]
        rules = json["rules"]
        if not isinstance(rules, list):
            return [ConfigError("'rules' should be a list", f"{trace}.rules")]
        rules = [RuleBase.parse(x, f"{trace}.rules[{i}]") for i, x in enumerate(rules)]

        if not "alerts" in json:
            return [ConfigError("Missing 'alerts'", trace)]
        alerts = json["alerts"]
        if not isinstance(alerts, list):
            return [ConfigError("'alerts' should be a list", f"{trace}.alerts")]
        alerts = [AlertBase.parse(x, f"{trace}.alerts[{i}]") for i, x in enumerate(alerts)]

        errors = [e for errors in (rules + alerts) if isinstance(errors, list) for e in errors]
        if len(errors) > 0:
            return errors

        # Help type checker narrow list element type
        assert has_no_errors(rules) and has_no_errors(alerts)
        
        return IDSConfig(interface, rules, alerts)

