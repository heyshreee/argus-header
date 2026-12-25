"""Configuration model for `.argus.yml` policy files.

The configuration allows users to tune the scanner without having to pass
every option on the CLI. Supported top-level sections mirror the CLI:

    target:
      timeout: 10
      redirects: true
      method: GET

    rules:
      csp: true
      cors: true
      cookies: true
      hsts: true
      cache: true
      cross_origin: true
      referrer: true
      permissions: true

    policy:
      minimum_score: 80
      fail_on: high

"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import yaml

from argus_header.engine.policy import FAIL_ON_INDEX


def unique_mapping(pairs):
    result = {}
    for key, value in pairs:
        if not isinstance(key, str):
            raise TypeError("Configuration keys must be strings.")
        if key in result:
            raise ValueError(f"Duplicate configuration key: {key}")
        result[key] = value
    return result


class ConfigLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        return unique_mapping(self.construct_pairs(node, deep=deep))


def _keys(data: Mapping, allowed: set[str], prefix: str = "") -> None:
    for key in data:
        if key not in allowed:
            raise ValueError(f"Unknown configuration key: {prefix}{key}")


def _section(data: Mapping, name: str, allowed: set[str]) -> Mapping:
    value = data.get(name, {})
    if not isinstance(value, Mapping):
        raise TypeError(f"{name} must be a mapping.")
    _keys(value, allowed, name + ".")
    return value


# Lowercased rule category names accepted in the config `rules` block.
KNOWN_RULES = [
    "csp",
    "cors",
    "cookies",
    "hsts",
    "cache",
    "cross_origin",
    "referrer",
    "permissions",
    "base_headers",
]


@dataclass
class TargetConfig:
    timeout: int = 10
    redirects: bool = True
    method: str = "GET"


@dataclass
class RulesConfig:
    csp: bool = True
    cors: bool = True
    cookies: bool = True
    hsts: bool = True
    cache: bool = True
    cross_origin: bool = True
    referrer: bool = True
    permissions: bool = True
    base_headers: bool = True

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> RulesConfig:
        result = cls()
        for key in KNOWN_RULES:
            if key in data:
                if type(data[key]) is not bool:
                    raise ValueError(f"rules.{key} must be a boolean.")
                setattr(result, key, data[key])
        return result

    def to_mapping(self) -> dict[str, bool]:
        return {key: bool(getattr(self, key)) for key in KNOWN_RULES}


@dataclass
class PolicyConfig:
    minimum_score: int = 80
    minimum_score_explicit: bool = field(default=False, init=False)
    fail_on: str = "high"

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> PolicyConfig:
        result = cls()
        if "minimum_score" in data:
            result.minimum_score_explicit = True
            score = data["minimum_score"]
            if type(score) is not int or not 0 <= score <= 100:
                raise ValueError(
                    "policy.minimum_score must be an integer from 0 to 100."
                )
            result.minimum_score = score
        if "fail_on" in data:
            if not isinstance(data["fail_on"], str):
                raise ValueError("policy.fail_on must be a severity name or none.")
            result.fail_on = data["fail_on"].lower()
            if result.fail_on not in FAIL_ON_INDEX:
                raise ValueError(
                    "policy.fail_on must be critical, high, medium, low or none."
                )
        return result


@dataclass
class Configuration:
    """Merged scanner configuration.

    Values are sourced from the `.argus.yml` file when present; CLI flags
    are applied on top during a scan and therefore take precedence.
    """

    timeout: int = 10
    redirects: bool = True
    method: str = "GET"
    rules: RulesConfig = field(default_factory=RulesConfig)
    policy: PolicyConfig = field(default_factory=PolicyConfig)

    @classmethod
    def loads(cls, text: str, *, json_file: bool = False) -> Configuration:
        """Parse and validate YAML or strict JSON, including duplicate keys."""
        try:
            if json_file:
                data = json.loads(text, object_pairs_hook=unique_mapping)
            else:
                data = yaml.load(text, Loader=ConfigLoader)
                if data is None and not any(
                    line.partition("#")[0].strip() for line in text.splitlines()
                ):
                    data = {}
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML: {exc}") from exc
        if not isinstance(data, Mapping):
            raise TypeError("Configuration root must be a mapping.")
        return cls.from_mapping(data)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> Configuration:
        _keys(data, {"target", "rules", "policy"})
        target = _section(data, "target", {"method", "redirects", "timeout"})
        rules = _section(data, "rules", set(KNOWN_RULES))
        policy = _section(data, "policy", {"minimum_score", "fail_on"})
        timeout = target.get("timeout", 10)
        redirects = target.get("redirects", True)
        method = str(target.get("method", "GET")).upper()
        if type(timeout) is not int or timeout <= 0:
            raise ValueError("target.timeout must be a positive integer.")
        if type(redirects) is not bool:
            raise ValueError("target.redirects must be a boolean.")
        if method not in ("GET", "HEAD"):
            raise ValueError("target.method must be GET or HEAD.")
        return cls(
            timeout=timeout,
            redirects=redirects,
            method=method,
            rules=RulesConfig.from_mapping(rules),
            policy=PolicyConfig.from_mapping(policy),
        )

    def enabled_rule_keys(self) -> list[str]:
        """Return the lowercased rule categories that are enabled."""
        return [k for k in KNOWN_RULES if getattr(self.rules, k)]
