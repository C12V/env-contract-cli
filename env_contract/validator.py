from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_TRUE_VALUES = frozenset({"true", "1", "yes", "on"})
_FALSE_VALUES = frozenset({"false", "0", "no", "off"})
_WEAK_SECRETS = frozenset({
    "secret",
    "password",
    "passwd",
    "changeme",
    "admin",
    "root",
    "test",
    "default",
    "development",
    "123456",
    "12345678",
    "qwerty",
})
DEFAULT_MIN_ENTROPY = 3.0
DEFAULT_MIN_SECRET_LENGTH = 8


@dataclass(frozen=True)
class ValidationIssue:
    key: str
    rule: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"key": self.key, "rule": self.rule, "message": self.message}


@dataclass(frozen=True)
class DriftReport:
    missing_in_env: list[str]
    extra_in_env: list[str]

    @property
    def has_drift(self) -> bool:
        return bool(self.missing_in_env or self.extra_in_env)

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "missing_in_env": self.missing_in_env,
            "extra_in_env": self.extra_in_env,
        }


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def load_schema(path: Path) -> dict[str, dict[str, Any]]:
    resolved = path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Schema file not found: {path}")
    data = json.loads(resolved.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Schema must be a JSON object mapping variable names to rules.")
    for key, spec in data.items():
        if not isinstance(spec, dict):
            raise ValueError(f"Schema entry for {key!r} must be a JSON object.")
    return data


def _validate_type(key: str, value: str, spec: dict[str, Any]) -> ValidationIssue | None:
    expected = str(spec.get("type", "str")).lower()

    if expected == "str":
        return None
    if expected == "int":
        try:
            int(value)
        except ValueError:
            return ValidationIssue(key, "type", f"{key} must be an integer")
        return None
    if expected == "float":
        try:
            num = float(value)
        except ValueError:
            return ValidationIssue(key, "type", f"{key} must be a float")
        if math.isnan(num) or math.isinf(num):
            return ValidationIssue(key, "type", f"{key} must be a finite float")
        return None
    if expected == "bool":
        if value.lower() not in _TRUE_VALUES and value.lower() not in _FALSE_VALUES:
            return ValidationIssue(key, "type", f"{key} must be a boolean (true/false/1/0/yes/no/on/off)")
        return None
    if expected == "port":
        try:
            port = int(value)
        except ValueError:
            return ValidationIssue(key, "type", f"{key} must be a valid port integer (1-65535)")
        if not (1 <= port <= 65535):
            return ValidationIssue(key, "type", f"{key} port out of range (1-65535)")
        return None
    if expected == "url":
        parsed = urlparse(value)
        if not parsed.scheme or not parsed.netloc:
            return ValidationIssue(key, "type", f"{key} must be a valid URL with scheme and host")
        return None
    if expected == "email":
        if not _EMAIL_RE.match(value):
            return ValidationIssue(key, "type", f"{key} must be a valid email address")
        return None
    if expected == "enum":
        allowed = [str(v) for v in spec.get("values", [])]
        if value not in allowed:
            return ValidationIssue(key, "enum", f"{key} must be one of {allowed}")
        return None
    if expected == "regex":
        pattern = str(spec.get("pattern", ""))
        if not pattern or re.fullmatch(pattern, value) is None:
            return ValidationIssue(key, "regex", f"{key} does not match pattern {pattern!r}")
        return None

    return ValidationIssue(key, "schema", f"Unknown type {expected!r} for {key}")


def _validate_secret(key: str, value: str, spec: dict[str, Any]) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    min_len = int(spec.get("min_length", DEFAULT_MIN_SECRET_LENGTH))
    min_entropy = float(spec.get("min_entropy", DEFAULT_MIN_ENTROPY))

    if value.lower() in _WEAK_SECRETS:
        issues.append(ValidationIssue(key, "secret", f"{key} uses a known weak value"))
        return issues

    if len(value) < min_len:
        issues.append(ValidationIssue(key, "secret", f"{key} must be at least {min_len} characters"))

    entropy = shannon_entropy(value)
    if entropy < min_entropy:
        issues.append(
            ValidationIssue(
                key,
                "entropy",
                f"{key} has low entropy ({entropy:.2f} < {min_entropy:.2f} bits/char)",
            )
        )
    return issues


def validate_env(env: dict[str, str], schema: dict[str, dict[str, Any]]) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []

    for key, spec in schema.items():
        required = bool(spec.get("required", True))
        if key not in env or env[key] == "":
            if required and "default" not in spec:
                issues.append(ValidationIssue(key, "required", f"{key} is required"))
            continue

        value = env[key]
        type_issue = _validate_type(key, value, spec)
        if type_issue is not None:
            issues.append(type_issue)
            continue

        if "pattern" in spec and str(spec.get("type", "str")).lower() != "regex":
            pattern = str(spec["pattern"])
            if re.fullmatch(pattern, value) is None:
                issues.append(ValidationIssue(key, "regex", f"{key} does not match pattern {pattern!r}"))

        if spec.get("secret"):
            issues.extend(_validate_secret(key, value, spec))
        elif "min_length" in spec and len(value) < int(spec["min_length"]):
            issues.append(
                ValidationIssue(key, "min_length", f"{key} must be at least {int(spec['min_length'])} characters")
            )

    return issues


def detect_drift(env: dict[str, str], example: dict[str, str]) -> DriftReport:
    env_keys = set(env.keys())
    example_keys = set(example.keys())
    return DriftReport(
        missing_in_env=sorted(example_keys - env_keys),
        extra_in_env=sorted(env_keys - example_keys),
    )


def generate_example(schema: dict[str, dict[str, Any]]) -> str:
    lines: list[str] = []
    for key, spec in schema.items():
        desc = spec.get("description")
        if desc:
            lines.append(f"# {desc}")
        if spec.get("secret"):
            lines.append(f"{key}=<secret>")
        elif "default" in spec:
            lines.append(f"{key}={spec['default']}")
        else:
            expected = str(spec.get("type", "str")).lower()
            if expected == "enum" and spec.get("values"):
                lines.append(f"{key}={spec['values'][0]}")
            elif expected == "port":
                lines.append(f"{key}=8080")
            elif expected == "bool":
                lines.append(f"{key}=false")
            elif expected == "int":
                lines.append(f"{key}=0")
            elif expected == "float":
                lines.append(f"{key}=0.0")
            elif expected == "url":
                lines.append(f"{key}=https://example.com")
            elif expected == "email":
                lines.append(f"{key}=user@example.com")
            else:
                lines.append(f"{key}=")
    return "\n".join(lines) + ("\n" if lines else "")
