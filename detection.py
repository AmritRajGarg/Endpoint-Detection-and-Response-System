"""Linux process telemetry and a deliberately strict Sigma selection evaluator."""
import re
from pathlib import Path
from uuid import UUID

import yaml
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class Process(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: UUID
    endpoint: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$")
    timestamp: AwareDatetime
    Image: str = Field(min_length=1, max_length=256)
    ParentName: str = Field(min_length=1, max_length=32)
    ProcessId: int = Field(ge=1, le=2**31 - 1, strict=True)
    UserId: int = Field(ge=0, le=2**32 - 1, strict=True)


class Rule:
    def __init__(self, spec):
        self.id = str(UUID(spec["id"]))
        self.title = spec["title"]
        self.level = spec["level"]
        self.tactics = [tag[7:].replace("_", " ").title() for tag in spec["tags"]
                        if re.fullmatch(r"attack\.[a-z_]+", tag)]
        if self.level not in {"critical", "high", "medium", "low", "informational"}:
            raise ValueError("Unknown severity")
        self.techniques = [tag[7:].upper() for tag in spec["tags"]
                           if re.fullmatch(r"attack\.t\d{4}(?:\.\d{3})?", tag)]
        if not self.techniques or spec["logsource"] != {"product": "linux", "category": "process_creation"}:
            raise ValueError("Expected a mapped Linux process rule")
        detection = spec["detection"]
        if set(detection) != {"selection", "condition"} or detection["condition"] != "selection":
            raise ValueError("Only a single named selection is supported")
        self.tests = []
        operators = {"": str.__eq__, "endswith": str.endswith,
                     "startswith": str.startswith, "contains": str.__contains__}
        for key, values in detection["selection"].items():
            field, _, modifier = key.partition("|")
            if field not in {"Image", "ParentName"} or modifier not in operators:
                raise ValueError(f"Unsupported selection {key}")
            if not isinstance(values, list):
                values = [values]
            if not values or any(not isinstance(v, str) or not v or set(v) & set("*?\\") for v in values):
                raise ValueError("Expected nonempty literal strings without escapes or wildcards")
            self.tests.append((field, operators[modifier], [v.casefold() for v in values]))
        if not self.tests:
            raise ValueError("Empty selection")

    def matches(self, event):
        for field, compare, values in self.tests:
            actual = getattr(event, field).casefold()
            if not any(compare(actual, expected) for expected in values):
                return False
        return True

    def summary(self):
        return dict(rule_id=self.id, title=self.title, severity=self.level,
                    techniques=self.techniques, tactics=self.tactics)


RULES = [Rule(yaml.safe_load(file.read_text(encoding="utf8")))
         for file in sorted(Path(__file__).with_name("rules").glob("*.yml"))]
if not RULES or len({rule.id for rule in RULES}) != len(RULES):
    raise ValueError("Missing or duplicate Sigma rules")
