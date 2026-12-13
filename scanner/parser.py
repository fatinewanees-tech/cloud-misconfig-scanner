"""Load Terraform (.tf) files into a flat list of resources.

python-hcl2 keeps HCL quoting in its output (keys like '"aws_s3_bucket"', values like '"public-read"')
and adds '__is_block__' markers, so everything is normalized into plain Python values here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import hcl2


@dataclass
class Resource:
    type: str
    name: str
    attrs: dict
    file: str
    line: int = 0
    findings: list = field(default_factory=list)

    @property
    def address(self) -> str:
        return f"{self.type}.{self.name}"


def _unquote(v):
    if isinstance(v, str) and len(v) >= 2 and v[0] == v[-1] == '"':
        return v[1:-1]
    return v


def normalize(obj):
    if isinstance(obj, dict):
        return {_unquote(k): normalize(v) for k, v in obj.items() if k != "__is_block__"}
    if isinstance(obj, list):
        return [normalize(v) for v in obj]
    return _unquote(obj)


def _line_of(text: str, rtype: str, name: str) -> int:
    m = re.search(rf'resource\s+"{re.escape(rtype)}"\s+"{re.escape(name)}"', text)
    return text.count("\n", 0, m.start()) + 1 if m else 0


def load_file(path: Path) -> list[Resource]:
    text = path.read_text(encoding="utf-8")
    data = normalize(hcl2.loads(text))
    out = []
    for block in data.get("resource", []):
        for rtype, named in block.items():
            for name, attrs in named.items():
                out.append(Resource(rtype, name, attrs, str(path), _line_of(text, rtype, name)))
    return out


def load_path(path: str | Path) -> list[Resource]:
    """Load one .tf file, or every .tf file under a folder."""
    p = Path(path)
    files = sorted(p.rglob("*.tf")) if p.is_dir() else [p]
    if not files:
        raise FileNotFoundError(f"No .tf files found in {p}")
    return [r for f in files for r in load_file(f)]
