from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

IGNORED_DIRS = frozenset({
    "__pycache__",
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
})
SCANNED_EXTENSIONS = frozenset({".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"})
_JS_ENV_RE = re.compile(
    r"""(?:process\.env|import\.meta\.env)(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\])"""
)


@dataclass(frozen=True)
class EnvUsage:
    name: str
    file: str
    line: int

    def to_dict(self) -> dict[str, str | int]:
        return {"name": self.name, "file": self.file, "line": self.line}


def _is_within_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root)
        return True
    except ValueError:
        return False


class _PyEnvVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.usages: list[EnvUsage] = []

    @staticmethod
    def _is_environ_ref(node: ast.expr) -> bool:
        if isinstance(node, ast.Attribute) and node.attr == "environ":
            return isinstance(node.value, ast.Name) and node.value.id == "os"
        if isinstance(node, ast.Name) and node.id == "environ":
            return True
        return False

    @staticmethod
    def _is_getenv_call(func: ast.expr) -> bool:
        if isinstance(func, ast.Attribute) and func.attr == "getenv":
            return isinstance(func.value, ast.Name) and func.value.id == "os"
        if isinstance(func, ast.Name) and func.id == "getenv":
            return True
        return False

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self._is_environ_ref(node.value):
            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                self.usages.append(EnvUsage(name=node.slice.value, file=self.rel_path, line=node.lineno))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        matched = False
        if self._is_getenv_call(node.func):
            matched = True
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "pop"):
            if self._is_environ_ref(node.func.value):
                matched = True

        if matched and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                self.usages.append(EnvUsage(name=first.value, file=self.rel_path, line=node.lineno))

        self.generic_visit(node)


def _scan_python(path: Path, rel_path: str) -> list[EnvUsage]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    visitor = _PyEnvVisitor(rel_path)
    visitor.visit(tree)
    return visitor.usages


def _scan_js(path: Path, rel_path: str) -> list[EnvUsage]:
    usages: list[EnvUsage] = []
    text = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in _JS_ENV_RE.finditer(line):
            name = match.group(1) or match.group(2)
            if name:
                usages.append(EnvUsage(name=name, file=rel_path, line=lineno))
    return usages


def scan_directory(root: Path) -> list[EnvUsage]:
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise FileNotFoundError(f"Directory not found: {root}")

    usages: list[EnvUsage] = []
    for path in sorted(resolved_root.rglob("*")):
        if not path.is_file() or path.suffix not in SCANNED_EXTENSIONS:
            continue
        if not _is_within_root(path, resolved_root):
            continue
        rel = path.relative_to(resolved_root)
        if any(part in IGNORED_DIRS for part in rel.parts[:-1]):
            continue
        rel_str = rel.as_posix()
        if path.suffix == ".py":
            usages.extend(_scan_python(path, rel_str))
        else:
            usages.extend(_scan_js(path, rel_str))

    return usages


def find_undeclared_vars(usages: list[EnvUsage], declared_keys: set[str]) -> list[EnvUsage]:
    return [u for u in usages if u.name not in declared_keys]
