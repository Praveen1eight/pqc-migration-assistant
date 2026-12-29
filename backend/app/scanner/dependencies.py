"""
Static dependency analysis for Python manifest files.

Statically parses:
- requirements*.txt: handles line continuations, extras, version specifiers,
  environment markers, -r includes (strictly bounded within scanned root),
  ignoring comments, blank lines, and non-package options.
- pyproject.toml: uses Python's built-in tomllib for [project.dependencies],
  [project.optional-dependencies], and [tool.poetry.dependencies].
- setup.py: uses Python ast to extract install_requires and extras_require when
  they are plain literals. If dynamic/computed, records a ScanWarning instead of guessing.

Package names are normalized per PEP 503.
Identified crypto libraries produce deterministic FindingBase objects with Operation.DEPENDENCY.
Never imports or executes any scanned code.
"""
from __future__ import annotations

import ast
from pathlib import Path
import re
import tomllib
from typing import Any, Final

from app.models.finding import Confidence, FindingBase, Operation, RiskClass, SupportedLanguage
from app.scanner.base import ScanWarning

# Canonical list of crypto-relevant Python packages per specification
CRYPTO_PACKAGES: Final[dict[str, str]] = {
    "cryptography": "cryptography",
    "pycryptodome": "pycryptodome",
    "pycryptodomex": "pycryptodomex",
    "pyopenssl": "pyopenssl",
    "py-openssl": "pyopenssl",
    "paramiko": "paramiko",
    "pyjwt": "pyjwt",
    "py-jwt": "pyjwt",
    "rsa": "rsa",
    "ecdsa": "ecdsa",
    "pynacl": "pynacl",
    "py-nacl": "pynacl",
}

# Regex to extract package name and extras from a requirement specifier
_SPEC_REGEX: Final[re.Pattern[str]] = re.compile(
    r"^\s*([a-zA-Z0-9_.\-]+)(?:\[[^\]]*\])?(?:\s*(?:===|==|~=|>=|<=|!=|<|>|@).*)?$"
)


def normalize_pep503(name: str) -> str:
    """Normalize a Python package name per PEP 503 (lowercase, runs of [-_.] converted to -)."""
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def match_crypto_package(raw_name: str) -> str | None:
    """
    Check if a raw package name corresponds to a known crypto package.
    Returns the canonical package name if matched, else None.
    """
    norm = normalize_pep503(raw_name)
    return CRYPTO_PACKAGES.get(norm)


def extract_package_from_specifier(line: str) -> tuple[str, str] | None:
    """
    Statically extract raw package name and canonical name from a requirement specifier.
    Handles extras, version specifiers, environment markers, and inline comments.
    """
    clean_line = line.strip()
    if not clean_line or clean_line.startswith("#"):
        return None

    # Check for VCS / URL lines with #egg=package_name
    egg_match = re.search(r"#egg=([a-zA-Z0-9_.\-]+)", clean_line)
    if egg_match:
        egg_pkg = egg_match.group(1).strip()
        canonical = match_crypto_package(egg_pkg)
        if canonical:
            return egg_pkg, canonical
        return None

    # Strip inline comment (a '#' preceded by whitespace)
    if " #" in clean_line or "\t#" in clean_line:
        clean_line = re.split(r"\s+#", clean_line, maxsplit=1)[0].strip()

    # Strip environment markers (; python_version...)
    if ";" in clean_line:
        clean_line = clean_line.split(";", 1)[0].strip()

    # Skip options, flags, and VCS/URL lines without explicit package names
    if clean_line.startswith(("-", "--")) or "://" in clean_line:
        return None

    # Match specifier
    match = _SPEC_REGEX.match(clean_line)
    if not match:
        return None

    raw_pkg = match.group(1).strip()
    canonical = match_crypto_package(raw_pkg)
    if canonical:
        return raw_pkg, canonical
    return None


def classify_manifest_role(file_path: str | Path) -> str:
    """
    Classify a dependency manifest path into 'runtime', 'dev', 'build', or 'pinned/lock'
    using file name and folder heuristics:
    - pinned/lock: *.lock, constraints*
    - dev: requirements-dev*, *dev*, *test*
    - build: build-requirements*, *build* in name, install/ folder
    - runtime: default
    """
    path_obj = Path(str(file_path).replace("\\", "/"))
    parts_lower = [p.lower() for p in path_obj.parts]
    filename = path_obj.name.lower()
    dirs = parts_lower[:-1]

    if filename.endswith(".lock") or filename.startswith("constraints"):
        return "pinned/lock"
    if (
        filename.startswith("requirements-dev")
        or "dev" in filename
        or "test" in filename
        or any("dev" in d or "test" in d for d in dirs)
    ):
        return "dev"
    if (
        filename.startswith("build-requirements")
        or "build" in filename
        or "install" in dirs
    ):
        return "build"
    return "runtime"


def _format_finding(
    file_path: str,
    line_number: int,
    canonical_pkg: str,
    evidence: str,
    manifest_role: str = "runtime",
) -> FindingBase:
    return FindingBase(
        file_path=file_path,
        line_number=line_number,
        language=SupportedLanguage.PYTHON,
        algorithm=canonical_pkg,
        api_or_library=canonical_pkg,
        operation=Operation.DEPENDENCY,
        risk_class=RiskClass.UNKNOWN,
        explanation=(
            f"Declares {canonical_pkg} in a {manifest_role} manifest, a cryptographic library. "
            "Presence does not show which algorithms are used; check the code findings."
        ),
        evidence=evidence,
        remediation="Review project source code to determine specific cryptographic algorithms and operations in use.",
        confidence=Confidence.POTENTIAL,
        parameters={"package": canonical_pkg, "manifest_role": manifest_role},
    )


class DependencyAnalyzer:
    """Statically analyzes Python dependency manifests for cryptographic libraries."""

    def __init__(
        self,
        project_path: Path | str,
        relative_to: Path | str | None = None,
    ) -> None:
        self.project_path = Path(project_path)
        self.root = self.project_path if self.project_path.is_dir() else self.project_path.parent
        self.relative_to = Path(relative_to) if relative_to else self.root
        self.findings: list[FindingBase] = []
        self.warnings: list[ScanWarning] = []
        self._visited_manifests: set[Path] = set()

    def analyze(self) -> list[FindingBase]:
        """Run static analysis on discovered manifests."""
        if self.project_path.is_file():
            self._analyze_file(self.project_path)
            return self.findings

        # If project_path is a directory, discover manifests
        manifest_files: list[Path] = []

        # 1. requirements*.txt, *requirement*.txt, constraints*.txt, and *.lock (excluding cache/build dirs)
        for pattern in (
            "*requirement*.txt",
            "requirements*.txt",
            "constraints*.txt",
            "*.lock",
        ):
            for p in self.root.glob(pattern):
                if p.is_file() and not self._is_ignored(p) and p not in manifest_files:
                    manifest_files.append(p)
            for p in self.root.rglob(pattern):
                if p.is_file() and not self._is_ignored(p) and p not in manifest_files:
                    manifest_files.append(p)

        # 2. pyproject.toml
        pyproject = self.root / "pyproject.toml"
        if pyproject.is_file() and not self._is_ignored(pyproject) and pyproject not in manifest_files:
            manifest_files.append(pyproject)

        # 3. setup.py
        setup_py = self.root / "setup.py"
        if setup_py.is_file() and not self._is_ignored(setup_py) and setup_py not in manifest_files:
            manifest_files.append(setup_py)

        for manifest in manifest_files:
            self._analyze_file(manifest)

        return self.findings

    def _is_ignored(self, path: Path) -> bool:
        ignored_parts = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}
        return any(part in ignored_parts for part in path.parts)

    def _get_display_path(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.relative_to.resolve()).as_posix()
        except ValueError:
            return path.name

    def _analyze_file(self, file_path: Path) -> None:
        real_path = file_path.resolve()
        if real_path in self._visited_manifests:
            return
        self._visited_manifests.add(real_path)

        filename = file_path.name.lower()
        if (
            ("requirement" in filename or filename.startswith("constraints"))
            and filename.endswith(".txt")
        ) or filename.endswith(".lock"):
            self._parse_requirements(file_path)
        elif filename == "pyproject.toml":
            self._parse_pyproject(file_path)
        elif filename == "setup.py":
            self._parse_setup_py(file_path)

    def _parse_requirements(self, file_path: Path) -> None:
        display_path = self._get_display_path(file_path)
        try:
            content = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            self.warnings.append(
                ScanWarning(
                    file_path=display_path,
                    line_number=None,
                    message=f"Failed to read requirements file: {e}",
                )
            )
            return

        lines = content.splitlines()
        i = 0
        total_lines = len(lines)

        while i < total_lines:
            line_no = i + 1
            raw_line = lines[i]
            stripped = raw_line.strip()

            if not stripped or stripped.startswith("#"):
                i += 1
                continue

            # Handle line continuation
            logical_line = stripped
            evidence_line = raw_line.rstrip()
            while logical_line.endswith("\\") and i + 1 < total_lines:
                i += 1
                logical_line = logical_line[:-1].strip() + " " + lines[i].strip()

            # Handle -r / --requirement includes
            if (
                logical_line.startswith(("-r ", "-r="))
                or logical_line.startswith(("--requirement ", "--requirement="))
            ):
                parts = re.split(r"[\s=]+", logical_line, maxsplit=1)
                if len(parts) > 1:
                    include_target = parts[1].strip()
                    try:
                        resolved_inc = (file_path.parent / include_target).resolve()
                        # Strictly verify target is inside scanned root
                        if resolved_inc.is_relative_to(self.root.resolve()):
                            if resolved_inc.is_file():
                                self._analyze_file(resolved_inc)
                        # If outside scanned root, safely ignore
                    except (ValueError, OSError):
                        pass
                i += 1
                continue

            # Extract package
            match_res = extract_package_from_specifier(logical_line)
            if match_res:
                raw_pkg, canonical_pkg = match_res
                finding = _format_finding(
                    file_path=display_path,
                    line_number=line_no,
                    canonical_pkg=canonical_pkg,
                    evidence=evidence_line.strip(),
                    manifest_role=classify_manifest_role(display_path),
                )
                self.findings.append(finding)

            i += 1

    def _parse_pyproject(self, file_path: Path) -> None:
        display_path = self._get_display_path(file_path)
        try:
            content = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            self.warnings.append(
                ScanWarning(
                    file_path=display_path,
                    line_number=None,
                    message=f"Failed to read pyproject.toml: {e}",
                )
            )
            return

        try:
            data = tomllib.loads(content)
        except Exception as e:
            self.warnings.append(
                ScanWarning(
                    file_path=display_path,
                    line_number=None,
                    message=f"Failed to parse pyproject.toml syntax: {e}",
                )
            )
            return

        lines = content.splitlines()

        # Collect specifier entries to look up in the file
        # 1. project.dependencies: list[str]
        project_deps = data.get("project", {}).get("dependencies", [])
        if isinstance(project_deps, list):
            for dep in project_deps:
                if isinstance(dep, str):
                    self._match_and_record_pyproject_dep(dep, lines, display_path)

        # 2. project.optional-dependencies: dict[str, list[str]]
        optional_deps = data.get("project", {}).get("optional-dependencies", {})
        if isinstance(optional_deps, dict):
            for group, deps in optional_deps.items():
                if isinstance(deps, list):
                    for dep in deps:
                        if isinstance(dep, str):
                            self._match_and_record_pyproject_dep(dep, lines, display_path)

        # 3. tool.poetry.dependencies: dict[str, Any]
        poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(poetry_deps, dict):
            for pkg_name, spec in poetry_deps.items():
                if isinstance(pkg_name, str) and pkg_name.lower() != "python":
                    self._match_and_record_poetry_dep(pkg_name, lines, display_path)

        # 4. tool.poetry.group.<group>.dependencies: dict[str, Any]
        poetry_groups = data.get("tool", {}).get("poetry", {}).get("group", {})
        if isinstance(poetry_groups, dict):
            for group_name, group_data in poetry_groups.items():
                if isinstance(group_data, dict):
                    grp_deps = group_data.get("dependencies", {})
                    if isinstance(grp_deps, dict):
                        for pkg_name, spec in grp_deps.items():
                            if isinstance(pkg_name, str) and pkg_name.lower() != "python":
                                self._match_and_record_poetry_dep(pkg_name, lines, display_path)

    def _match_and_record_pyproject_dep(self, dep_spec: str, lines: list[str], display_path: str) -> None:
        match_res = extract_package_from_specifier(dep_spec)
        if not match_res:
            return
        raw_pkg, canonical_pkg = match_res

        # Locate exact line in pyproject.toml lines
        line_no, evidence = self._find_line_in_toml(lines, dep_spec, raw_pkg)
        finding = _format_finding(
            file_path=display_path,
            line_number=line_no,
            canonical_pkg=canonical_pkg,
            evidence=evidence,
            manifest_role=classify_manifest_role(display_path),
        )
        self.findings.append(finding)

    def _match_and_record_poetry_dep(self, pkg_name: str, lines: list[str], display_path: str) -> None:
        canonical_pkg = match_crypto_package(pkg_name)
        if not canonical_pkg:
            return

        # Locate exact line where `pkg_name = ...` appears in toml
        line_no, evidence = self._find_poetry_key_line(lines, pkg_name)
        finding = _format_finding(
            file_path=display_path,
            line_number=line_no,
            canonical_pkg=canonical_pkg,
            evidence=evidence,
            manifest_role=classify_manifest_role(display_path),
        )
        self.findings.append(finding)

    def _find_line_in_toml(self, lines: list[str], spec: str, raw_pkg: str) -> tuple[int, str]:
        # Search for line containing the spec string literal or package name (excluding comments)
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if spec in line:
                return idx, stripped

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            # Regex match package identifier as a quoted string
            if re.search(rf'["\']{re.escape(raw_pkg)}[^\'"]*["\']', line, re.IGNORECASE):
                return idx, stripped

        return 1, spec

    def _find_poetry_key_line(self, lines: list[str], pkg_name: str) -> tuple[int, str]:
        pattern = re.compile(rf'^\s*["\']?{re.escape(pkg_name)}["\']?\s*=', re.IGNORECASE)
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if pattern.search(line):
                return idx, stripped
        return 1, pkg_name

    def _parse_setup_py(self, file_path: Path) -> None:
        display_path = self._get_display_path(file_path)
        try:
            content = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            self.warnings.append(
                ScanWarning(
                    file_path=display_path,
                    line_number=None,
                    message=f"Failed to read setup.py: {e}",
                )
            )
            return

        try:
            tree = ast.parse(content, filename=str(file_path))
        except SyntaxError as e:
            self.warnings.append(
                ScanWarning(
                    file_path=display_path,
                    line_number=e.lineno,
                    message=f"Syntax error in setup.py: {e}",
                )
            )
            return

        lines = content.splitlines()

        # Track top-level variable definitions (e.g. REQUIREMENTS = ["..."])
        top_level_vars: dict[str, ast.AST] = {}
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        top_level_vars[target.id] = stmt.value

        # Search for setup() calls
        class SetupCallVisitor(ast.NodeVisitor):
            def __init__(self, outer: DependencyAnalyzer) -> None:
                self.outer = outer
                self.found_setup_call = False

            def visit_Call(self, node: ast.Call) -> None:
                func_name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if func_name == "setup":
                    self.found_setup_call = True
                    for kw in node.keywords:
                        if kw.arg == "install_requires":
                            self._handle_requirements_arg(kw.value, kw.lineno, "install_requires")
                        elif kw.arg == "extras_require":
                            self._handle_extras_arg(kw.value, kw.lineno)

                self.generic_visit(node)

            def _handle_requirements_arg(self, value_node: ast.AST, kw_line: int, arg_name: str) -> None:
                val = value_node
                if isinstance(val, ast.Name) and val.id in top_level_vars:
                    val = top_level_vars[val.id]

                if isinstance(val, (ast.List, ast.Tuple)):
                    for elt in val.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            match_res = extract_package_from_specifier(elt.value)
                            if match_res:
                                raw_pkg, canonical_pkg = match_res
                                line_no = elt.lineno
                                evidence = lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else elt.value
                                finding = _format_finding(
                                    file_path=display_path,
                                    line_number=line_no,
                                    canonical_pkg=canonical_pkg,
                                    evidence=evidence,
                                    manifest_role=classify_manifest_role(display_path),
                                )
                                self.outer.findings.append(finding)
                        else:
                            self.outer.warnings.append(
                                ScanWarning(
                                    file_path=display_path,
                                    line_number=getattr(elt, "lineno", kw_line),
                                    message=f"setup.py {arg_name} contains computed elements and cannot be statically analyzed.",
                                )
                            )
                else:
                    self.outer.warnings.append(
                        ScanWarning(
                            file_path=display_path,
                            line_number=kw_line,
                            message=f"setup.py {arg_name} is computed dynamically and cannot be statically analyzed.",
                        )
                    )

            def _handle_extras_arg(self, value_node: ast.AST, kw_line: int) -> None:
                val = value_node
                if isinstance(val, ast.Name) and val.id in top_level_vars:
                    val = top_level_vars[val.id]

                if isinstance(val, ast.Dict):
                    for dict_val in val.values:
                        self._handle_requirements_arg(dict_val, kw_line, "extras_require")
                else:
                    self.outer.warnings.append(
                        ScanWarning(
                            file_path=display_path,
                            line_number=kw_line,
                            message="setup.py extras_require is computed dynamically and cannot be statically analyzed.",
                        )
                    )

        visitor = SetupCallVisitor(self)
        visitor.visit(tree)


def analyze_python_dependencies(
    project_path: Path | str,
    relative_to: Path | str | None = None,
) -> tuple[list[FindingBase], list[ScanWarning]]:
    """
    Public entrypoint for Python dependency analysis.
    Returns findings and scan warnings.
    """
    analyzer = DependencyAnalyzer(project_path=project_path, relative_to=relative_to)
    findings = analyzer.analyze()
    return findings, analyzer.warnings
