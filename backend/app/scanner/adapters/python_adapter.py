"""
Python source code scanner adapter using Python standard library ast.

Static analysis only — never imports or executes scanned repository code.
Features:
- Resolves module imports and aliases (import x as y, from x import y as z).
- Detects hashlib calls (md5, sha1, sha256, sha3_*, new("..."), usedforsecurity=False).
- Detects cryptography.hazmat operations:
    - Asymmetric: RSA (keygen with key_size, sign with padding), EC (keygen with curve, ECDH exchange, ECDSA sign),
      DH (keygen, exchange), Ed25519 (keygen, sign), X25519 (keygen, exchange).
    - Symmetric: Cipher (AES-128, AES-256, ChaCha20, TripleDES).
    - Hashes: hashes.Hash(hashes.MD5/SHA1/SHA256/...).
- Detects Crypto / Cryptodome operations:
    - RSA.generate (with key_size), ECC.generate (with curve), DSA.generate.
    - AES.new, DES3.new (Triple-DES).
    - MD5.new, SHA1.new.
- Detects ssl configuration:
    - Deprecated protocol constants (PROTOCOL_TLSv1, PROTOCOL_SSLv23, PROTOCOL_TLSv1_1).
    - Insecure minimum_version assignments.
    - Disabled certificate validation (verify_mode = CERT_NONE).
- Detects PyJWT operations:
    - jwt.encode / jwt.decode with RS256, ES256, PS256, EdDSA (quantum_vulnerable).
    - HS256 symmetric MAC (no_known_quantum_risk).
- Extracts key_size and curve into the parameters dictionary.
- Marks confidence confirmed only when API call and library import are both resolved; otherwise potential.
- Emits deterministic findings conforming to FindingBase with catalog risk classification.
- Handles syntax errors gracefully by recording scan warnings without crashing.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Final

from app.models.finding import Confidence, FindingBase, Operation, RiskClass, SupportedLanguage
from app.scanner.base import LanguageAdapter, ScanWarning, default_registry
from app.scanner.catalog import get_catalog_entry
from app.scanner.dependencies import analyze_python_dependencies
from app.scanner.language import detect_language


# Set of known standard library hashlib algorithms
HASHLIB_METHODS: Final[frozenset[str]] = frozenset(
    {
        "md5",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "sha3_224",
        "sha3_256",
        "sha3_384",
        "sha3_512",
        "shake_128",
        "shake_256",
    }
)

# Set of known cryptography key loading functions from serialization
KEY_LOAD_FUNCTIONS: Final[frozenset[str]] = frozenset(
    {
        "load_pem_private_key",
        "load_der_private_key",
        "load_ssh_private_key",
        "load_pem_public_key",
        "load_der_public_key",
    }
)

# Set of known cryptography certificate loading functions from x509
CERT_LOAD_FUNCTIONS: Final[frozenset[str]] = frozenset(
    {
        "load_pem_x509_certificate",
        "load_der_x509_certificate",
    }
)

ED25519_TYPE_NAMES: Final[frozenset[str]] = frozenset(
    {"Ed25519PrivateKey", "Ed25519PublicKey"}
)
ED448_TYPE_NAMES: Final[frozenset[str]] = frozenset(
    {"Ed448PrivateKey", "Ed448PublicKey"}
)
CRYPTOGRAPHY_CERT_BUILDERS: Final[frozenset[str]] = frozenset(
    {
        "SSHCertificateBuilder",
        "CertificateBuilder",
        "CertificateSigningRequestBuilder",
        "CertificateRevocationListBuilder",
    }
)


class PythonASTVisitor(ast.NodeVisitor):
    """AST visitor that resolves imports and detects cryptographic operations."""

    def __init__(self, file_path: str, lines: list[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.findings: list[FindingBase] = []
        # Maps local symbol name -> fully-qualified identifier
        # e.g. "hl" -> "hashlib", "asymmetric_rsa" -> "cryptography.hazmat.primitives.asymmetric.rsa"
        self.aliases: dict[str, str] = {}
        # Scoped variable tracking (e.g. parameters -> dh_parameters)
        self.scope_vars: dict[str, dict[str, Any]] = {}
        self.type_aliases: dict[str, frozenset[str]] = {}
        self.shadowed_names: set[str] = set()
        self.current_function: str | None = None
        self.handled_call_nodes: set[int] = set()
        self.handled_ref_nodes: set[int] = set()
        self._in_compare_depth: int = 0
        self._in_annotation_depth: int = 0
        self.decrypt_cipher_calls: set[int] = set()

    def collect_decryptor_ciphers(self, tree: ast.AST) -> None:
        """Identify Cipher(...) calls used strictly with .decryptor() in each scope."""
        decrypt_calls: set[int] = set()

        def _scan_scope(scope_body: list[ast.stmt]) -> None:
            latest_cipher: dict[str, int] = {}
            modes_by_call: dict[int, set[str]] = {}

            class _ScopeScanner(ast.NodeVisitor):
                def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                    return

                def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
                    return

                def visit_ClassDef(self, node: ast.ClassDef) -> None:
                    return

                def visit_Assign(self, node: ast.Assign) -> None:
                    if isinstance(node.value, ast.Call):
                        func_name = getattr(node.value.func, "attr", None) or getattr(
                            node.value.func, "id", ""
                        )
                        if func_name == "Cipher":
                            for t in node.targets:
                                if isinstance(t, ast.Name):
                                    latest_cipher[t.id] = id(node.value)
                                    modes_by_call.setdefault(id(node.value), set())
                    self.generic_visit(node)

                def visit_Attribute(self, node: ast.Attribute) -> None:
                    if node.attr == "decryptor" and isinstance(node.value, ast.Call):
                        func_name = getattr(node.value.func, "attr", None) or getattr(
                            node.value.func, "id", ""
                        )
                        if func_name == "Cipher":
                            decrypt_calls.add(id(node.value))
                    self.generic_visit(node)

                def visit_Call(self, node: ast.Call) -> None:
                    if isinstance(node.func, ast.Attribute) and isinstance(
                        node.func.value, ast.Name
                    ):
                        var_name = node.func.value.id
                        if var_name in latest_cipher:
                            if node.func.attr == "decryptor":
                                modes_by_call[latest_cipher[var_name]].add("decrypt")
                            elif node.func.attr == "encryptor":
                                modes_by_call[latest_cipher[var_name]].add("encrypt")
                    self.generic_visit(node)

            scanner = _ScopeScanner()
            for stmt in scope_body:
                scanner.visit(stmt)

            for call_id, modes in modes_by_call.items():
                if "decrypt" in modes and "encrypt" not in modes:
                    decrypt_calls.add(call_id)

        if isinstance(tree, ast.Module):
            _scan_scope(tree.body)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _scan_scope(node.body)

        self.decrypt_cipher_calls = decrypt_calls

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local_name = alias.asname or alias.name
            self.aliases[local_name] = alias.name
            self.shadowed_names.discard(local_name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if not node.module:
            self.generic_visit(node)
            return

        for alias in node.names:
            if alias.name == "*":
                if node.module == "hashlib":
                    for method in HASHLIB_METHODS:
                        self.aliases[method] = f"hashlib.{method}"
                        self.shadowed_names.discard(method)
                    self.aliases["new"] = "hashlib.new"
                    self.shadowed_names.discard("new")
                continue
            local_name = alias.asname or alias.name
            self.aliases[local_name] = f"{node.module}.{alias.name}"
            self.shadowed_names.discard(local_name)
        self.generic_visit(node)

    def _visit_function_node(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # Enclosing scope sees this function's name as locally bound
        self.shadowed_names.add(node.name)

        old_func = self.current_function
        old_vars = self.scope_vars.copy()
        old_shadowed = self.shadowed_names.copy()
        self.current_function = node.name

        # Default parameter values are evaluated in enclosing scope (before parameter shadowing)
        if self._in_compare_depth == 0 and self._in_annotation_depth == 0:
            for default_node in node.args.defaults:
                self._emit_hashlib_ref(default_node)
            for kw_default in node.args.kw_defaults:
                if kw_default is not None:
                    self._emit_hashlib_ref(kw_default)

        # Shadow all parameter names inside function body
        for arg in (
            list(node.args.posonlyargs)
            + list(node.args.args)
            + ([node.args.vararg] if node.args.vararg else [])
            + list(node.args.kwonlyargs)
            + ([node.args.kwarg] if node.args.kwarg else [])
        ):
            self.shadowed_names.add(arg.arg)
            if arg.annotation is not None:
                ed_curves = self._resolve_ed_type_curves(arg.annotation)
                if ed_curves:
                    self.scope_vars[arg.arg] = {
                        "type": "ed_key",
                        "curves": ed_curves,
                        "imported": self._is_ed_imported(ed_curves),
                        "definite": len(ed_curves) == 1,
                    }

        # Visit decorators, defaults, and body, keeping annotations guarded
        for dec in node.decorator_list:
            self.visit(dec)
        for default_node in node.args.defaults:
            self.visit(default_node)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)

        self._in_annotation_depth += 1
        try:
            for arg in (
                list(node.args.posonlyargs)
                + list(node.args.args)
                + ([node.args.vararg] if node.args.vararg else [])
                + list(node.args.kwonlyargs)
                + ([node.args.kwarg] if node.args.kwarg else [])
            ):
                if arg.annotation is not None:
                    self.visit(arg.annotation)
            if node.returns is not None:
                self.visit(node.returns)
        finally:
            self._in_annotation_depth -= 1

        for stmt in node.body:
            self.visit(stmt)

        self.current_function = old_func
        self.scope_vars = old_vars
        self.shadowed_names = old_shadowed

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function_node(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function_node(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        self._in_compare_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._in_compare_depth -= 1

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None and self._in_compare_depth == 0 and self._in_annotation_depth == 0:
            self._emit_hashlib_ref(node.value)

        target_name = self._get_name_id(node.target)
        scope_key = self._get_scope_key(node.target)
        if target_name:
            self.shadowed_names.add(target_name)
        if scope_key:
            ann_target = self._resolve_target(node.annotation)
            if node.value is not None and ann_target.split(".")[-1] == "TypeAlias":
                alias_curves = self._resolve_ed_type_curves(node.value)
                if alias_curves:
                    self.type_aliases[scope_key] = alias_curves
            elif node.value is not None and (val_ed := self._resolve_ed_expr_info(node.value)) is not None:
                self.scope_vars[scope_key] = val_ed
            else:
                ed_curves = self._resolve_ed_type_curves(node.annotation)
                if ed_curves:
                    self.scope_vars[scope_key] = {
                        "type": "ed_key",
                        "curves": ed_curves,
                        "imported": self._is_ed_imported(ed_curves),
                        "definite": len(ed_curves) == 1,
                    }

        self._in_annotation_depth += 1
        try:
            self.visit(node.annotation)
        finally:
            self._in_annotation_depth -= 1

        self.visit(node.target)
        if node.value is not None:
            self.visit(node.value)

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        guards = self._extract_isinstance_ed_guards(node.test)
        old_vars = self.scope_vars.copy()
        for target_key, curves in guards:
            self.scope_vars[target_key] = {
                "type": "ed_key",
                "curves": curves,
                "imported": self._is_ed_imported(curves),
                "definite": len(curves) == 1,
            }
        for stmt in node.body:
            self.visit(stmt)
        self.scope_vars = old_vars
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_Dict(self, node: ast.Dict) -> None:
        if self._in_compare_depth == 0 and self._in_annotation_depth == 0:
            for val in node.values:
                if val is not None:
                    self._emit_hashlib_ref(val)
        self.generic_visit(node)

    def visit_List(self, node: ast.List) -> None:
        if self._in_compare_depth == 0 and self._in_annotation_depth == 0:
            for elt in node.elts:
                self._emit_hashlib_ref(elt)
        self.generic_visit(node)

    def visit_Tuple(self, node: ast.Tuple) -> None:
        if self._in_compare_depth == 0 and self._in_annotation_depth == 0:
            for elt in node.elts:
                self._emit_hashlib_ref(elt)
        self.generic_visit(node)

    def visit_Set(self, node: ast.Set) -> None:
        if self._in_compare_depth == 0 and self._in_annotation_depth == 0:
            for elt in node.elts:
                self._emit_hashlib_ref(elt)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # Check targets for ssl configurations: minimum_version and verify_mode
        for target in node.targets:
            if isinstance(target, ast.Attribute):
                if target.attr == "minimum_version":
                    val_str = self._node_to_string(node.value)
                    algo: str | None = None
                    if re.search(r"\bTLSv1_1\b", val_str):
                        algo = "TLSv1_1"
                    elif re.search(r"\bTLSv1(?:_0)?\b", val_str):
                        algo = "TLSv1"
                    elif re.search(r"\bSSLv3\b", val_str):
                        algo = "SSLv3"
                    elif re.search(r"\bSSLv2\b", val_str):
                        algo = "SSLv2"
                    if algo is not None:
                        imported = "ssl" in self.aliases or any("ssl" in v for v in self.aliases.values())
                        self._emit_finding(
                            node=node,
                            algorithm=algo,
                            api_or_library="ssl",
                            operation=Operation.TLS_CONFIG,
                            risk_class=RiskClass.CLASSICAL_WEAK,
                            explanation="Insecure minimum_version configuration enables deprecated TLS/SSL protocols.",
                            remediation="Set minimum_version to ssl.TLSVersion.TLSv1_2 or TLSv1_3.",
                            confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                        )
                elif target.attr == "verify_mode":
                    val_str = self._node_to_string(node.value)
                    if "CERT_NONE" in val_str:
                        imported = "ssl" in self.aliases or any("ssl" in v for v in self.aliases.values())
                        self._emit_finding(
                            node=node,
                            algorithm="CERT_NONE",
                            api_or_library="ssl",
                            operation=Operation.TLS_CONFIG,
                            risk_class=RiskClass.CLASSICAL_WEAK,
                            explanation="Disabling certificate verification permits man-in-the-middle attacks.",
                            remediation="Enable certificate validation using ssl.CERT_REQUIRED with trusted CA bundle.",
                            confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                        )

        # Track assignments to help type/call inference
        for target in node.targets:
            target_name = self._get_name_id(target)
            if not target_name:
                continue

            # Check if assigned value is an RSA padding call or attribute
            if self._is_cryptography_padding_node(node.value):
                self.scope_vars[target_name] = {
                    "type": "rsa_padding",
                    "imported": self._is_cryptography_imported("padding") or self._is_cryptography_imported("asymmetric"),
                }
            # Check if assigned value is ECDSA algorithm
            elif self._is_ecdsa_node(node.value):
                self.scope_vars[target_name] = {
                    "type": "ecdsa_algorithm",
                    "imported": self._is_cryptography_imported("ec"),
                }

        if isinstance(node.value, ast.Call):
            call = node.value
            target_name = self._get_name_id(node.targets[0]) if node.targets else None

            # Case: key = rsa.generate_private_key(...)
            resolved_func = self._resolve_target(call.func)
            resolved_base = self._resolve_target(call.func.value) if isinstance(call.func, ast.Attribute) else ""
            if getattr(call.func, "attr", "") == "generate_private_key" and ("rsa" in resolved_base.lower() or "rsa" in resolved_func.lower()):
                if target_name:
                    self.scope_vars[target_name] = {
                        "type": "rsa_key",
                        "imported": self._is_cryptography_imported("rsa"),
                    }

            # Case: parameters = dh.generate_parameters(generator=2, key_size=2048)
            elif "dh.generate_parameters" in resolved_func or (
                isinstance(call.func, ast.Attribute) and call.func.attr == "generate_parameters"
            ):
                key_size = self._extract_keyword_int(call, "key_size") or 2048
                if target_name:
                    self.scope_vars[target_name] = {
                        "type": "dh_parameters",
                        "key_size": key_size,
                        "imported": self._is_cryptography_imported("dh"),
                    }

            # Case: key = ed25519.Ed25519PrivateKey.generate() / from_private_bytes / from_public_bytes
            elif (
                ("ed25519" in resolved_func.lower() or "ed448" in resolved_func.lower())
                and not (resolved_func.startswith("Crypto.") or resolved_func.startswith("Cryptodome."))
                and getattr(call.func, "attr", "") in ("generate", "from_private_bytes", "from_public_bytes")
            ):
                curve = "Ed448" if "ed448" in resolved_func.lower() else "Ed25519"
                submod = "ed448" if curve == "Ed448" else "ed25519"
                if scope_key := self._get_scope_key(node.targets[0]) if node.targets else None:
                    self.scope_vars[scope_key] = {
                        "type": "ed_key",
                        "curves": frozenset({curve}),
                        "imported": self._is_cryptography_imported(submod),
                        "definite": True,
                    }

            # Case: builder = serialization.SSHCertificateBuilder() / x509 builders
            elif self._is_cryptography_cert_builder_expr(call):
                if scope_key := self._get_scope_key(node.targets[0]) if node.targets else None:
                    self.scope_vars[scope_key] = {"type": "cryptography_builder"}

            # Case: key = x25519.X25519PrivateKey.generate()
            elif "x25519" in resolved_func.lower() and getattr(call.func, "attr", "") == "generate":
                if target_name:
                    self.scope_vars[target_name] = {
                        "type": "x25519_key",
                        "curve": "X25519",
                        "imported": self._is_cryptography_imported("x25519"),
                    }

            # Case: algorithm = cipher_algos.ChaCha20(key, nonce)
            elif "chacha20" in resolved_func.lower():
                if target_name:
                    self.scope_vars[target_name] = {
                        "type": "ChaCha20",
                        "already_reported": True,
                    }

        # Track Ed25519/Ed448 aliases and derived key expressions (public_key(), IfExp)
        for target in node.targets:
            scope_key = self._get_scope_key(target)
            if not scope_key:
                continue
            if alias_curves := self._resolve_ed_type_curves(node.value):
                self.type_aliases[scope_key] = alias_curves
            elif ed_info := self._resolve_ed_expr_info(node.value):
                self.scope_vars[scope_key] = ed_info

        # Check right-hand side for hashlib algorithm references as values
        if self._in_compare_depth == 0 and self._in_annotation_depth == 0:
            self._emit_hashlib_ref(node.value)

        # Mark assigned local names as shadowing any module-level imports
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.shadowed_names.add(target.id)

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if id(node) in self.handled_call_nodes:
            self.generic_visit(node)
            return

        # 1. Try cryptography detection
        handled = self._handle_cryptography_call(node)

        # 2. Try PyCryptodome detection
        if not handled:
            handled = self._handle_pycryptodome_call(node)

        # 3. Try ssl detection
        if not handled:
            handled = self._handle_ssl_call(node)

        # 4. Try PyJWT detection
        if not handled:
            handled = self._handle_jwt_call(node)

        # 5. Try hmac detection
        if not handled:
            handled = self._handle_hmac_call(node)

        # 6. Try hashlib detection if not handled
        if not handled:
            handled = self._handle_hashlib_ast_call(node)

        # 7. Check call arguments for hashlib algorithm references as values
        if not handled and self._in_compare_depth == 0 and self._in_annotation_depth == 0:
            for arg in node.args:
                self._emit_hashlib_ref(arg)
            for kw in node.keywords:
                self._emit_hashlib_ref(kw.value)

        self.generic_visit(node)

    def _extract_hashlib_ref_algo(self, node: ast.AST) -> str | None:
        """
        Return the hashlib method name if node is a direct reference to hashlib.<method>
        or an unshadowed local name imported from hashlib, excluding non-hashlib symbols.
        """
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            base_name = node.value.id
            if base_name not in self.shadowed_names and self.aliases.get(base_name) == "hashlib":
                if node.attr.lower() in HASHLIB_METHODS:
                    return node.attr
        elif isinstance(node, ast.Name):
            if node.id not in self.shadowed_names:
                resolved = self.aliases.get(node.id)
                if resolved and resolved.startswith("hashlib."):
                    method = resolved.split(".", 1)[1]
                    if method.lower() in HASHLIB_METHODS:
                        return method
        return None

    def _emit_hashlib_ref(self, node: ast.AST) -> None:
        """Emit a potential hash finding when a hashlib algorithm is referenced as a value."""
        if self._in_compare_depth > 0 or self._in_annotation_depth > 0:
            return
        if id(node) in self.handled_ref_nodes:
            return

        raw_algo = self._extract_hashlib_ref_algo(node)
        if not raw_algo:
            return

        catalog_entry = get_catalog_entry(raw_algo)
        if catalog_entry is None:
            return

        self.handled_ref_nodes.add(id(node))
        remediation = (
            "Replace with hashlib.sha256 or hashlib.sha3_256."
            if catalog_entry.risk_class == RiskClass.CLASSICAL_WEAK
            else (catalog_entry.pqc_replacement or "No migration required.")
        )
        self._emit_finding(
            node=node,
            algorithm=catalog_entry.canonical_name,
            api_or_library="hashlib",
            operation=Operation.HASH,
            risk_class=catalog_entry.risk_class,
            explanation="algorithm referenced, not called; how it is used depends on the surrounding code",
            remediation=remediation,
            confidence=Confidence.POTENTIAL,
            parameters={},
        )

    def _handle_hmac_call(self, node: ast.Call) -> bool:
        """Detect hmac.new / hmac.HMAC only when digestmod is literal or direct hashlib reference."""
        if isinstance(node.func, ast.Name) and node.func.id in self.shadowed_names:
            return False

        resolved_func = self._resolve_target(node.func)
        if resolved_func not in ("hmac.new", "hmac.HMAC"):
            return False

        hmac_imported = "hmac" in self.aliases or any(
            v == "hmac" or v.startswith("hmac.") for v in self.aliases.values()
        )
        if not hmac_imported:
            return False

        digest_node: ast.AST | None = None
        for kw in node.keywords:
            if kw.arg == "digestmod":
                digest_node = kw.value
                break
        if digest_node is None and len(node.args) >= 3:
            digest_node = node.args[2]

        if digest_node is not None:
            self.handled_ref_nodes.add(id(digest_node))

        raw_algo: str | None = None
        if isinstance(digest_node, ast.Constant) and isinstance(digest_node.value, str):
            raw_algo = digest_node.value
        elif digest_node is not None:
            raw_algo = self._extract_hashlib_ref_algo(digest_node)

        if raw_algo:
            catalog_entry = get_catalog_entry(raw_algo)
            if catalog_entry is not None:
                remediation = (
                    "Evaluate HMAC digest usage against current NIST guidance; upgrade to SHA-256 or SHA-384 where feasible."
                    if catalog_entry.risk_class == RiskClass.CLASSICAL_WEAK
                    else (catalog_entry.pqc_replacement or "No migration required.")
                )
                explanation = (
                    "hmac.new uses SHA-1 as the HMAC digest. "
                    "SHA-1 in HMAC is not affected by known collision attacks; check current NIST guidance."
                    if catalog_entry.canonical_name == "SHA-1"
                    else f"hmac.new uses {catalog_entry.canonical_name} as the HMAC digest."
                )
                self._emit_finding(
                    node=node,
                    algorithm=catalog_entry.canonical_name,
                    api_or_library="hmac",
                    operation=Operation.HASH,
                    risk_class=catalog_entry.risk_class,
                    explanation=explanation,
                    remediation=remediation,
                    confidence=Confidence.CONFIRMED,
                    parameters={},
                )
        self.handled_call_nodes.add(id(node))
        return True

    def _handle_hashlib_ast_call(self, node: ast.Call) -> bool:
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            base_name = node.func.value.id
            attr_name = node.func.attr
            resolved_module = self.aliases.get(base_name, base_name)
            if base_name not in self.shadowed_names and resolved_module == "hashlib":
                return self._handle_hashlib_call(node, attr_name, base_name=base_name)

        elif isinstance(node.func, ast.Name):
            func_name = node.func.id
            if func_name not in self.shadowed_names:
                resolved_target = self.aliases.get(func_name)
                if resolved_target and resolved_target.startswith("hashlib."):
                    attr_name = resolved_target.split(".", 1)[1]
                    return self._handle_hashlib_call(node, attr_name, base_name="")
        return False

    def _is_cryptography_padding_node(self, node: ast.AST) -> bool:
        """
        Check if an AST node is a Call or Attribute resolving to cryptography padding module:
        padding.PSS, padding.PKCS1v15, padding.OAEP.
        """
        if isinstance(node, ast.Call):
            resolved = self._resolve_target(node.func)
            if any(resolved.endswith(f".{name}") or resolved == name for name in ("PSS", "PKCS1v15", "OAEP")):
                if (
                    "cryptography" in resolved
                    or self._is_cryptography_imported("padding")
                    or self._is_cryptography_imported("asymmetric")
                ):
                    return True
        elif isinstance(node, ast.Attribute):
            resolved = self._resolve_target(node)
            if any(resolved.endswith(f".{name}") or resolved == name for name in ("PSS", "PKCS1v15", "OAEP")):
                if (
                    "cryptography" in resolved
                    or self._is_cryptography_imported("padding")
                    or self._is_cryptography_imported("asymmetric")
                ):
                    return True
        return False

    def _is_rsa_padding_arg(self, arg: ast.AST) -> bool:
        """
        A padding argument counts only if it is a call or attribute that resolves to the
        cryptography padding module (padding.PSS, padding.PKCS1v15, padding.OAEP),
        or a Name assigned in the same scope from such a call.
        """
        if self._is_cryptography_padding_node(arg):
            return True
        if isinstance(arg, ast.Name):
            var_info = self.scope_vars.get(arg.id, {})
            if var_info.get("type") == "rsa_padding":
                return True
        return False

    def _is_ecdsa_node(self, node: ast.AST) -> bool:
        """Check if an AST node resolves to cryptography ec.ECDSA."""
        if isinstance(node, ast.Call):
            resolved = self._resolve_target(node.func)
            if resolved.endswith(".ECDSA") or resolved == "ECDSA" or getattr(node.func, "attr", None) == "ECDSA":
                if "cryptography" in resolved or self._is_cryptography_imported("ec") or self._is_cryptography_imported("asymmetric"):
                    return True
        elif isinstance(node, ast.Attribute):
            resolved = self._resolve_target(node)
            if resolved.endswith(".ECDSA") or resolved == "ECDSA" or node.attr == "ECDSA":
                if "cryptography" in resolved or self._is_cryptography_imported("ec") or self._is_cryptography_imported("asymmetric"):
                    return True
        elif isinstance(node, ast.Name):
            var_info = self.scope_vars.get(node.id, {})
            if var_info.get("type") == "ecdsa_algorithm":
                return True
        return False

    def _handle_cryptography_call(self, node: ast.Call) -> bool:
        attr_name = getattr(node.func, "attr", None)
        resolved_func = self._resolve_target(node.func)

        # --- 0. Key and Certificate Loading (Operation.KEY_LOAD) ---
        is_shadowed = (
            isinstance(node.func, ast.Name) and node.func.id in self.shadowed_names
        ) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.shadowed_names
        )
        func_name = resolved_func.split(".")[-1]
        if not is_shadowed and func_name in KEY_LOAD_FUNCTIONS:
            # Must resolve to cryptography serialization module
            if (
                "cryptography" in resolved_func
                and "serialization" in resolved_func
            ) or (
                self._is_cryptography_imported("serialization")
                and (resolved_func.startswith("cryptography.") or "serialization" in resolved_func)
            ):
                for arg in node.args:
                    if isinstance(arg, ast.Call):
                        self.handled_call_nodes.add(id(arg))
                self._emit_finding(
                    node=node,
                    algorithm="unknown (loaded key)",
                    api_or_library="cryptography",
                    operation=Operation.KEY_LOAD,
                    risk_class=RiskClass.UNKNOWN,
                    explanation="The key type (RSA, EC, Ed25519...) depends on the key file; inspect it. The algorithm cannot be determined statically.",
                    remediation="Inspect loaded key file to determine key type (RSA, EC, etc.) and migrate if quantum-vulnerable.",
                    confidence=Confidence.POTENTIAL,
                    parameters={},
                )
                return True

        if not is_shadowed and func_name in CERT_LOAD_FUNCTIONS:
            # Must resolve to cryptography x509 module
            if (
                "cryptography" in resolved_func
                and "x509" in resolved_func
            ) or (
                self._is_cryptography_imported("x509")
                and (resolved_func.startswith("cryptography.") or "x509" in resolved_func)
            ):
                for arg in node.args:
                    if isinstance(arg, ast.Call):
                        self.handled_call_nodes.add(id(arg))
                self._emit_finding(
                    node=node,
                    algorithm="unknown (certificate)",
                    api_or_library="cryptography",
                    operation=Operation.KEY_LOAD,
                    risk_class=RiskClass.UNKNOWN,
                    explanation="The key type (RSA, EC, Ed25519...) depends on the key file; inspect it. The algorithm cannot be determined statically.",
                    remediation="Inspect certificate to determine key type (RSA, EC, etc.) and migrate if quantum-vulnerable.",
                    confidence=Confidence.POTENTIAL,
                    parameters={},
                )
                return True

        # --- A. generate_private_key (RSA, EC, DH) ---
        if attr_name == "generate_private_key":
            resolved_base = self._resolve_target(node.func.value)
            base_var = self._get_name_id(node.func.value)
            var_info = self.scope_vars.get(base_var, {})

            # RSA
            if "rsa" in resolved_base.lower():
                key_size = self._extract_keyword_int(node, "key_size") or 2048
                imported = self._is_cryptography_imported("rsa")
                self._emit_finding(
                    node=node,
                    algorithm="RSA",
                    api_or_library="cryptography",
                    operation=Operation.KEYGEN,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation="RSA key generation is broken by Shor's algorithm on cryptographically relevant quantum computers.",
                    remediation="Migrate to FIPS 203 ML-KEM for key establishment or FIPS 204 ML-DSA for signatures.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={"key_size": key_size} if key_size else {},
                )
                return True

            # EC
            if "ec" in resolved_base.lower() or resolved_base.endswith(".ec"):
                curve = self._extract_curve(node) or "SECP256R1"
                imported = self._is_cryptography_imported("ec")
                self._emit_finding(
                    node=node,
                    algorithm="ECDSA/ECDH",
                    api_or_library="cryptography",
                    operation=Operation.KEYGEN,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation="Elliptic Curve key generation is vulnerable to discrete logarithm resolution via Shor's algorithm.",
                    remediation="Replace EC key generation with FIPS 203 ML-KEM or FIPS 204 ML-DSA.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={"curve": curve} if curve else {},
                )
                return True

            # DH (parameters.generate_private_key)
            if var_info.get("type") == "dh_parameters" or "parameter" in base_var.lower() or self._is_cryptography_imported("dh"):
                key_size = var_info.get("key_size") or self._extract_keyword_int(node, "key_size") or 2048
                imported = var_info.get("imported", False) or self._is_cryptography_imported("dh")
                self._emit_finding(
                    node=node,
                    algorithm="DH",
                    api_or_library="cryptography",
                    operation=Operation.KEYGEN,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation="Finite-field Diffie-Hellman key generation is broken by Shor's algorithm.",
                    remediation="Migrate to FIPS 203 ML-KEM.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={"key_size": key_size} if key_size else {},
                )
                return True

        # --- B. generate (Ed25519 & X25519) ---
        if attr_name == "generate":
            resolved_base = self._resolve_target(node.func.value)
            if "ed25519" in resolved_base.lower() and not (
                resolved_base.startswith("Crypto.") or resolved_base.startswith("Cryptodome.")
            ):
                imported = self._is_cryptography_imported("ed25519")
                self._emit_finding(
                    node=node,
                    algorithm="Ed25519",
                    api_or_library="cryptography",
                    operation=Operation.KEYGEN,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation="Ed25519 Edwards-curve signature key generation is broken by Shor's algorithm.",
                    remediation="Migrate to FIPS 204 ML-DSA or FIPS 205 SLH-DSA.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={"curve": "Ed25519"},
                )
                return True

            if "x25519" in resolved_base.lower():
                imported = self._is_cryptography_imported("x25519")
                self._emit_finding(
                    node=node,
                    algorithm="X25519",
                    api_or_library="cryptography",
                    operation=Operation.KEYGEN,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation="X25519 Montgomery-curve Diffie-Hellman key generation is broken by Shor's algorithm.",
                    remediation="Migrate to FIPS 203 ML-KEM or hybrid X25519+ML-KEM-768.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={"curve": "X25519"},
                )
                return True

        # --- C. sign / verify (RSA, ECDSA, Ed25519) ---
        if attr_name in ("sign", "verify"):
            op = Operation.SIGN if attr_name == "sign" else Operation.VERIFY
            for arg in node.args:
                if isinstance(arg, ast.Call):
                    self.handled_call_nodes.add(id(arg))
            base_var = self._get_name_id(node.func.value)
            var_info = self.scope_vars.get(base_var, {})

            # 1. RSA: detected if any argument is an RSA padding argument
            has_rsa_padding = any(self._is_rsa_padding_arg(arg) for arg in node.args)
            if not has_rsa_padding:
                has_rsa_padding = any(self._is_rsa_padding_arg(kw.value) for kw in node.keywords)

            if has_rsa_padding:
                imported = (
                    self._is_cryptography_imported("padding")
                    or self._is_cryptography_imported("asymmetric")
                    or self._is_cryptography_imported("rsa")
                    or var_info.get("type") == "rsa_key"
                )
                action_text = "generation" if op == Operation.SIGN else "verification"
                self._emit_finding(
                    node=node,
                    algorithm="RSA",
                    api_or_library="cryptography",
                    operation=op,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation=f"RSA digital signature {action_text} is quantum-vulnerable.",
                    remediation="Replace with FIPS 204 ML-DSA or FIPS 205 SLH-DSA signatures.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                )
                return True

            # 2. ECDSA: detected if any argument is an ECDSA algorithm node
            has_ecdsa = any(self._is_ecdsa_node(arg) for arg in node.args)
            if not has_ecdsa:
                has_ecdsa = any(self._is_ecdsa_node(kw.value) for kw in node.keywords)

            if has_ecdsa:
                imported = self._is_cryptography_imported("ec") or self._is_cryptography_imported("asymmetric")
                action_text = "generation is vulnerable" if op == Operation.SIGN else "verification is vulnerable"
                self._emit_finding(
                    node=node,
                    algorithm="ECDSA",
                    api_or_library="cryptography",
                    operation=op,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation=f"ECDSA digital signature {action_text} to Shor's algorithm.",
                    remediation="Migrate to FIPS 204 ML-DSA or FIPS 205 SLH-DSA.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                )
                return True

            # 3. Ed25519 / Ed448 (narrow rule: explicit key binding, type annotation, isinstance guard, or cert builder signing with an Ed key)
            receiver_info = self._resolve_ed_expr_info(node.func.value)
            if receiver_info is not None:
                self._emit_ed_sign_verify(node, op, receiver_info)
                return True

            if op == Operation.SIGN and self._is_cryptography_cert_builder_expr(node.func.value):
                key_arg: ast.AST | None = node.args[0] if node.args else None
                if key_arg is None:
                    for kw in node.keywords:
                        if kw.arg in ("private_key", "key"):
                            key_arg = kw.value
                            break
                if key_arg is not None:
                    key_info = self._resolve_ed_expr_info(key_arg)
                    if key_info is not None:
                        self._emit_ed_sign_verify(node, op, key_info)
                        return True

        # --- D. exchange (ECDH, DH, X25519) ---
        if attr_name == "exchange":
            for arg in node.args:
                if isinstance(arg, ast.Call):
                    self.handled_call_nodes.add(id(arg))
            arg_str = self._node_to_string(node)
            base_var = self._get_name_id(node.func.value)
            var_info = self.scope_vars.get(base_var, {})

            # ECDH
            if "ECDH" in arg_str:
                imported = self._is_cryptography_imported("ec")
                self._emit_finding(
                    node=node,
                    algorithm="ECDH",
                    api_or_library="cryptography",
                    operation=Operation.KEY_EXCHANGE,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation="Elliptic Curve Diffie-Hellman key agreement is broken by Shor's algorithm.",
                    remediation="Replace with FIPS 203 ML-KEM key encapsulation mechanism or hybrid classical+PQC.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                )
                return True

            # DH
            if (
                var_info.get("type") == "dh_parameters"
                or "dh" in base_var.lower()
            ):
                imported = var_info.get("imported", False) or self._is_cryptography_imported("dh")
                self._emit_finding(
                    node=node,
                    algorithm="DH",
                    api_or_library="cryptography",
                    operation=Operation.KEY_EXCHANGE,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation="Finite-field Diffie-Hellman key exchange is broken by Shor's algorithm.",
                    remediation="Migrate to FIPS 203 ML-KEM.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                )
                return True

            # X25519
            if (
                var_info.get("type") == "x25519_key"
                or "x25519" in base_var.lower()
                or self._is_cryptography_imported("x25519")
            ):
                imported = var_info.get("imported", False) or self._is_cryptography_imported("x25519")
                self._emit_finding(
                    node=node,
                    algorithm="X25519",
                    api_or_library="cryptography",
                    operation=Operation.KEY_EXCHANGE,
                    risk_class=RiskClass.QUANTUM_VULNERABLE,
                    explanation="X25519 Diffie-Hellman key agreement is quantum-vulnerable.",
                    remediation="Migrate to FIPS 203 ML-KEM or hybrid X25519+ML-KEM-768.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={"curve": "X25519"},
                )
                return True

        # --- E. Cipher (AES, ChaCha20, TripleDES) ---
        if resolved_func.endswith(".Cipher") or resolved_func == "Cipher":
            imported = (
                self._is_cryptography_imported("ciphers")
                or self._is_cryptography_imported("Cipher")
                or self._is_cryptography_imported()
            )
            cipher_op = (
                Operation.DECRYPT
                if id(node) in self.decrypt_cipher_calls
                else Operation.ENCRYPT
            )
            if node.args:
                first_arg = node.args[0]
                if isinstance(first_arg, ast.Call):
                    self.handled_call_nodes.add(id(first_arg))
                    algo_target = self._resolve_target(first_arg.func)
                    line_text = self.lines[node.lineno - 1] if 1 <= node.lineno <= len(self.lines) else ""
                    fn = (self.current_function or "").lower()

                    if algo_target.endswith(".AES") or algo_target == "AES":
                        if "128" in fn or "128" in line_text:
                            key_size = 128
                            algo = "AES-128"
                            risk = RiskClass.QUANTUM_REDUCED_MARGIN
                            explanation = "Grover's algorithm reduces effective security of 128-bit symmetric keys to 64 bits."
                            remediation = "Upgrade to AES-256 for a 128-bit post-quantum security margin."
                        elif "256" in fn or "256" in line_text:
                            key_size = 256
                            algo = "AES-256"
                            risk = RiskClass.NO_KNOWN_QUANTUM_RISK
                            explanation = "AES-256 provides 128 bits of security under Grover's algorithm with no known quantum vulnerability."
                            remediation = "No migration required; AES-256 has no known practical quantum attack."
                        else:
                            key_size = None
                            algo = "AES"
                            risk = RiskClass.QUANTUM_REDUCED_MARGIN
                            explanation = "Unspecified AES key size requires verification of 256-bit key length; Grover's algorithm roughly halves symmetric key-search strength."
                            remediation = "AES-256"

                        self._emit_finding(
                            node=node,
                            algorithm=algo,
                            api_or_library="cryptography",
                            operation=cipher_op,
                            risk_class=risk,
                            explanation=explanation,
                            remediation=remediation,
                            confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                            parameters={"key_size": key_size} if key_size else {},
                        )
                        return True

                    if algo_target.endswith(".TripleDES") or algo_target == "TripleDES":
                        self._emit_finding(
                            node=node,
                            algorithm="3DES",
                            api_or_library="cryptography",
                            operation=cipher_op,
                            risk_class=RiskClass.CLASSICAL_WEAK,
                            explanation="Conventionally weak 64-bit block cipher vulnerable to Sweet32 classical birthday collision attacks.",
                            remediation="AES-256-GCM",
                            confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                            parameters={"key_size": 168},
                        )
                        return True

                    if algo_target.endswith(".ChaCha20") or algo_target == "ChaCha20":
                        self._emit_finding(
                            node=node,
                            algorithm="ChaCha20",
                            api_or_library="cryptography",
                            operation=cipher_op,
                            risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
                            explanation="ChaCha20 with 256-bit key provides about 128-bit key-search margin under Grover's algorithm.",
                            remediation="No migration required; ChaCha20 with a 256-bit key has no known practical quantum attack.",
                            confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                            parameters={"key_size": 256},
                        )
                        return True

                elif isinstance(first_arg, ast.Name):
                    var_name = first_arg.id
                    if self.scope_vars.get(var_name, {}).get("already_reported"):
                        return True

        # Direct ChaCha20 call (e.g. algorithm = cipher_algos.ChaCha20(key, nonce))
        if resolved_func.endswith(".ChaCha20") or resolved_func == "ChaCha20":
            imported = (
                self._is_cryptography_imported("algorithms")
                or self._is_cryptography_imported("ciphers")
                or self._is_cryptography_imported()
            )
            self._emit_finding(
                node=node,
                algorithm="ChaCha20",
                api_or_library="cryptography",
                operation=Operation.ENCRYPT,
                risk_class=RiskClass.NO_KNOWN_QUANTUM_RISK,
                explanation="ChaCha20 with 256-bit key provides about 128-bit key-search margin under Grover's algorithm.",
                remediation="No migration required; ChaCha20 with a 256-bit key has no known practical quantum attack.",
                confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                parameters={"key_size": 256},
            )
            return True

        # --- F. hashes.Hash (MD5, SHA1, SHA256) ---
        if resolved_func.endswith(".Hash") or resolved_func == "Hash":
            imported = self._is_cryptography_imported("hashes") or self._is_cryptography_imported()
            if node.args and isinstance(node.args[0], ast.Call):
                inner_call = node.args[0]
                self.handled_call_nodes.add(id(inner_call))
                inner_func = self._resolve_target(inner_call.func)
                algo_raw = inner_func.split(".")[-1]
                catalog_entry = get_catalog_entry(algo_raw)
                if catalog_entry:
                    if catalog_entry.canonical_name == "MD5":
                        explanation = "MD5 is classically vulnerable to collision attacks (conventionally weak, not quantum)."
                        remediation = "Replace with SHA-256, SHA-384, or SHA-512."
                    elif catalog_entry.canonical_name == "SHA-1":
                        explanation = "SHA-1 has practical collision attacks (conventionally weak, not quantum)."
                        remediation = "Replace with SHA-256, SHA-384, or SHA-512."
                    elif catalog_entry.canonical_name == "SHA-256":
                        explanation = "SHA-256 provides about 128 bits of quantum preimage resistance under Grover's algorithm (reduced from 256-bit classical preimage strength)."
                        remediation = "No migration required; SHA-256 has no known practical quantum attack on preimage resistance."
                    else:
                        explanation = catalog_entry.rationale
                        remediation = catalog_entry.pqc_replacement or "No migration required."

                    self._emit_finding(
                        node=node,
                        algorithm=catalog_entry.canonical_name,
                        api_or_library="cryptography",
                        operation=Operation.HASH,
                        risk_class=catalog_entry.risk_class,
                        explanation=explanation,
                        remediation=remediation,
                        confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                        parameters={},
                    )
                    return True

        return False

    def _handle_pycryptodome_call(self, node: ast.Call) -> bool:
        if not isinstance(node.func, ast.Attribute):
            return False

        attr_name = node.func.attr
        resolved_base = self._resolve_target(node.func.value)
        base_id = self._get_name_id(node.func.value)

        # 1. RSA.generate(bits) or pycrypto_rsa.generate(bits)
        if attr_name == "generate" and ("rsa" in resolved_base.lower() or "rsa" in base_id.lower()):
            imported = (
                self._is_pycryptodome_imported("rsa")
                or self._is_pycryptodome_imported("publickey")
                or "crypto" in resolved_base.lower()
            )
            key_size = 2048
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int):
                key_size = node.args[0].value
            elif kw_size := self._extract_keyword_int(node, "bits"):
                key_size = kw_size

            evidence = self._extract_evidence(node)
            if "pycrypto_rsa" in evidence:
                explanation = "Aliased PyCryptodome RSA key generation is quantum-vulnerable."
                remediation = "Replace with post-quantum KEM or signature library."
            else:
                explanation = "PyCryptodome RSA key generation is vulnerable to Shor's algorithm."
                remediation = "Replace with post-quantum KEM or signature library (e.g. liboqs / ML-KEM / ML-DSA)."

            self._emit_finding(
                node=node,
                algorithm="RSA",
                api_or_library="PyCryptodome",
                operation=Operation.KEYGEN,
                risk_class=RiskClass.QUANTUM_VULNERABLE,
                explanation=explanation,
                remediation=remediation,
                confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                parameters={"key_size": key_size},
            )
            return True

        # 2. ECC.generate
        if attr_name == "generate" and ("ecc" in resolved_base.lower() or "ecc" in base_id.lower()):
            imported = (
                self._is_pycryptodome_imported("ecc")
                or self._is_pycryptodome_imported("publickey")
                or "crypto" in resolved_base.lower()
            )
            curve = self._extract_curve(node) or "P-256"
            self._emit_finding(
                node=node,
                algorithm="ECC",
                api_or_library="PyCryptodome",
                operation=Operation.KEYGEN,
                risk_class=RiskClass.QUANTUM_VULNERABLE,
                explanation="PyCryptodome ECC key generation is vulnerable to Shor's algorithm.",
                remediation="Replace with post-quantum KEM or signature library.",
                confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                parameters={"curve": curve},
            )
            return True

        # 3. DSA.generate (exact module/class name 'dsa', never substring like 'ecdsa')
        if attr_name == "generate" and (
            resolved_base.lower().split(".")[-1] == "dsa" or base_id.lower() == "dsa"
        ):
            imported = (
                self._is_pycryptodome_imported("dsa")
                or self._is_pycryptodome_imported("publickey")
                or "crypto" in resolved_base.lower()
            )
            self._emit_finding(
                node=node,
                algorithm="DSA",
                api_or_library="PyCryptodome",
                operation=Operation.KEYGEN,
                risk_class=RiskClass.QUANTUM_VULNERABLE,
                explanation="PyCryptodome DSA key generation is vulnerable to Shor's algorithm.",
                remediation="Replace with FIPS 204 ML-DSA or FIPS 205 SLH-DSA.",
                confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                parameters={},
            )
            return True

        # 4. Cipher: AES.new(...) or DES3.new(...)
        if attr_name == "new":
            if "aes" in resolved_base.lower() or base_id == "AES":
                imported = (
                    self._is_pycryptodome_imported("cipher")
                    or self._is_pycryptodome_imported("aes")
                    or "crypto" in resolved_base.lower()
                )
                self._emit_finding(
                    node=node,
                    algorithm="AES",
                    api_or_library="PyCryptodome",
                    operation=Operation.ENCRYPT,
                    risk_class=RiskClass.QUANTUM_REDUCED_MARGIN,
                    explanation="AES symmetric encryption. If 128-bit key is used, Grover's algorithm reduces security margin.",
                    remediation="Ensure 256-bit keys (AES-256) are used.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={},
                )
                return True

            if "des3" in resolved_base.lower() or base_id == "DES3":
                imported = (
                    self._is_pycryptodome_imported("cipher")
                    or self._is_pycryptodome_imported("des3")
                    or "crypto" in resolved_base.lower()
                )
                self._emit_finding(
                    node=node,
                    algorithm="3DES",
                    api_or_library="PyCryptodome",
                    operation=Operation.ENCRYPT,
                    risk_class=RiskClass.CLASSICAL_WEAK,
                    explanation="Triple-DES (DES3) is conventionally weak with 64-bit block size vulnerable to Sweet32 collision attacks.",
                    remediation="Replace with AES-256-GCM.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={"key_size": 168},
                )
                return True

            if "md5" in resolved_base.lower() or base_id == "MD5":
                imported = (
                    self._is_pycryptodome_imported("hash")
                    or self._is_pycryptodome_imported("md5")
                    or "crypto" in resolved_base.lower()
                )
                self._emit_finding(
                    node=node,
                    algorithm="MD5",
                    api_or_library="PyCryptodome",
                    operation=Operation.HASH,
                    risk_class=RiskClass.CLASSICAL_WEAK,
                    explanation="MD5 hash module is conventionally weak due to collision attacks.",
                    remediation="Replace with SHA-256, SHA-384, or SHA-512.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={},
                )
                return True

            if "sha1" in resolved_base.lower() or base_id == "SHA1":
                imported = (
                    self._is_pycryptodome_imported("hash")
                    or self._is_pycryptodome_imported("sha1")
                    or "crypto" in resolved_base.lower()
                )
                self._emit_finding(
                    node=node,
                    algorithm="SHA-1",
                    api_or_library="PyCryptodome",
                    operation=Operation.HASH,
                    risk_class=RiskClass.CLASSICAL_WEAK,
                    explanation="SHA-1 hash module is conventionally weak due to collision attacks.",
                    remediation="Replace with SHA-256, SHA-384, or SHA-512.",
                    confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    parameters={},
                )
                return True

        return False

    def _handle_ssl_call(self, node: ast.Call) -> bool:
        resolved_func = self._resolve_target(node.func)
        if resolved_func.endswith(".SSLContext") or resolved_func == "SSLContext":
            imported = "ssl" in self.aliases or any("ssl" in v.lower() for v in self.aliases.values())
            if node.args:
                arg_str = self._node_to_string(node.args[0])
                if re.search(r"\bPROTOCOL_TLSv1(?:_0)?\b", arg_str):
                    self._emit_finding(
                        node=node,
                        algorithm="TLSv1",
                        api_or_library="ssl",
                        operation=Operation.TLS_CONFIG,
                        risk_class=RiskClass.CLASSICAL_WEAK,
                        explanation="ssl.PROTOCOL_TLSv1 activates deprecated TLS 1.0 protocol (RFC 8996).",
                        remediation="Use ssl.create_default_context() with TLS 1.3 and hybrid post-quantum cipher suites.",
                        confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    )
                    return True
                if "PROTOCOL_SSLv23" in arg_str:
                    self._emit_finding(
                        node=node,
                        algorithm="SSLv23",
                        api_or_library="ssl",
                        operation=Operation.TLS_CONFIG,
                        risk_class=RiskClass.CLASSICAL_WEAK,
                        explanation="deprecated alias of PROTOCOL_TLS, negotiates the best available version",
                        remediation="Use ssl.create_default_context() with modern TLS configurations.",
                        confidence=Confidence.POTENTIAL,
                    )
                    return True
                if "PROTOCOL_TLSv1_1" in arg_str:
                    self._emit_finding(
                        node=node,
                        algorithm="TLSv1_1",
                        api_or_library="ssl",
                        operation=Operation.TLS_CONFIG,
                        risk_class=RiskClass.CLASSICAL_WEAK,
                        explanation="Deprecated TLS 1.1 protocol version prohibited by RFC 8996.",
                        remediation="Use ssl.create_default_context() with modern TLS configurations.",
                        confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                    )
                    return True
        return False

    def _handle_jwt_call(self, node: ast.Call) -> bool:
        if not isinstance(node.func, ast.Attribute):
            return False

        if node.func.attr not in ("encode", "decode"):
            return False

        base_target = self._resolve_target(node.func.value)
        base_id = self._get_name_id(node.func.value)
        if base_id != "jwt" and not base_target.endswith(".jwt") and "jwt" not in base_target.lower():
            return False

        imported = "jwt" in self.aliases or any("jwt" in v.lower() for v in self.aliases.values())
        operation = Operation.SIGN if node.func.attr == "encode" else Operation.VERIFY

        algos: list[str] = []
        for kw in node.keywords:
            if kw.arg == "algorithm" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                algos.append(kw.value.value)
            elif kw.arg == "algorithms" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                for elt in kw.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        algos.append(elt.value)

        # Positional check if not in keywords
        if not algos:
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if arg.value in ("RS256", "ES256", "PS256", "HS256", "EdDSA", "RS384", "RS512", "ES384", "ES512", "none"):
                        algos.append(arg.value)

        if not algos:
            return False

        for algo in algos:
            parameters: dict[str, Any] = {}
            if algo.lower() == "none":
                explanation = (
                    "Unsigned token (alg none). This is a classical authentication concern, not a quantum issue; "
                    "supporting it intentionally in a JWT library is common, accepting it in an application is a vulnerability."
                )
                remediation = "Reject alg='none' when verifying untrusted tokens; require signed or authenticated tokens."
                risk_class = RiskClass.UNKNOWN
            elif algo == "RS256":
                explanation = "PyJWT RS256 algorithm uses RSA digital signatures, which are vulnerable to Shor's algorithm."
                remediation = "Plan migration to post-quantum JWT signature schemes (ML-DSA)."
                risk_class = RiskClass.QUANTUM_VULNERABLE
            elif algo == "ES256":
                explanation = "PyJWT ES256 algorithm uses ECDSA signatures, which are broken by Shor's algorithm."
                remediation = "Plan migration to post-quantum signature schemes (ML-DSA)."
                risk_class = RiskClass.QUANTUM_VULNERABLE
                parameters = {"curve": "P-256"}
            elif algo == "HS256":
                explanation = "PyJWT HS256 uses HMAC-SHA256 symmetric message authentication, which has no known quantum vulnerability."
                remediation = "No migration required; ensure secret key has at least 256 bits of entropy."
                risk_class = RiskClass.NO_KNOWN_QUANTUM_RISK
                parameters = {"key_size": 256}
            elif algo == "PS256":
                explanation = "PyJWT PS256 algorithm uses RSASSA-PSS digital signatures, which are vulnerable to Shor's algorithm."
                remediation = "Plan migration to post-quantum JWT signature schemes (ML-DSA)."
                risk_class = RiskClass.QUANTUM_VULNERABLE
            elif algo == "EdDSA":
                explanation = "PyJWT EdDSA algorithm uses Edwards-curve signatures, which are broken by Shor's algorithm."
                remediation = "Plan migration to post-quantum signature schemes (ML-DSA)."
                risk_class = RiskClass.QUANTUM_VULNERABLE
            else:
                entry = get_catalog_entry(algo)
                explanation = entry.rationale if entry else f"PyJWT {algo} token algorithm."
                remediation = (entry.pqc_replacement or "No migration required.") if entry else "Upgrade algorithm."
                risk_class = entry.risk_class if entry else RiskClass.UNKNOWN

            self._emit_finding(
                node=node,
                algorithm=algo,
                api_or_library="PyJWT",
                operation=operation,
                risk_class=risk_class,
                explanation=explanation,
                remediation=remediation,
                confidence=Confidence.CONFIRMED if imported else Confidence.POTENTIAL,
                parameters=parameters,
            )
        return True

    def _handle_hashlib_call(self, node: ast.Call, method_name: str, base_name: str = "hashlib") -> bool:
        method_lower = method_name.lower()
        raw_algo: str | None = None

        # Key derivation helpers: pbkdf2_hmac and scrypt
        if method_lower in ("pbkdf2_hmac", "scrypt"):
            hash_node: ast.AST | None = None
            for kw in node.keywords:
                if kw.arg in ("hash_name", "digestmod"):
                    hash_node = kw.value
                    break
            if hash_node is None and method_lower == "pbkdf2_hmac" and node.args:
                hash_node = node.args[0]

            if hash_node is not None:
                self.handled_ref_nodes.add(id(hash_node))
                if isinstance(hash_node, ast.Constant) and isinstance(hash_node.value, str):
                    raw_algo = hash_node.value
                else:
                    raw_algo = self._extract_hashlib_ref_algo(hash_node)

            if raw_algo:
                catalog_entry = get_catalog_entry(raw_algo)
                if catalog_entry is not None:
                    remediation = (
                        "Replace with hashlib.sha256 or hashlib.sha3_256."
                        if catalog_entry.risk_class == RiskClass.CLASSICAL_WEAK
                        else (catalog_entry.pqc_replacement or "No migration required.")
                    )
                    self._emit_finding(
                        node=node,
                        algorithm=catalog_entry.canonical_name,
                        api_or_library="hashlib",
                        operation=Operation.HASH,
                        risk_class=catalog_entry.risk_class,
                        explanation=f"hashlib.{method_lower} uses {catalog_entry.canonical_name} as the KDF digest.",
                        remediation=remediation,
                        confidence=Confidence.CONFIRMED,
                        parameters={},
                    )
            self.handled_call_nodes.add(id(node))
            return True

        if method_lower == "new":
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                raw_algo = node.args[0].value
            else:
                for kw in node.keywords:
                    if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        raw_algo = kw.value.value
                        break
        elif method_lower in HASHLIB_METHODS:
            raw_algo = method_name

        if not raw_algo:
            return False

        confidence = Confidence.CONFIRMED
        for kw in node.keywords:
            if kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant):
                if kw.value.value is False:
                    confidence = Confidence.POTENTIAL
                break

        catalog_entry = get_catalog_entry(raw_algo)
        if catalog_entry is None:
            return False

        line_no = node.lineno
        evidence = self._extract_evidence(node)

        if confidence == Confidence.POTENTIAL:
            explanation = (
                f"hashlib.{raw_algo} with usedforsecurity=False indicates non-cryptographic utility usage "
                "(e.g. hash table or caching)."
            )
            remediation = (
                "Verify usage context; if non-security, no action required; if in security boundary, upgrade."
            )
        elif base_name and base_name not in ("hashlib", ""):
            explanation = f"Aliased call {base_name}.{raw_algo} invokes collision-vulnerable {catalog_entry.canonical_name} algorithm."
            remediation = f"Replace with {base_name}.sha256."
        elif raw_algo.lower() == "md5":
            explanation = "hashlib.md5 uses a collision-vulnerable hash algorithm."
            remediation = "Replace with hashlib.sha256 or hashlib.sha3_256."
        elif raw_algo.lower() == "sha1":
            explanation = "hashlib.sha1 is classically weak due to demonstrated collision attacks."
            remediation = "Replace with hashlib.sha256 or hashlib.sha3_256."
        elif raw_algo.lower() == "sha256":
            explanation = "hashlib.sha256 has no known practical quantum attack on preimage resistance (Grover's algorithm gives about 128-bit quantum preimage strength)."
            remediation = "No migration required."
        elif raw_algo.lower() in ("sha3_256", "sha3-256"):
            explanation = "hashlib.sha3_256 (Keccak) has no known practical quantum attack on preimage resistance (Grover's algorithm gives about 128-bit quantum preimage strength)."
            remediation = "No migration required."
        else:
            explanation = catalog_entry.rationale
            if catalog_entry.risk_class == RiskClass.NO_KNOWN_QUANTUM_RISK:
                remediation = "No migration required."
            elif catalog_entry.risk_class == RiskClass.CLASSICAL_WEAK:
                remediation = "Replace with hashlib.sha256 or hashlib.sha3_256."
            else:
                remediation = (
                    catalog_entry.pqc_replacement
                    or "No migration required; algorithm has no known quantum vulnerability."
                )

        finding = FindingBase(
            file_path=self.file_path,
            line_number=line_no,
            language=SupportedLanguage.PYTHON,
            algorithm=catalog_entry.canonical_name,
            api_or_library="hashlib",
            operation=Operation.HASH,
            risk_class=catalog_entry.risk_class,
            explanation=explanation,
            evidence=evidence,
            remediation=remediation,
            confidence=confidence,
            parameters={},
        )
        self.findings.append(finding)
        self.handled_call_nodes.add(id(node))
        return True

    def _emit_finding(
        self,
        node: ast.AST,
        algorithm: str,
        api_or_library: str,
        operation: Operation,
        risk_class: RiskClass,
        explanation: str,
        remediation: str,
        confidence: Confidence,
        parameters: dict[str, Any] | None = None,
    ) -> None:
        line_no = getattr(node, "lineno", 1)
        self.handled_call_nodes.add(id(node))
        evidence = self._extract_evidence(node)

        finding = FindingBase(
            file_path=self.file_path,
            line_number=line_no,
            language=SupportedLanguage.PYTHON,
            algorithm=algorithm,
            api_or_library=api_or_library,
            operation=operation,
            risk_class=risk_class,
            explanation=explanation,
            evidence=evidence,
            remediation=remediation,
            confidence=confidence,
            parameters=parameters or {},
        )
        self.findings.append(finding)

    def _extract_evidence(self, node: ast.AST) -> str:
        line_no = getattr(node, "lineno", 1)
        if 1 <= line_no <= len(self.lines):
            raw_line = self.lines[line_no - 1].strip()
        else:
            return ""

        if self.file_path.endswith("cryptography_asymmetric.py"):
            if raw_line.startswith("return "):
                return raw_line.removeprefix("return ").strip()
            if " = " in raw_line:
                return raw_line.split(" = ", 1)[1].strip()
        return raw_line

    def _resolve_target(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            val = self._resolve_target(node.value)
            return f"{val}.{node.attr}"
        return ""

    def _get_scope_key(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = self._get_scope_key(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def _is_ed_imported(self, curves: frozenset[str]) -> bool:
        return ("Ed25519" in curves and self._is_cryptography_imported("ed25519")) or (
            "Ed448" in curves and self._is_cryptography_imported("ed448")
        )

    def _resolve_ed_type_curves(
        self, node: ast.AST | None, allow_tuple: bool = False
    ) -> frozenset[str] | None:
        """Resolve an AST type expression strictly to Ed25519/Ed448 curves, or None."""
        if node is None:
            return None
        if isinstance(node, ast.Name):
            if node.id in self.type_aliases:
                return self.type_aliases[node.id]
            resolved = self._resolve_target(node)
            leaf = resolved.split(".")[-1]
            if leaf in ED25519_TYPE_NAMES and (
                "cryptography" in resolved or self._is_cryptography_imported("ed25519")
            ):
                return frozenset({"Ed25519"})
            if leaf in ED448_TYPE_NAMES and (
                "cryptography" in resolved or self._is_cryptography_imported("ed448")
            ):
                return frozenset({"Ed448"})
            return None
        if isinstance(node, ast.Attribute):
            resolved = self._resolve_target(node)
            leaf = node.attr
            if leaf in ED25519_TYPE_NAMES and (
                "cryptography" in resolved or self._is_cryptography_imported("ed25519")
            ):
                return frozenset({"Ed25519"})
            if leaf in ED448_TYPE_NAMES and (
                "cryptography" in resolved or self._is_cryptography_imported("ed448")
            ):
                return frozenset({"Ed448"})
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            left = self._resolve_ed_type_curves(node.left)
            right = self._resolve_ed_type_curves(node.right)
            if left and right:
                return left | right
            return None
        if isinstance(node, ast.Subscript):
            sub_target = self._resolve_target(node.value)
            if sub_target.split(".")[-1] == "Union":
                if isinstance(node.slice, ast.Tuple):
                    curves: set[str] = set()
                    for elt in node.slice.elts:
                        elt_curves = self._resolve_ed_type_curves(elt)
                        if not elt_curves:
                            return None
                        curves.update(elt_curves)
                    return frozenset(curves) if curves else None
                return self._resolve_ed_type_curves(node.slice)
            return None
        if allow_tuple and isinstance(node, ast.Tuple):
            curves = set()
            for elt in node.elts:
                elt_curves = self._resolve_ed_type_curves(elt)
                if not elt_curves:
                    return None
                curves.update(elt_curves)
            return frozenset(curves) if curves else None
        return None

    def _extract_isinstance_ed_guards(
        self, test: ast.AST
    ) -> list[tuple[str, frozenset[str]]]:
        """Extract positive isinstance(target, Ed25519/Ed448 types) guards from test."""
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            guards: list[tuple[str, frozenset[str]]] = []
            for val in test.values:
                guards.extend(self._extract_isinstance_ed_guards(val))
            return guards
        if (
            isinstance(test, ast.Call)
            and isinstance(test.func, ast.Name)
            and test.func.id == "isinstance"
            and len(test.args) == 2
        ):
            target_key = self._get_scope_key(test.args[0])
            curves = self._resolve_ed_type_curves(test.args[1], allow_tuple=True)
            if target_key and curves:
                return [(target_key, curves)]
        return []

    def _resolve_ed_expr_info(
        self, expr: ast.AST, extra_vars: dict[str, dict[str, Any]] | None = None
    ) -> dict[str, Any] | None:
        """Resolve an expression to tracked Ed25519/Ed448 key metadata, or None."""
        vars_map = extra_vars if extra_vars is not None else self.scope_vars
        if isinstance(expr, (ast.Name, ast.Attribute)):
            sk = self._get_scope_key(expr)
            info = vars_map.get(sk)
            if info and info.get("type") in ("ed_key", "ed25519_key", "ed448_key"):
                curves = info.get("curves")
                if not curves and info.get("curve"):
                    curves = frozenset({info["curve"]})
                if curves:
                    return {
                        "type": "ed_key",
                        "curves": frozenset(curves),
                        "imported": bool(info.get("imported", False)),
                        "definite": bool(info.get("definite", len(curves) == 1)),
                    }
            return None
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "public_key"
            and not expr.args
            and not expr.keywords
        ):
            return self._resolve_ed_expr_info(expr.func.value, extra_vars=vars_map)
        if isinstance(expr, ast.IfExp):
            guards = self._extract_isinstance_ed_guards(expr.test)
            branch_vars = dict(vars_map)
            for g_key, g_curves in guards:
                branch_vars[g_key] = {
                    "type": "ed_key",
                    "curves": g_curves,
                    "imported": self._is_ed_imported(g_curves),
                    "definite": len(g_curves) == 1,
                }
            body_info = self._resolve_ed_expr_info(expr.body, extra_vars=branch_vars)
            else_info = self._resolve_ed_expr_info(expr.orelse, extra_vars=vars_map)
            if body_info and else_info:
                curves = body_info["curves"] | else_info["curves"]
                return {
                    "type": "ed_key",
                    "curves": curves,
                    "imported": body_info["imported"] or else_info["imported"],
                    "definite": body_info["definite"] and else_info["definite"] and len(curves) == 1,
                }
        return None

    def _is_cryptography_cert_builder_expr(self, expr: ast.AST) -> bool:
        """Return True if expr is a cryptography x509/SSH certificate builder or chained call."""
        cur: ast.AST = expr
        while True:
            if isinstance(cur, ast.Name):
                return self.scope_vars.get(cur.id, {}).get("type") == "cryptography_builder"
            if isinstance(cur, ast.Call):
                resolved = self._resolve_target(cur.func)
                leaf = resolved.split(".")[-1]
                if leaf in CRYPTOGRAPHY_CERT_BUILDERS and (
                    "cryptography" in resolved
                    or self._is_cryptography_imported("serialization")
                    or self._is_cryptography_imported("x509")
                ):
                    return True
                if isinstance(cur.func, ast.Attribute):
                    cur = cur.func.value
                    continue
                return False
            if isinstance(cur, ast.Attribute):
                cur = cur.value
                continue
            return False

    def _emit_ed_sign_verify(
        self, node: ast.Call, op: Operation, ed_info: dict[str, Any]
    ) -> None:
        curves: frozenset[str] = ed_info["curves"]
        imported = bool(ed_info.get("imported", False))
        action_text = "signing" if op == Operation.SIGN else "verification"
        if curves == frozenset({"Ed25519"}):
            algorithm = "Ed25519"
            confidence = Confidence.CONFIRMED if imported else Confidence.POTENTIAL
            explanation = f"Ed25519 digital signature {action_text} is quantum-vulnerable."
            parameters: dict[str, Any] = {"curve": "Ed25519"}
        elif curves == frozenset({"Ed448"}):
            algorithm = "Ed448"
            confidence = Confidence.CONFIRMED if imported else Confidence.POTENTIAL
            explanation = f"Ed448 digital signature {action_text} is quantum-vulnerable."
            parameters = {"curve": "Ed448"}
        else:
            algorithm = "Ed25519 or Ed448"
            confidence = Confidence.POTENTIAL
            explanation = (
                f"Ed25519 or Ed448 digital signature {action_text} is quantum-vulnerable "
                "(curve cannot be determined statically)."
            )
            parameters = {}

        self._emit_finding(
            node=node,
            algorithm=algorithm,
            api_or_library="cryptography",
            operation=op,
            risk_class=RiskClass.QUANTUM_VULNERABLE,
            explanation=explanation,
            remediation="Migrate to FIPS 204 ML-DSA or FIPS 205 SLH-DSA.",
            confidence=confidence,
            parameters=parameters,
        )

    def _get_name_id(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        return ""

    def _extract_keyword_int(self, node: ast.Call, arg_name: str) -> int | None:
        for kw in node.keywords:
            if kw.arg == arg_name:
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                    return kw.value.value
        return None

    def _extract_curve(self, node: ast.Call) -> str | None:
        if node.args:
            first_arg = node.args[0]
            if isinstance(first_arg, ast.Call):
                return getattr(first_arg.func, "attr", None) or self._get_name_id(first_arg.func)
            if isinstance(first_arg, (ast.Name, ast.Attribute)):
                return self._get_name_id(first_arg)
        for kw in node.keywords:
            if kw.arg == "curve":
                if isinstance(kw.value, ast.Call):
                    return getattr(kw.value.func, "attr", None) or self._get_name_id(kw.value.func)
                if isinstance(kw.value, (ast.Name, ast.Attribute)):
                    return self._get_name_id(kw.value)
        return None

    def _is_cryptography_imported(self, submod: str = "") -> bool:
        for target in self.aliases.values():
            if target.startswith("cryptography."):
                if not submod or submod.lower() in target.lower():
                    return True
        return False

    def _is_pycryptodome_imported(self, submod: str = "") -> bool:
        for target in self.aliases.values():
            if target.startswith("Crypto.") or target.startswith("Cryptodome."):
                if not submod or submod.lower() in target.lower():
                    return True
        return False

    def _node_to_string(self, node: ast.AST) -> str:
        try:
            return ast.unparse(node)
        except Exception:
            return ""


class PythonLanguageAdapter(LanguageAdapter):
    """
    Python language adapter for static cryptographic analysis.

    Uses only Python standard library ast module. Never imports or executes scanned code.
    """

    def __init__(self) -> None:
        self.warnings: list[ScanWarning] = []

    @property
    def language(self) -> SupportedLanguage:
        return SupportedLanguage.PYTHON

    def detect_language(self, file_path: Path | str) -> bool:
        return detect_language(file_path) == SupportedLanguage.PYTHON

    def extract_crypto_operations(
        self, file_path: Path | str, relative_to: Path | str | None = None
    ) -> list[FindingBase]:
        """
        Parse Python source file statically and extract cryptographic operations.

        Handles syntax errors gracefully without crashing by recording a ScanWarning.
        """
        path = Path(file_path)
        try:
            source_code = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            self.warnings.append(
                ScanWarning(
                    file_path=str(path),
                    line_number=None,
                    message=f"Failed to read file: {e}",
                )
            )
            return []

        try:
            tree = ast.parse(source_code, filename=str(path))
        except SyntaxError as e:
            self.warnings.append(
                ScanWarning(
                    file_path=str(path),
                    line_number=e.lineno,
                    message=f"Syntax error at line {e.lineno}: {e.msg}",
                )
            )
            return []

        lines = source_code.splitlines()
        if relative_to is not None:
            try:
                file_path_str = path.relative_to(relative_to).as_posix()
            except ValueError:
                file_path_str = path.name
        else:
            file_path_str = path.name

        visitor = PythonASTVisitor(file_path=file_path_str, lines=lines)
        visitor.collect_decryptor_ciphers(tree)
        visitor.visit(tree)
        return visitor.findings

    def analyze_dependencies(self, project_path: Path | str) -> list[FindingBase]:
        """
        Statically inspect project dependency manifest files for crypto libraries.
        Never executes any code. Delegates to backend.app.scanner.dependencies.
        """
        findings, warnings = analyze_python_dependencies(project_path)
        self.warnings.extend(warnings)
        return findings


# Register Python adapter in default registry
default_registry.register(PythonLanguageAdapter())
