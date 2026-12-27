"""Backward dataflow slicing for Python, JavaScript, and PHP.

This is the parser-backed slicer used by the ``dataflow_slice_guard`` arm.
Unlike the local-window heuristic in :mod:`ssrefuse.slicing`,
:mod:`ssrefuse.slicing_js`, and :mod:`ssrefuse.slicing_php`, it builds a
statement-level dependence graph from a tree-sitter parse and includes only:

* the sink statement and its enclosing handler signature;
* the backward data-dependence chain (variable definitions, module constants,
  imports) that reaches the sink;
* control-dependent guards: branch/loop headers on the path to the sink and
  preceding early-exit checks that dominate the sink; and
* inter-procedural callees on that chain, sliced recursively in the same file
  or in statically imported sibling modules.  A local function reached through
  shared mutable state is followed through the state write as well.

It is a static backward slice, not a claim to handle every language feature.
Constructs the front end cannot resolve are recorded in ``notes`` and
``unresolved_calls`` and travel into the prompt rather than being hidden.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

try:
    from tree_sitter import Language, Parser
    import tree_sitter_python as _tspy
    import tree_sitter_javascript as _tsjs
    import tree_sitter_php as _tsphp
    try:
        import tree_sitter_typescript as _tsts
    except Exception:  # optional; fall back to JavaScript grammar
        _tsts = None
except Exception as exc:  # pragma: no cover - exercised by tests without deps
    Language = Parser = None  # type: ignore[assignment]
    _TS_IMPORT_ERROR = exc
    _tsts = None
else:
    _TS_IMPORT_ERROR = None

from ssrefuse.slicing import CodeSlice

PY_SUFFIXES = (".py", ".pyi")
JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
TS_SUFFIXES = (".ts", ".mts", ".cts")
TSX_SUFFIXES = (".tsx",)
PHP_SUFFIXES = (".php", ".phtml")

_LANG_CACHE: dict[str, object] = {}


def _language(name: str):
    if _TS_IMPORT_ERROR is not None:
        raise RuntimeError(
            "tree-sitter packages are required for dataflow slicing: "
            f"{_TS_IMPORT_ERROR}"
        )
    if name in _LANG_CACHE:
        return _LANG_CACHE[name]
    if name == "python":
        lang = Language(_tspy.language())
    elif name == "javascript":
        lang = Language(_tsjs.language())
    elif name in ("typescript", "tsx"):
        if _tsts is None:
            lang = Language(_tsjs.language())
        elif name == "tsx":
            lang = Language(_tsts.language_tsx())
        else:
            lang = Language(_tsts.language_typescript())
    elif name == "php":
        lang = Language(_tsphp.language_php())
    else:  # pragma: no cover
        raise ValueError(name)
    _LANG_CACHE[name] = lang
    return lang


def lang_of_suffix(suffix: str) -> str:
    suffix = suffix.lower()
    if suffix in PY_SUFFIXES:
        return "python"
    if suffix in JS_SUFFIXES:
        return "javascript"
    if suffix in PHP_SUFFIXES:
        return "php"
    raise ValueError(f"no dataflow slicer for {suffix!r}")


def _parser_language(suffix: str) -> str:
    """Use the TypeScript grammar for .ts/.tsx when available."""
    suffix = suffix.lower()
    if _tsts is not None:
        if suffix in TS_SUFFIXES:
            return "typescript"
        if suffix in TSX_SUFFIXES:
            return "tsx"
    return lang_of_suffix(suffix)


# ---------------------------------------------------------------------------
# Dataclasses


@dataclass
class CallInfo:
    callee: str
    name: str
    base: str
    line: int


@dataclass
class Elem:
    id: int
    file: Path
    kind: str                         # stmt | control | import | module
    node: object | None
    start: int
    end: int
    start_byte: int
    end_byte: int
    text: str = ""
    defs: set[str] = field(default_factory=set)
    writes: set[str] = field(default_factory=set)
    uses: set[str] = field(default_factory=set)
    calls: list[CallInfo] = field(default_factory=list)
    func_id: int | None = None
    controls: tuple[int, ...] = ()
    # True for an early-exit guard statement (full region) when included.
    is_guard: bool = False
    state_calls: set[str] = field(default_factory=set)


@dataclass
class FunctionInfo:
    id: int
    file: Path
    name: str
    node_type: str
    start: int
    end: int
    start_byte: int
    end_byte: int
    header_start: int
    header_end: int
    body_start_byte: int
    body_end_byte: int
    params: set[str] = field(default_factory=set)
    parent_id: int | None = None
    is_route: bool = False


@dataclass
class FileModel:
    path: Path
    lang: str
    source_bytes: bytes
    source: str
    lines: list[str]
    tree: object
    elems: list[Elem] = field(default_factory=list)
    elems_by_id: dict[int, Elem] = field(default_factory=dict)
    funcs: dict[int, FunctionInfo] = field(default_factory=dict)
    funcs_by_name: dict[str, list[int]] = field(default_factory=dict)
    import_defs: dict[str, int] = field(default_factory=dict)
    module_aliases: dict[str, Path] = field(default_factory=dict)
    direct_funcs: dict[str, tuple[Path, str]] = field(default_factory=dict)
    required_files: list[Path] = field(default_factory=list)
    include_lines: list[tuple[int, int, Path]] = field(default_factory=list)
    import_error: str = ""

    def func_named(self, name: str) -> FunctionInfo | None:
        ids = self.funcs_by_name.get(name) or []
        # Prefer the narrowest (innermost) definition if names repeat.
        if not ids:
            return None
        return min((self.funcs[i] for i in ids), key=lambda f: (f.end - f.start,
                                                                f.start))

    def enclosing_func_ids(self, func_id: int | None) -> list[int]:
        out: list[int] = []
        seen = set()
        while func_id is not None and func_id not in seen:
            seen.add(func_id)
            out.append(func_id)
            func_id = self.funcs[func_id].parent_id
        return out

    def module_elems(self) -> list[Elem]:
        return [e for e in self.elems if e.func_id is None]

    def elems_in_func(self, func_id: int) -> list[Elem]:
        return [e for e in self.elems if e.func_id == func_id]

    def elems_covering_line(self, line: int) -> list[Elem]:
        return [e for e in self.elems if e.start <= line <= e.end]


# ---------------------------------------------------------------------------
# Small AST helpers


def _text(node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte:node.end_byte].decode("utf-8", "replace")


def _line_start(node) -> int:
    return node.start_point[0] + 1


def _line_end(node) -> int:
    return node.end_point[0] + 1


def _norm_php(name: str) -> str:
    return name[1:] if name.startswith("$") else name


def _walk(node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _walk_no_functions(node, function_types: set[str]):
    yield node
    for child in node.children:
        if child.type in function_types:
            continue
        yield from _walk_no_functions(child, function_types)


def _first_body_child(node, body_types: set[str]):
    for child in node.children:
        if child.type in body_types:
            return child
    return None


def _header_region(node, body, source_bytes: bytes) -> tuple[int, int]:
    start = _line_start(node)
    if body is None:
        return start, start
    text = source_bytes[node.start_byte:body.start_byte].decode(
        "utf-8", "replace")
    stripped = text.rstrip()
    if not stripped:
        return start, start
    line_count = stripped.count("\n") + 1
    return start, start + line_count - 1


def _signature_region(node, body, source_bytes: bytes,
                      parent_node=None) -> tuple[int, int]:
    anchor = node
    if (parent_node is not None and parent_node.type == "decorated_definition"
            and parent_node.start_byte <= node.start_byte
            and parent_node.end_byte >= node.end_byte):
        anchor = parent_node
    start = _line_start(anchor)
    if body is None:
        return start, _line_end(node)
    text = source_bytes[anchor.start_byte:body.start_byte].decode(
        "utf-8", "replace")
    stripped = text.rstrip()
    if not stripped:
        return start, start
    lines = stripped.count("\n") + 1
    return start, start + lines - 1


def _callee_parts(callee: str) -> tuple[str, str]:
    callee = re.sub(r"\s+", "", callee)
    callee = callee.lstrip("@")
    parts = [p for p in re.split(r"\.|->|::", callee) if p]
    if not parts:
        return "", ""
    return parts[-1], ".".join(parts[:-1])


# ---------------------------------------------------------------------------
# Language adapters


class _BaseAdapter:
    name = ""
    function_types: set[str] = set()
    body_types: set[str] = set()
    leaf_types: set[str] = set()
    control_types: set[str] = set()
    storage_calls: set[str] = set()
    mutator_names: set[str] = set()

    def body_of(self, node):
        return _first_body_child(node, self.body_types)

    def function_info(self, node, parent_id: int | None, source_bytes: bytes,
                      path: Path, fid: int) -> FunctionInfo:
        raise NotImplementedError

    def extract_leaf(self, node, source_bytes: bytes) -> dict:
        raise NotImplementedError

    def extract_header(self, node, header_nodes, source_bytes: bytes) -> dict:
        raise NotImplementedError


class _PythonAdapter(_BaseAdapter):
    name = "python"
    function_types = {"function_definition"}
    body_types = {"block"}
    leaf_types = {
        "expression_statement", "return_statement", "raise_statement",
        "assert_statement", "break_statement", "continue_statement",
        "pass_statement", "delete_statement", "global_statement",
        "nonlocal_statement", "import_statement", "import_from_statement",
        "print_statement", "exec_statement",
    }
    control_types = {
        "if_statement", "elif_clause", "else_clause", "for_statement",
        "while_statement", "try_statement", "except_clause", "finally_clause",
        "with_statement", "match_statement", "case_clause",
    }
    storage_calls = {"open", "write", "writelines", "dump", "dumps"}
    mutator_names = {"append", "extend", "insert", "add", "update", "setdefault",
                     "pop", "clear", "set", "write", "writelines", "put",
                     "push", "add_job", "save"}

    def function_info(self, node, parent_id, source_bytes, path, fid):
        name = ""
        params_node = node.child_by_field_name("parameters")
        if params_node is None:
            for c in node.children:
                if c.type == "parameters":
                    params_node = c
                    break
        for c in node.children:
            if c.type == "identifier":
                name = _text(c, source_bytes)
                break
        params: set[str] = set()
        if params_node is not None:
            for c in _walk(params_node):
                if c.type == "identifier" and c.id != params_node.id:
                    parent = c.parent
                    # The parameter name is the first identifier of a
                    # parameter declaration; identifiers inside default
                    # expressions are not names introduced by the signature.
                    if parent is not None and parent.type in {
                            "parameters", "typed_parameter", "default_parameter",
                            "typed_default_parameter", "list_splat_pattern",
                            "dictionary_splat_pattern"}:
                        if c == parent.children[0] or parent.type == "parameters":
                            params.add(_text(c, source_bytes))
        body = self.body_of(node)
        header_start, header_end = _signature_region(
            node, body, source_bytes, node.parent)
        return FunctionInfo(
            id=fid, file=path, name=name, node_type=node.type,
            start=_line_start(node), end=_line_end(node),
            start_byte=node.start_byte, end_byte=node.end_byte,
            header_start=header_start, header_end=header_end,
            body_start_byte=body.start_byte if body else node.end_byte,
            body_end_byte=body.end_byte if body else node.end_byte,
            params=params, parent_id=parent_id,
            is_route=False)

    def _uses(self, node, source_bytes, skip_ids=None) -> set[str]:
        out: set[str] = set()
        skip = skip_ids or set()

        def rec(n):
            if n.id in skip:
                return
            if n.type in self.function_types or n.type == "lambda":
                return
            if n.type == "attribute":
                obj = n.child_by_field_name("object")
                if obj is None and n.named_children:
                    obj = n.named_children[0]
                if obj is not None:
                    rec(obj)
                return
            if n.type == "keyword_argument":
                val = n.child_by_field_name("value")
                if val is not None:
                    rec(val)
                return
            if n.type == "identifier":
                out.add(_text(n, source_bytes))
                return
            if n.type == "string":
                # f-strings carry real references inside interpolation nodes.
                for child in n.children:
                    if child.type == "interpolation":
                        rec(child)
                return
            if n.type in ("comment", "string_content", "string_start",
                          "string_end", "integer", "float"):
                return
            for c in n.children:
                rec(c)

        rec(node)
        return out

    def _calls(self, node, source_bytes) -> list[CallInfo]:
        out: list[CallInfo] = []
        seen = set()

        def walk_calls(n, top=False):
            if not top and n.type in self.function_types:
                return
            if n.type == "call" and n.id not in seen:
                seen.add(n.id)
                fn = n.child_by_field_name("function")
                if fn is None and n.named_children:
                    fn = n.named_children[0]
                if fn is not None:
                    callee = re.sub(r"\s+", "", _text(fn, source_bytes))
                    name, base = _callee_parts(callee)
                    out.append(CallInfo(callee=callee, name=name, base=base,
                                        line=_line_start(n)))
            for c in n.children:
                walk_calls(c)

        walk_calls(node, True)
        return out

    def _collect_target(self, target, source_bytes, defs, writes, uses,
                        augmented=False):
        if target is None:
            return
        t = target.type
        if t == "identifier":
            name = _text(target, source_bytes)
            if augmented:
                uses.add(name)
            defs.add(name)
        elif t == "attribute":
            obj = target.child_by_field_name("object")
            if obj is None and target.named_children:
                obj = target.named_children[0]
            if obj is not None:
                if obj.type == "identifier":
                    writes.add(_text(obj, source_bytes))
                    uses.add(_text(obj, source_bytes))
                else:
                    uses.update(self._uses(obj, source_bytes))
        elif t == "subscript":
            val = target.child_by_field_name("value")
            if val is None and target.named_children:
                val = target.named_children[0]
            if val is not None:
                if val.type == "identifier":
                    writes.add(_text(val, source_bytes))
                self._collect_target(val, source_bytes, set(), writes, uses)
                uses.update(self._uses(val, source_bytes))
            index = target.child_by_field_name("subscript")
            if index is not None:
                uses.update(self._uses(index, source_bytes))
        elif t in ("tuple", "list", "pattern_list", "tuple_pattern",
                   "list_pattern", "parenthesized_expression"):
            for c in target.named_children:
                self._collect_target(c, source_bytes, defs, writes, uses,
                                     augmented)
        elif t == "list_splat_pattern":
            for c in target.named_children:
                self._collect_target(c, source_bytes, defs, writes, uses,
                                     augmented)
        elif t == "as_pattern":
            for c in target.named_children:
                self._collect_target(c, source_bytes, defs, writes, uses,
                                     augmented)
            self._collect_target(target.child_by_field_name("alias"),
                                 source_bytes, defs, writes, uses, augmented)
        elif t == "identifier_pattern":
            defs.add(_text(target, source_bytes))

    def extract_leaf(self, node, source_bytes):
        defs: set[str] = set()
        writes: set[str] = set()
        uses: set[str] = set()
        calls = self._calls(node, source_bytes)
        if node.type in ("import_statement", "import_from_statement"):
            for alias in _walk(node):
                if alias.type in ("aliased_import",):
                    alias_node = alias.child_by_field_name("alias")
                    if alias_node is None and alias.named_children:
                        alias_node = alias.named_children[-1]
                    if alias_node is not None:
                        defs.add(_text(alias_node, source_bytes))
                elif alias.type == "dotted_name":
                    # Bound name is the first component for `import a.b`.
                    txt = _text(alias, source_bytes)
                    defs.add(txt.split(".")[0])
                elif alias.type == "identifier" and alias.parent is not None:
                    if alias.parent.type in ("import_from_statement",
                                             "aliased_import"):
                        pass
            if node.type == "import_from_statement":
                # Every imported symbol is bound in the current module.
                for child in node.named_children:
                    if child.type in ("dotted_name", "identifier",
                                      "aliased_import"):
                        if child.type == "aliased_import":
                            alias_node = child.child_by_field_name("alias")
                            if alias_node is None and child.named_children:
                                alias_node = child.named_children[-1]
                            if alias_node is not None:
                                defs.add(_text(alias_node, source_bytes))
                        elif child.type == "dotted_name" and child == node.named_children[0]:
                            continue
                        elif child.type == "identifier":
                            defs.add(_text(child, source_bytes))
                        elif child.type == "dotted_name":
                            defs.add(_text(child, source_bytes))
            return {"defs": defs, "writes": writes, "uses": uses, "calls": calls}

        skip_ids: set[int] = set()
        for n in _walk_no_functions(node, self.function_types):
            if n.type == "assignment":
                left = n.child_by_field_name("left")
                if left is not None:
                    skip_ids.add(left.id)
                self._collect_target(left, source_bytes, defs, writes, uses)
            elif n.type == "augmented_assignment":
                left = n.child_by_field_name("left")
                if left is not None:
                    skip_ids.add(left.id)
                self._collect_target(left, source_bytes, defs, writes, uses,
                                     augmented=True)
            elif n.type == "named_expression":
                left = n.child_by_field_name("name")
                if left is not None:
                    skip_ids.add(left.id)
                self._collect_target(left, source_bytes, defs, writes, uses)
        uses.update(self._uses(node, source_bytes, skip_ids))
        for c in calls:
            if c.name in self.mutator_names:
                # method call on a receiver: x.append(...) / d.set(...)
                m = re.match(r"(.+)\." + re.escape(c.name) + r"$", c.callee)
                if m:
                    receiver = m.group(1).split(".")[-1]
                    writes.add(receiver)
        return {"defs": defs, "writes": writes, "uses": uses, "calls": calls}

    def extract_header(self, node, header_nodes, source_bytes):
        defs: set[str] = set()
        writes: set[str] = set()
        uses: set[str] = set()
        calls: list[CallInfo] = []
        skip_ids: set[int] = set()
        if node.type == "for_statement":
            left = node.child_by_field_name("left")
            if left is not None:
                for n in _walk(left):
                    skip_ids.add(n.id)
                self._collect_target(left, source_bytes, defs, writes, uses)
        for hn in header_nodes:
            # `with ... as target` and `except X as target` bind the target;
            # skip the binding target when collecting header reads.
            for n in _walk(hn):
                if n.type == "as_pattern_target":
                    for child in n.named_children:
                        if child.type == "identifier":
                            defs.add(_text(child, source_bytes))
                    for m in _walk(n):
                        skip_ids.add(m.id)
            uses.update(self._uses(hn, source_bytes, skip_ids))
            calls.extend(self._calls(hn, source_bytes))
        return {"defs": defs, "writes": writes, "uses": uses, "calls": calls}


class _JsAdapter(_BaseAdapter):
    name = "javascript"
    function_types = {
        "function_declaration", "function_expression", "arrow_function",
        "generator_function_declaration", "method_definition",
    }
    body_types = {"statement_block"}
    leaf_types = {
        "expression_statement", "lexical_declaration", "variable_declaration",
        "return_statement", "throw_statement", "break_statement",
        "continue_statement", "debugger_statement", "empty_statement",
        "import_statement",
    }
    control_types = {
        "if_statement", "for_statement", "for_in_statement", "while_statement",
        "do_statement", "try_statement", "switch_statement", "catch_clause",
        "finally_clause", "else_clause",
    }
    storage_calls = {"writeFile", "writeFileSync", "appendFile",
                     "appendFileSync", "set", "add", "push", "put"}
    mutator_names = {"set", "add", "push", "delete", "clear", "append",
                     "writeFile", "writeFileSync", "splice"}

    def body_of(self, node):
        for field in ("body",):
            child = node.child_by_field_name(field)
            if child is not None:
                return child
        for c in node.children:
            if c.type == "statement_block":
                return c
        if node.type == "arrow_function" and node.named_children:
            last = node.named_children[-1]
            if last.type != "formal_parameters":
                return last
        return None

    def function_info(self, node, parent_id, source_bytes, path, fid):
        name = ""
        if node.type in ("function_declaration", "function_expression",
                         "generator_function_declaration"):
            name_node = node.child_by_field_name("name")
            if name_node is None:
                for c in node.children:
                    if c.type == "identifier":
                        name_node = c
                        break
            if name_node is not None:
                name = _text(name_node, source_bytes)
        elif node.type == "method_definition":
            name_node = node.child_by_field_name("name")
            if name_node is None and node.named_children:
                name_node = node.named_children[0]
            if name_node is not None:
                name = _text(name_node, source_bytes)
        else:
            # Arrow assigned to a variable: derive a stable name.
            parent = node.parent
            if parent is not None and parent.type == "variable_declarator":
                n = parent.child_by_field_name("name")
                if n is not None:
                    name = _text(n, source_bytes)
        if not name:
            # Route handlers are often anonymous; name them by line so a
            # helper expansion log is still readable.
            name = f"<arrow:{_line_start(node)}>"

        params_node = node.child_by_field_name("parameters")
        if params_node is None:
            for c in node.children:
                if c.type == "formal_parameters":
                    params_node = c
                    break
        params: set[str] = set()
        if params_node is not None:
            for c in _walk(params_node):
                if c.type in ("identifier", "shorthand_property_identifier_pattern"):
                    params.add(_text(c, source_bytes))
                elif c.type == "property_identifier":
                    pass
        body = self.body_of(node)
        header_start, header_end = _signature_region(
            node, body, source_bytes, None)
        # A JS route registration wraps the arrow in app.get(path, handler);
        # include the line with the route path as part of the signature.
        parent = node.parent
        while parent is not None and parent.type not in (
                "statement_block", "program"):
            if parent.type == "call_expression":
                header_start = min(header_start, _line_start(parent))
                break
            parent = parent.parent
        is_route = False
        probe = node.parent
        for _ in range(4):
            if probe is None:
                break
            if probe.type == "call_expression":
                fn = probe.child_by_field_name("function")
                if fn is not None and fn.type == "member_expression":
                    prop = fn.child_by_field_name("property")
                    if prop is not None and _text(prop, source_bytes) in {
                            "get", "post", "put", "patch", "delete", "all",
                            "use", "route"}:
                        is_route = True
                        break
            probe = probe.parent
        return FunctionInfo(
            id=fid, file=path, name=name, node_type=node.type,
            start=_line_start(node), end=_line_end(node),
            start_byte=node.start_byte, end_byte=node.end_byte,
            header_start=header_start, header_end=header_end,
            body_start_byte=body.start_byte if body else node.end_byte,
            body_end_byte=body.end_byte if body else node.end_byte,
            params=params, parent_id=parent_id, is_route=is_route)

    def _uses(self, node, source_bytes, skip_ids=None) -> set[str]:
        out: set[str] = set()
        skip = skip_ids or set()

        def rec(n):
            t = n.type
            if n.id in skip:
                return
            if t in ("property_identifier", "private_property_identifier",
                     "comment", "string",
                     "string_fragment", "regex", "number", "true", "false",
                     "null", "undefined"):
                return
            if t == "template_string":
                for c in n.children:
                    rec(c)
                return
            if t == "template_substitution":
                for c in n.children:
                    rec(c)
                return
            if t == "member_expression":
                obj = n.child_by_field_name("object")
                if obj is None and n.named_children:
                    obj = n.named_children[0]
                if obj is not None:
                    rec(obj)
                prop = n.child_by_field_name("property")
                if prop is not None and n.children and any(
                        c.type == "[" for c in n.children):
                    rec(prop)
                return
            if t == "pair":
                val = n.child_by_field_name("value")
                if val is None and len(n.named_children) >= 2:
                    val = n.named_children[1]
                if val is not None:
                    rec(val)
                return
            if t in ("identifier", "shorthand_property_identifier",
                     "shorthand_property_identifier_pattern"):
                out.add(_text(n, source_bytes))
                return
            if t == "formal_parameters":
                return
            if t == "statement_block":
                return
            if t in self.function_types:
                return
            for c in n.children:
                rec(c)

        rec(node)
        return out

    def _calls(self, node, source_bytes) -> list[CallInfo]:
        out: list[CallInfo] = []
        seen = set()

        def walk_calls(n, top=False):
            if not top and n.type in self.function_types:
                return
            if n.type in ("call_expression", "new_expression") and n.id not in seen:
                seen.add(n.id)
                if n.type == "new_expression":
                    ctor = n.child_by_field_name("constructor")
                    fn = ctor if ctor is not None else (
                        n.named_children[0] if n.named_children else None)
                else:
                    fn = n.child_by_field_name("function")
                    if fn is None and n.named_children:
                        fn = n.named_children[0]
                if fn is not None:
                    callee = re.sub(r"\s+", "", _text(fn, source_bytes))
                    name, base = _callee_parts(callee)
                    out.append(CallInfo(callee=callee, name=name, base=base,
                                        line=_line_start(n)))
            for c in n.children:
                walk_calls(c)

        walk_calls(node, True)
        return out

    def _collect_target(self, target, source_bytes, defs, writes, uses,
                        augmented=False):
        if target is None:
            return
        t = target.type
        if t in ("identifier", "shorthand_property_identifier_pattern"):
            name = _text(target, source_bytes)
            if augmented:
                uses.add(name)
            defs.add(name)
        elif t == "member_expression":
            obj = target.child_by_field_name("object")
            if obj is None and target.named_children:
                obj = target.named_children[0]
            if obj is not None:
                if obj.type == "identifier":
                    writes.add(_text(obj, source_bytes))
                    uses.add(_text(obj, source_bytes))
                else:
                    uses.update(self._uses(obj, source_bytes))
            idx = target.child_by_field_name("index")
            if idx is not None:
                uses.update(self._uses(idx, source_bytes))
        elif t == "subscript_expression":
            obj = target.child_by_field_name("object")
            if obj is None and target.named_children:
                obj = target.named_children[0]
            if obj is not None:
                if obj.type == "identifier":
                    writes.add(_text(obj, source_bytes))
                uses.update(self._uses(obj, source_bytes))
            idx = target.child_by_field_name("index")
            if idx is not None:
                uses.update(self._uses(idx, source_bytes))
        elif t in ("object_pattern", "array_pattern", "rest_pattern",
                   "assignment_pattern"):
            for c in target.named_children:
                self._collect_target(c, source_bytes, defs, writes, uses,
                                     augmented)
        elif t == "pair":
            val = target.child_by_field_name("value")
            if val is not None:
                self._collect_target(val, source_bytes, defs, writes, uses,
                                     augmented)
        elif t == "parenthesized_expression":
            for c in target.named_children:
                self._collect_target(c, source_bytes, defs, writes, uses,
                                     augmented)

    def _skip_subtree(self, node, skip_ids: set[int]):
        if node is not None:
            for n in _walk(node):
                skip_ids.add(n.id)

    def extract_leaf(self, node, source_bytes):
        defs: set[str] = set()
        writes: set[str] = set()
        uses: set[str] = set()
        skip_ids: set[int] = set()
        calls = self._calls(node, source_bytes)

        if node.type in ("lexical_declaration", "variable_declaration"):
            for c in _walk_no_functions(node, self.function_types):
                if c.type == "variable_declarator":
                    name = c.child_by_field_name("name")
                    self._collect_target(name, source_bytes, defs, writes, uses)
                    self._skip_subtree(name, skip_ids)
                    uses.update(self._uses(c, source_bytes, skip_ids))
        elif node.type == "expression_statement":
            for n in _walk_no_functions(node, self.function_types):
                if n.type == "assignment_expression":
                    left = n.child_by_field_name("left")
                    self._collect_target(left, source_bytes, defs, writes, uses)
                    self._skip_subtree(left, skip_ids)
                elif n.type == "augmented_assignment_expression":
                    left = n.child_by_field_name("left")
                    self._collect_target(left, source_bytes, defs, writes, uses,
                                         augmented=True)
                    self._skip_subtree(left, skip_ids)
            uses.update(self._uses(node, source_bytes, skip_ids))
        else:
            uses.update(self._uses(node, source_bytes))

        for c in calls:
            if c.name in self.mutator_names:
                receiver = c.base.split(".")[-1] if c.base else ""
                if receiver:
                    writes.add(receiver)
        return {"defs": defs, "writes": writes, "uses": uses, "calls": calls}

    def extract_header(self, node, header_nodes, source_bytes):
        defs: set[str] = set()
        writes: set[str] = set()
        uses: set[str] = set()
        calls: list[CallInfo] = []
        skip_ids: set[int] = set()
        if node.type == "for_in_statement":
            left = node.child_by_field_name("left")
            if left is not None:
                self._collect_target(left, source_bytes, defs, writes, uses)
                self._skip_subtree(left, skip_ids)
        if node.type == "catch_clause":
            param = node.child_by_field_name("parameter")
            if param is None:
                for c in node.children:
                    if c.type in ("identifier", "object_pattern",
                                  "array_pattern"):
                        param = c
                        break
            if param is not None:
                self._collect_target(param, source_bytes, defs, writes, uses)
                self._skip_subtree(param, skip_ids)
        for hn in header_nodes:
            for n in _walk(hn):
                if n.type == "variable_declarator":
                    name = n.child_by_field_name("name")
                    self._collect_target(name, source_bytes, defs, writes, uses)
                    self._skip_subtree(name, skip_ids)
                elif n.type == "assignment_expression":
                    left = n.child_by_field_name("left")
                    self._collect_target(left, source_bytes, defs, writes, uses)
                    self._skip_subtree(left, skip_ids)
                elif n.type == "augmented_assignment_expression":
                    left = n.child_by_field_name("left")
                    self._collect_target(left, source_bytes, defs, writes, uses,
                                         augmented=True)
                    self._skip_subtree(left, skip_ids)
            uses.update(self._uses(hn, source_bytes, skip_ids))
            calls.extend(self._calls(hn, source_bytes))
        return {"defs": defs, "writes": writes, "uses": uses, "calls": calls}


class _PhpAdapter(_BaseAdapter):
    name = "php"
    function_types = {"function_definition", "method_declaration",
                      "anonymous_function", "arrow_function"}
    body_types = {"compound_statement"}
    leaf_types = {
        "expression_statement", "echo_statement", "return_statement",
        "throw_statement", "break_statement", "continue_statement",
        "global_declaration", "function_static_declaration",
        "const_declaration", "use_declaration", "unset_statement",
    }
    control_types = {
        "if_statement", "else_if_clause", "else_clause", "for_statement",
        "foreach_statement", "while_statement", "do_statement",
        "try_statement", "catch_clause", "finally_clause", "switch_statement",
        "case_statement",
    }
    storage_calls = {"file_put_contents", "fwrite", "fputs"}
    mutator_names = {"array_push", "array_unshift", "array_pop", "array_shift",
                     "curl_setopt", "put", "set", "add", "write"}

    def body_of(self, node):
        for field in ("body",):
            child = node.child_by_field_name(field)
            if child is not None:
                return child
        return _first_body_child(node, self.body_types)

    def function_info(self, node, parent_id, source_bytes, path, fid):
        name = ""
        name_node = node.child_by_field_name("name")
        if name_node is None:
            for c in node.children:
                if c.type in ("name", "variable_name"):
                    name_node = c
                    break
        if name_node is not None:
            name = _text(name_node, source_bytes)
        params_node = node.child_by_field_name("parameters")
        if params_node is None:
            for c in node.children:
                if c.type == "formal_parameters":
                    params_node = c
                    break
        params: set[str] = set()
        if params_node is not None:
            for c in _walk(params_node):
                if c.type == "variable_name":
                    params.add(_norm_php(_text(c, source_bytes)))
        body = self.body_of(node)
        header_start, header_end = _signature_region(
            node, body, source_bytes, None)
        return FunctionInfo(
            id=fid, file=path, name=name, node_type=node.type,
            start=_line_start(node), end=_line_end(node),
            start_byte=node.start_byte, end_byte=node.end_byte,
            header_start=header_start, header_end=header_end,
            body_start_byte=body.start_byte if body else node.end_byte,
            body_end_byte=body.end_byte if body else node.end_byte,
            params=params, parent_id=parent_id, is_route=False)

    def _uses(self, node, source_bytes, skip_ids=None) -> set[str]:
        out: set[str] = set()
        skip = skip_ids or set()

        def rec(n):
            t = n.type
            if n.id in skip:
                return
            if t in self.function_types:
                return
            if t == "variable_name":
                out.add(_norm_php(_text(n, source_bytes)))
                return
            if t in ("member_access_expression", "nullsafe_member_access_expression"):
                obj = n.child_by_field_name("object")
                if obj is None and n.named_children:
                    obj = n.named_children[0]
                if obj is not None:
                    rec(obj)
                return
            if t == "member_call_expression":
                obj = n.child_by_field_name("object")
                if obj is None and n.named_children:
                    obj = n.named_children[0]
                if obj is not None:
                    rec(obj)
                args = n.child_by_field_name("arguments")
                if args is not None:
                    rec(args)
                return
            if t in ("name", "property_name") and n.parent is not None and n.parent.type in (
                    "function_call_expression", "member_call_expression",
                    "member_access_expression", "nullsafe_member_access_expression"):
                return
            if t in ("comment", "string", "string_content", "encapsed_string",
                     "integer", "float", "nowdoc", "heredoc"):
                if t in ("string", "encapsed_string", "heredoc"):
                    for c in n.children:
                        if c.type in ("variable_name", "subscript_expression",
                                      "member_access_expression"):
                            rec(c)
                return
            if t in ("subscript_expression", "scoped_property_access_expression"):
                base = n.named_children[0] if n.named_children else None
                if base is not None:
                    rec(base)
                for c in n.named_children[1:]:
                    rec(c)
                return
            for c in n.children:
                rec(c)

        rec(node)
        return out

    def _calls(self, node, source_bytes) -> list[CallInfo]:
        out: list[CallInfo] = []
        seen = set()

        def walk_calls(n, top=False):
            if not top and n.type in self.function_types:
                return
            if n.type in ("function_call_expression",
                          "member_call_expression",
                          "scoped_call_expression") and n.id not in seen:
                seen.add(n.id)
                if n.type == "function_call_expression":
                    fn = n.child_by_field_name("function")
                    if fn is None and n.named_children:
                        fn = n.named_children[0]
                    callee = _text(fn, source_bytes) if fn is not None else ""
                elif n.type == "member_call_expression":
                    obj = n.child_by_field_name("object")
                    name_node = n.child_by_field_name("name")
                    obj_txt = _text(obj, source_bytes) if obj is not None else ""
                    name_txt = _text(name_node, source_bytes) if name_node is not None else ""
                    callee = f"{obj_txt}->{name_txt}"
                else:
                    scope = n.child_by_field_name("scope")
                    name_node = n.child_by_field_name("name")
                    callee = (f"{_text(scope, source_bytes) if scope else ''}::"
                              f"{_text(name_node, source_bytes) if name_node else ''}")
                callee = re.sub(r"\s+", "", callee).lstrip("@\\")
                name, base = _callee_parts(callee)
                out.append(CallInfo(callee=callee, name=name, base=base,
                                    line=_line_start(n)))
            for c in n.children:
                walk_calls(c)

        walk_calls(node, True)
        return out

    def _collect_target(self, target, source_bytes, defs, writes, uses,
                        augmented=False):
        if target is None:
            return
        t = target.type
        if t == "variable_name":
            name = _norm_php(_text(target, source_bytes))
            if augmented:
                uses.add(name)
            defs.add(name)
        elif t in ("subscript_expression", "member_access_expression"):
            base = target.named_children[0] if target.named_children else None
            if base is not None:
                if base.type == "variable_name":
                    name = _norm_php(_text(base, source_bytes))
                    writes.add(name)
                    uses.add(name)
                else:
                    uses.update(self._uses(base, source_bytes))
            for c in target.named_children[1:]:
                uses.update(self._uses(c, source_bytes))
        elif t in ("list_literal", "array_creation_expression"):
            for c in target.named_children:
                self._collect_target(c, source_bytes, defs, writes, uses,
                                     augmented)

    def _skip_subtree(self, node, skip_ids: set[int]):
        if node is not None:
            for n in _walk(node):
                skip_ids.add(n.id)

    def extract_leaf(self, node, source_bytes):
        defs: set[str] = set()
        writes: set[str] = set()
        uses: set[str] = set()
        skip_ids: set[int] = set()
        calls = self._calls(node, source_bytes)

        for n in _walk_no_functions(node, self.function_types):
            if n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                self._collect_target(left, source_bytes, defs, writes, uses)
                self._skip_subtree(left, skip_ids)
            elif n.type in ("augmented_assignment_expression",
                            "reference_assignment_expression"):
                left = n.child_by_field_name("left")
                self._collect_target(left, source_bytes, defs, writes, uses,
                                     augmented=True)
                self._skip_subtree(left, skip_ids)
        uses.update(self._uses(node, source_bytes, skip_ids))

        # `const NAME = ...` / top-level constants bind names.
        if node.type == "const_declaration":
            for n in _walk(node):
                if n.type == "const_element":
                    txt = _text(n, source_bytes)
                    m = re.match(r"([A-Za-z_]\w*)\s*=", txt)
                    if m:
                        defs.add(m.group(1))

        # PHP calls with by-reference / state effects: curl_setopt mutates
        # the first argument handle, and file_put_contents/fwrite are state
        # writes we route through the shared-state pass.
        state_calls: set[str] = set()
        for c in calls:
            if c.name == "curl_setopt":
                args = re.search(r"\(\s*\$(\w+)", _text(
                    node, source_bytes))
                if args:
                    writes.add(args.group(1))
            if c.name in self.storage_calls:
                state_calls.add(c.name)
            if c.name in self.mutator_names and c.name in {
                    "array_push", "array_unshift", "array_pop", "array_shift"}:
                m = re.search(r"\(\s*\$(\w+)", _text(node, source_bytes))
                if m:
                    writes.add(m.group(1))
            if c.name == "file_put_contents":
                writes.add("__file_storage__")
        return {"defs": defs, "writes": writes, "uses": uses, "calls": calls,
                "state_calls": state_calls}

    def extract_header(self, node, header_nodes, source_bytes):
        defs: set[str] = set()
        writes: set[str] = set()
        uses: set[str] = set()
        calls: list[CallInfo] = []
        skip_ids: set[int] = set()
        if node.type == "foreach_statement":
            saw_as = False
            for c in node.children:
                if c.type == "as":
                    saw_as = True
                    continue
                if c.type == "compound_statement":
                    break
                if saw_as:
                    for n in _walk(c):
                        if n.type == "variable_name":
                            defs.add(_norm_php(_text(n, source_bytes)))
                    self._skip_subtree(c, skip_ids)
        if node.type == "catch_clause":
            param = node.child_by_field_name("name")
            if param is not None:
                for n in _walk(param):
                    if n.type == "variable_name":
                        defs.add(_norm_php(_text(n, source_bytes)))
                self._skip_subtree(param, skip_ids)
        for hn in header_nodes:
            for n in _walk(hn):
                if n.type == "assignment_expression":
                    left = n.child_by_field_name("left")
                    self._collect_target(left, source_bytes, defs, writes, uses)
                    self._skip_subtree(left, skip_ids)
                elif n.type in ("augmented_assignment_expression",
                                "reference_assignment_expression"):
                    left = n.child_by_field_name("left")
                    self._collect_target(left, source_bytes, defs, writes, uses,
                                         augmented=True)
                    self._skip_subtree(left, skip_ids)
            uses.update(self._uses(hn, source_bytes, skip_ids))
            calls.extend(self._calls(hn, source_bytes))
        return {"defs": defs, "writes": writes, "uses": uses, "calls": calls}


ADAPTERS = {"python": _PythonAdapter(), "javascript": _JsAdapter(),
            "php": _PhpAdapter()}


# ---------------------------------------------------------------------------
# File model construction


def _module_imports_python(model: FileModel) -> None:
    tree = model.tree
    app_dir = model.path.parent
    for node in tree.root_node.children:
        if node.type == "import_statement":
            names = []
            for child in node.named_children:
                if child.type == "aliased_import":
                    alias = child.child_by_field_name("alias")
                    mod = child.child_by_field_name("name")
                    if alias is None and child.named_children:
                        alias = child.named_children[-1]
                    if mod is None and child.named_children:
                        mod = child.named_children[0]
                    if alias is not None and mod is not None:
                        names.append((_text(alias, model.source_bytes),
                                      _text(mod, model.source_bytes)))
                elif child.type in ("dotted_name", "identifier"):
                    mod = _text(child, model.source_bytes)
                    names.append((mod.split(".")[0], mod))
            for local, mod in names:
                _register_import(model, node, local, app_dir, mod,
                                 direct_symbol=None)
        elif node.type == "import_from_statement":
            module_node = node.child_by_field_name("module_name")
            if module_node is None and node.named_children:
                module_node = node.named_children[0]
            mod = _text(module_node, model.source_bytes) if module_node else ""
            symbols = []
            for child in node.named_children:
                if child is module_node:
                    continue
                if child.type == "dotted_name":
                    symbols.append(_text(child, model.source_bytes))
                elif child.type == "aliased_import":
                    alias = child.child_by_field_name("alias")
                    nm = child.child_by_field_name("name")
                    if alias is None and child.named_children:
                        alias = child.named_children[-1]
                    if nm is None and child.named_children:
                        nm = child.named_children[0]
                    if alias is not None and nm is not None:
                        symbols.append((_text(nm, model.source_bytes),
                                        _text(alias, model.source_bytes)))
            for sym in symbols:
                if isinstance(sym, tuple):
                    orig, local = sym
                else:
                    orig = local = sym
                _register_import(model, node, local, app_dir, mod,
                                 direct_symbol=orig)


def _register_import(model: FileModel, node, local: str, app_dir: Path,
                     mod: str, direct_symbol: str | None) -> None:
    elem_id = model._import_node_elem.get(node.start_byte)
    if elem_id is not None:
        model.import_defs[local] = elem_id
    # Local sibling module? Only a module name without dots can be a file.
    root = mod.split(".")[0] if mod else ""
    candidate = None
    for cand in (app_dir / f"{root}.py", app_dir / root / "__init__.py"):
        if cand.is_file():
            candidate = cand
            break
    if candidate is not None:
        if direct_symbol:
            model.direct_funcs[local] = (candidate, direct_symbol)
            # Also allow module-qualified imports if present.
            model.module_aliases.setdefault(root, candidate)
        else:
            model.module_aliases[local] = candidate


def _module_imports_js(model: FileModel) -> None:
    app_dir = model.path.parent
    src = model.source
    for m in re.finditer(
            r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\("
            r"\s*['\"]([^'\"]+)['\"]\s*\)", src):
        local, mod = m.group(1), m.group(2)
        line = src[:m.start()].count("\n") + 1
        elem_id = _elem_covering_line(model, line)
        if elem_id is not None:
            model.import_defs[local] = elem_id
        if mod.startswith("./") or mod.startswith("../"):
            cand = (app_dir / mod)
            if not cand.suffix:
                cand = cand.with_suffix(".js")
            if cand.is_file():
                model.module_aliases[local] = cand.resolve()
    # Destructured require is common in normal Node code; support it without
    # pretending every pattern is covered.
    for m in re.finditer(
            r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['\"]"
            r"(\./[^'\"]+)['\"]\s*\)", src):
        names = [n.strip().split(":")[-1].strip() for n in m.group(1).split(",")
                 if n.strip()]
        mod = m.group(2)
        cand = (app_dir / mod)
        if not cand.suffix:
            cand = cand.with_suffix(".js")
        if cand.is_file():
            line = src[:m.start()].count("\n") + 1
            elem_id = _elem_covering_line(model, line)
            for local in names:
                if elem_id is not None:
                    model.import_defs[local] = elem_id
                model.direct_funcs[local] = (cand.resolve(), local)


def _module_includes_php(model: FileModel) -> None:
    app_dir = model.path.parent
    src = model.source
    pattern = re.compile(
        r"(?:require|include)(?:_once)?\s*\(?\s*__DIR__\s*\.\s*"
        r"['\"]/([^'\"]+)['\"]")
    for m in pattern.finditer(src):
        rel = m.group(1)
        cand = (app_dir / rel).resolve()
        if cand.is_file():
            model.required_files.append(cand)
            line_start = src[:m.start()].count("\n") + 1
            line_end = src[:m.end()].count("\n") + 1
            model.include_lines.append((line_start, line_end, cand))
    # Extra include forms for completeness (relative literal path).
    for m in re.finditer(
            r"(?:require|include)(?:_once)?\s*\(?\s*['\"]([^'\"]+\.php)['\"]",
            src):
        rel = m.group(1)
        cand = (app_dir / rel).resolve()
        if cand.is_file() and cand not in model.required_files:
            model.required_files.append(cand)
            line_start = src[:m.start()].count("\n") + 1
            line_end = src[:m.end()].count("\n") + 1
            model.include_lines.append((line_start, line_end, cand))


def _elem_covering_line(model: FileModel, line: int) -> int | None:
    best = None
    for elem in model.elems:
        if elem.start <= line <= elem.end:
            if best is None or (elem.end - elem.start) < (
                    model.elems_by_id[best].end - model.elems_by_id[best].start):
                best = elem.id
    return best


def build_file_model(path: Path, adapter=None) -> FileModel:
    path = Path(path)
    lang = lang_of_suffix(path.suffix)
    adapter = adapter or ADAPTERS[lang]
    source_bytes = path.read_bytes()
    source = source_bytes.decode("utf-8", "replace")
    lines = source.splitlines()
    parser = Parser(_language(_parser_language(path.suffix)))
    tree = parser.parse(source_bytes)
    model = FileModel(path=path, lang=lang, source_bytes=source_bytes,
                      source=source, lines=lines, tree=tree)
    model._import_node_elem = {}  # type: ignore[attr-defined]

    # First pass: assign function ids and records, using parent stack.
    func_by_node = {}
    next_fid = 0

    def assign_functions(node, parent_fid):
        nonlocal next_fid
        if node.type in adapter.function_types:
            fid = next_fid
            next_fid += 1
            info = adapter.function_info(node, parent_fid, source_bytes, path, fid)
            model.funcs[fid] = info
            model.funcs_by_name.setdefault(info.name, []).append(fid)
            func_by_node[node.id] = info
            for child in node.children:
                assign_functions(child, fid)
            return
        for child in node.children:
            assign_functions(child, parent_fid)

    assign_functions(tree.root_node, None)

    # Second pass: statements, controls, imports.
    next_eid = 0
    func_stack: list[int | None] = [None]
    control_stack: list[int] = []

    def contains_function(node):
        return any(n.type in adapter.function_types for n in _walk(node))

    def add_elem(kind, node, start, end, data, func_id, controls):
        nonlocal next_eid
        eid = next_eid
        next_eid += 1
        elem = Elem(
            id=eid, file=path, kind=kind, node=node,
            start=start, end=end,
            start_byte=node.start_byte if node is not None else 0,
            end_byte=node.end_byte if node is not None else 0,
            text=_text(node, source_bytes) if node is not None else "",
            defs=set(data.get("defs", set())),
            writes=set(data.get("writes", set())),
            uses=set(data.get("uses", set())),
            calls=list(data.get("calls", [])),
            func_id=func_id, controls=tuple(controls),
            state_calls=set(data.get("state_calls", set())),
        )
        model.elems.append(elem)
        model.elems_by_id[eid] = elem
        return eid

    def visit(node, func_id):
        t = node.type
        if t in adapter.function_types:
            info = func_by_node.get(node.id)
            if info is None:
                return
            for child in node.children:
                # Signature and body are traversed; children outside the body
                # (decorators, parameter default expressions) have no sink
                # statements to record.
                visit(child, info.id)
            return

        if t in adapter.control_types:
            body = adapter.body_of(node)
            header_start, header_end = _header_region(node, body, source_bytes)
            header_nodes = []
            if body is not None:
                for c in node.children:
                    if c.start_byte >= body.start_byte:
                        break
                    if c.type != "comment":
                        header_nodes.append(c)
            else:
                header_nodes = [node]
            data = adapter.extract_header(node, header_nodes, source_bytes)
            # Empty `else` headers add no condition; still record their line
            # so a branch assignment's control chain can point at it.
            eid = add_elem("control", node, header_start, header_end, data,
                           func_id, control_stack)
            control_stack.append(eid)
            for child in node.children:
                visit(child, func_id)
            control_stack.pop()
            return

        if t in adapter.leaf_types:
            data = adapter.extract_leaf(node, source_bytes)
            kind = "import" if t in {
                "import_statement", "import_from_statement"} else "stmt"
            eid = add_elem(kind, node, _line_start(node), _line_end(node),
                           data, func_id, control_stack)
            if t in ("import_statement", "import_from_statement"):
                model._import_node_elem[node.start_byte] = eid
            # A statement can contain a nested function (a route registration
            # wraps its handler; a call can take an arrow callback).  Record
            # the outer statement for the case where it *is* the sink, then
            # descend so the nested handler gets its own function scope.
            for child in node.children:
                visit(child, func_id)
            return

        # `const` in PHP is a declaration node, not an expression statement.
        if t in {"const_declaration", "use_declaration"}:
            data = adapter.extract_leaf(node, source_bytes)
            add_elem("stmt", node, _line_start(node), _line_end(node), data,
                     func_id, control_stack)
            return

        for child in node.children:
            visit(child, func_id)

    visit(tree.root_node, None)

    if lang == "python":
        _module_imports_python(model)
    elif lang == "javascript":
        _module_imports_js(model)
    elif lang == "php":
        _module_includes_php(model)
    return model


# ---------------------------------------------------------------------------
# Cross-file backward slice builder


@dataclass
class DataflowContext:
    path: Path
    label: str
    slice: CodeSlice


@dataclass
class DataflowResult:
    primary: CodeSlice
    contexts: list[DataflowContext] = field(default_factory=list)
    unresolved_calls: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def render(self) -> str:
        return self.primary.render()


class _Builder:
    def __init__(self, strip: bool = True):
        self.strip = strip
        self.models: dict[Path, FileModel] = {}
        self.model_errors: dict[Path, str] = {}
        self.included: dict[tuple[Path, int], set[str]] = {}
        self.guard_regions: dict[Path, list[tuple[int, int, str]]] = {}
        self.extra_regions: dict[Path, list[tuple[int, int, str]]] = {}
        self.expanded_funcs: set[tuple[Path, int]] = set()
        self.state_done: set[tuple[Path, str]] = set()
        self.file_state_done: set[Path] = set()
        self.callers_done: set[tuple[Path, int, Path, int]] = set()
        self.sink_keys: set[tuple[Path, int]] = set()
        self.unresolved: set[str] = set()
        self.unresolved_counts: dict[str, int] = {}
        self.notes: list[str] = []
        self.stats = {
            "elements_included": 0,
            "functions_expanded": 0,
            "files_touched": 0,
        }
        self.primary_path: Path | None = None

    def model(self, path: Path) -> FileModel | None:
        path = Path(path).resolve()
        if path in self.models:
            return self.models[path]
        if path in self.model_errors:
            return None
        if not path.is_file():
            self.model_errors[path] = "file not found"
            return None
        try:
            model = build_file_model(path)
        except Exception as exc:  # noqa: BLE001
            self.model_errors[path] = f"{type(exc).__name__}: {exc}"
            return None
        self.models[path] = model
        return model

    # -- inclusion bookkeeping ------------------------------------------------

    def include_elem(self, model: FileModel, elem: Elem, reason: str) -> bool:
        key = (model.path, elem.id)
        if key in self.included:
            self.included[key].add(reason)
            return False
        self.included[key] = {reason}
        self.stats["elements_included"] += 1
        return True

    def include_region(self, path: Path, start: int, end: int, reason: str):
        path = Path(path).resolve()
        self.extra_regions.setdefault(path, []).append((start, end, reason))

    def include_signature(self, model: FileModel, func: FunctionInfo,
                          reason: str):
        self.include_region(model.path, func.header_start, func.header_end,
                            reason)

    # -- call resolution ------------------------------------------------------

    def resolve_call(self, model: FileModel, call: CallInfo
                     ) -> tuple[FileModel, FunctionInfo] | None:
        # Module-qualified call: policy.selectTarget / url_policy.select_target
        if call.base:
            root = call.base.split(".")[-1]
            target = model.module_aliases.get(root)
            if target is not None:
                target_model = self.model(target)
                if target_model is not None:
                    fn = target_model.func_named(call.name)
                    if fn is not None:
                        return target_model, fn
        # Directly imported symbol: from mod import fn
        if call.base == "" and call.name in model.direct_funcs:
            target, symbol = model.direct_funcs[call.name]
            target_model = self.model(target)
            if target_model is not None:
                fn = target_model.func_named(symbol)
                if fn is not None:
                    return target_model, fn
        # Same-file function (including nested helpers).
        if call.base == "":
            fn = model.func_named(call.name)
            if fn is not None:
                return model, fn
        # PHP: functions from required/ included files are global.
        if model.lang == "php":
            for req in model.required_files:
                req_model = self.model(req)
                if req_model is None:
                    continue
                fn = req_model.func_named(call.name)
                if fn is not None:
                    return req_model, fn
        return None

    # -- slicing core ---------------------------------------------------------

    def _find_sink_elem(self, model: FileModel, line: int) -> Elem | None:
        covering = model.elems_covering_line(line)
        if not covering:
            return None
        # Prefer the narrowest statement; control headers cover only their
        # header lines, so a sink inside a `with` header is still selectable.
        return min(covering, key=lambda e: (e.end - e.start,
                                            e.kind != "stmt"))

    def _find_defs(self, model: FileModel, elem: Elem, name: str
                   ) -> list[tuple[FileModel, Elem, str]]:
        out: list[tuple[FileModel, Elem, str]] = []
        # Enclosing function scopes, innermost first.
        func_ids = model.enclosing_func_ids(elem.func_id)
        for depth, fid in enumerate(func_ids):
            func = model.funcs[fid]
            if name in func.params:
                return out
            candidates = []
            for other in model.elems_in_func(fid):
                if other.id == elem.id:
                    continue
                if other.start_byte >= elem.start_byte:
                    continue
                if name in other.defs or name in other.writes:
                    candidates.append(other)
            if candidates:
                reason = f"data dependence on {name}"
                out.extend((model, o, reason) for o in candidates)
                return out
        # Module-level definitions/constants are lexically resolved up to the
        # outermost function containing this element (module assignments after
        # the function are not constants in scope).  PHP request-global
        # bootstrap assignments are the deliberate exception: D4's dispatcher
        # decodes php://input into $GLOBALS after its handler definitions.
        if elem.func_id is not None:
            outermost = model.funcs[model.enclosing_func_ids(elem.func_id)[-1]]
            limit_byte = outermost.start_byte
        else:
            limit_byte = elem.start_byte
        request_globals = {"GLOBALS", "_SERVER", "_GET", "_POST", "_REQUEST",
                           "_ENV", "_COOKIE", "_FILES", "_SESSION"}
        for other in model.elems:
            if other.func_id is not None:
                continue
            if name not in other.defs and name not in other.writes:
                continue
            if other.start_byte >= limit_byte:
                if not (model.lang == "php" and name in request_globals):
                    continue
            out.append((model, other, f"module value {name}"))
        return out

    def _control_has_early_exit(self, model: FileModel, control: Elem) -> bool:
        """True when the control node directly contains an early-exit leaf.

        Uses AST node types of statement elements in the same function rather
        than searching the source text, so a string literal containing
        ``return`` or a nested function's return does not count.
        """
        node = control.node
        if node is None:
            return False
        early = {"return_statement", "raise_statement", "throw_statement",
                 "throw_expression"}
        for elem in model.elems:
            if elem.kind != "stmt":
                continue
            if elem.func_id != control.func_id:
                continue
            if elem.start_byte < node.start_byte or elem.end_byte > node.end_byte:
                continue
            if elem.node is not None and elem.node.type in early:
                return True
        return False

    def _preceding_guards(self, model: FileModel, elem: Elem
                          ) -> list[Elem]:
        """Early-exit guards dominating ``elem`` in its scope chain.

        Within the element's function, an `if`/`try`/loop whose body contains
        return/raise/throw and whose whole region ends before the element is a
        control dependence of every later statement: execution only reaches
        the sink if that guard did not exit.  For an element inside a nested
        callback/closure, the same scan runs in each enclosing function up to
        the point where the nested function is created (a guard in the route
        handler before `new Promise(() => ...)` still dominates the callback).
        """
        if elem.func_id is None:
            return []
        guards = []
        seen = set()
        child_start = None
        for fid in model.enclosing_func_ids(elem.func_id):
            limit = elem.start_byte if fid == elem.func_id else child_start
            if limit is None:
                continue
            for other in model.elems_in_func(fid):
                if other.kind != "control" or other.id in seen:
                    continue
                node = other.node
                if node is None:
                    continue
                # The control must finish before the guarded code starts.
                if node.end_byte > limit:
                    continue
                if node.type not in {
                        "if_statement", "for_statement",
                        "for_in_statement", "while_statement",
                        "foreach_statement", "try_statement",
                        "catch_clause", "else_clause", "elif_clause",
                        "else_if_clause", "do_statement"}:
                    continue
                if not self._control_has_early_exit(model, other):
                    continue
                guards.append(other)
                seen.add(other.id)
            child_start = model.funcs[fid].start_byte
        return guards

    def _full_control_region(self, model: FileModel, control: Elem
                             ) -> tuple[int, int]:
        node = control.node
        if node is None:
            return control.start, control.end
        return _line_start(node), _line_end(node)

    def _include_control(self, model: FileModel, control: Elem, reason: str):
        self.include_elem(model, control, reason)
        for cid in control.controls:
            parent = model.elems_by_id.get(cid)
            if parent is not None:
                self.include_elem(model, parent, "enclosing branch condition")

    def _include_guard(self, model: FileModel, guard: Elem, reason: str):
        # Render the complete guard statement (condition + early exit) so the
        # model can see that the guard rejects rather than merely transforming
        # a value, while only the header's variables drive data dependences.
        start, end = self._full_control_region(model, guard)
        self.include_region(model.path, start, end, reason)
        self.include_elem(model, guard, reason)
        for cid in guard.controls:
            parent = model.elems_by_id.get(cid)
            if parent is not None:
                self.include_elem(model, parent, "enclosing branch condition")
        # Header calls (e.g. is_public_authority(host)) are resolved.
        self._process_calls(model, guard, f"guard call at line {guard.start}")

    def _process_calls(self, model: FileModel, elem: Elem, reason: str):
        for call in elem.calls:
            if call.name in {
                    "blocked", "blocked_body", "sink_error", "send", "ok",
                    "ok_body", "out_json", "_ok", "_blocked", "jsonify",
                    "print", "error", "len", "str", "int", "float", "bool",
                    "isinstance", "range", "list", "dict", "set", "Promise",
                    "URL", "Number", "String", "Boolean", "Array", "Object"}:
                continue
            resolved = self.resolve_call(model, call)
            if resolved is None:
                # Record every processed call that was not expanded.  The
                # prompt note reports the total; the stats dict carries the
                # names so a slice audit can separate external library calls
                # from unresolved application functions.
                name = call.callee or call.name
                self.unresolved_counts[name] = self.unresolved_counts.get(name, 0) + 1
                root = call.base.split(".")[-1] if call.base else ""
                if root and root in model.module_aliases:
                    self.unresolved.add(call.callee)
                continue
            target_model, fn = resolved
            if not fn.name:
                continue
            self._expand_function(target_model, fn, reason)

    def _expand_function(self, model: FileModel, func: FunctionInfo,
                         reason: str):
        key = (model.path, func.id)
        if key in self.expanded_funcs:
            return
        self.expanded_funcs.add(key)
        self.stats["functions_expanded"] += 1
        self.include_signature(model, func, f"signature of {func.name}()")
        elems = model.elems_in_func(func.id)
        if not elems:
            return
        # Start from returns, outbound sink calls, and writes to shared state
        # inside this helper.  Backward closure finds the chain feeding them.
        starts: list[tuple[Elem, str]] = []
        for e in elems:
            if e.kind == "stmt" and e.text.lstrip().startswith("return"):
                starts.append((e, f"return in {func.name}()"))
            elif any(c.name in {
                    "get", "post", "put", "request", "urlopen", "urlretrieve",
                    "getJson", "fetch", "getJSON"} for c in e.calls) and any(
                    tok in e.text for tok in (
                        "requests.", "httpx.", "urllib.", "fetch(", "http.get",
                        "http.request", "file_get_contents", "curl_exec",
                        "curl_init")):
                starts.append((e, f"sink path in {func.name}()"))
            elif self._is_state_write(model, e):
                starts.append((e, f"state write in {func.name}()"))
        if not starts:
            # A helper whose body is a single expression (arrow function).
            starts = [(e, f"body of {func.name}()") for e in elems[:1]]
        queue: list[tuple[FileModel, Elem]] = []
        for e, r in starts:
            if self.include_elem(model, e, r):
                queue.append((model, e))
        # Preceding guards inside the helper (e.g. prepare_target returns None
        # before returning the URL; canonical_target checks scheme before
        # comparing the host).
        for e, _r in starts:
            for guard in self._preceding_guards(model, e):
                self._include_guard(model, guard,
                                    f"early-exit guard [{guard.start}-{guard.end}]")
                queue.append((model, guard))
        self._drain_queue(queue)
        # Shared state: when this helper is a storage module (or the helper's
        # body writes module state), bring in sibling writer functions.
        self._include_state_writers(model)

    def _include_callers_of(self, target_model: FileModel, func: FunctionInfo,
                            reason: str) -> list[tuple[FileModel, Elem]]:
        """Add call sites of ``func`` in the primary file (or its module).

        A helper that reaches the sink through a parameter can only be judged
        with the caller's request input visible; a state writer can only be
        judged with the request route that enqueues the value.  Only the call
        statement and its backward slice are added, not the caller body.
        """
        queue: list[tuple[FileModel, Elem]] = []
        scan_models: list[FileModel] = []
        if self.primary_path is not None and self.primary_path in self.models:
            scan_models.append(self.models[self.primary_path])
        if target_model not in scan_models and target_model.path == (
                self.primary_path or target_model.path):
            scan_models.append(target_model)
        if target_model not in scan_models and len(self.models) <= 2:
            scan_models.append(target_model)
        for model in scan_models:
            for elem in model.elems:
                if elem.kind != "stmt":
                    continue
                if elem.func_id is None:
                    # Module-level dispatch (e.g. PHP's route table) is not a
                    # request source; route functions themselves are handled
                    # by the sink slice, not as callers.
                    continue
                if model.path == target_model.path and elem.func_id == func.id:
                    continue
                matched = False
                for call in elem.calls:
                    resolved = self.resolve_call(model, call)
                    if (resolved is not None
                            and resolved[0].path == target_model.path
                            and resolved[1].id == func.id):
                        matched = True
                        break
                if not matched:
                    continue
                key = (model.path, elem.id, target_model.path, func.id)
                if key in self.callers_done:
                    continue
                self.callers_done.add(key)
                if elem.func_id is not None:
                    caller = model.funcs[elem.func_id]
                    if caller.end - caller.start <= 220:
                        self.include_signature(
                            model, caller,
                            f"caller {caller.name}() of {func.name}()")
                if self.include_elem(
                        model, elem,
                        f"caller site of {func.name}() ({reason})"):
                    queue.append((model, elem))
        return queue

    def _is_state_write(self, model: FileModel, elem: Elem) -> bool:
        if elem.state_calls:
            return True
        if not elem.writes:
            return False
        for name in elem.writes:
            if name == "__file_storage__":
                return True
            # Module-level variable written by a nested function.
            for other in model.elems:
                if other.func_id is None and name in other.defs:
                    return True
        return False

    def _include_state_writers(self, model: FileModel,
                               extra_names: set[str] | None = None):
        # Find functions in this file that write module state; include their
        # state-writing elements (and their backward closure) so the stored
        # value's source is visible.  Only do this for functions that are not
        # response helpers and only when the state overlaps the current slice.
        module_defs = {name for e in model.elems
                       if e.func_id is None for name in e.defs}
        state_names: set[str] = set(extra_names or ())
        for (path, eid), _reasons in list(self.included.items()):
            if path != model.path:
                continue
            elem = model.elems_by_id.get(eid)
            if elem is None:
                continue
            if elem.writes:
                state_names.update(elem.writes)
        state_names.discard("__file_storage__")
        # Only names defined at module level are shared state.  A local
        # curl handle or parsed variable marked as mutated is not state.
        state_names = {n for n in state_names if n in module_defs}
        # File-backed helpers: if any included element calls a storage helper
        # (e.g. d4_jobs_read -> d4_jobs_file), treat writes to file storage as
        # the same state.
        file_backed = False
        for (path, eid) in self.included:
            if path != model.path or (path, eid) in self.sink_keys:
                continue
            inc = model.elems_by_id.get(eid)
            if inc is None:
                continue
            if "__file_storage__" in inc.writes or any(
                    c.name in {"file_get_contents", "file_put_contents",
                               "fwrite", "fputs", "readfile"}
                    for c in inc.calls):
                file_backed = True
                break
        if file_backed and model.path in self.file_state_done:
            file_backed = False
        if file_backed:
            self.file_state_done.add(model.path)
        new_state_names = {n for n in state_names
                           if (model.path, n) not in self.state_done}
        for n in new_state_names:
            self.state_done.add((model.path, n))
        state_names = new_state_names
        if not state_names and not file_backed:
            return
        queue: list[tuple[FileModel, Elem]] = []
        caller_queue: list[tuple[FileModel, Elem]] = []
        for func in model.funcs.values():
            if func.parent_id is not None:
                continue
            for elem in model.elems_in_func(func.id):
                match = bool(elem.writes & state_names)
                if file_backed and (elem.state_calls & {
                        "file_put_contents", "fwrite", "fputs"} or
                        "__file_storage__" in elem.writes):
                    match = True
                if not match:
                    continue
                self.include_signature(model, func,
                                       f"signature of {func.name}()")
                if self.include_elem(model, elem,
                                     f"shared-state write in {func.name}()"):
                    queue.append((model, elem))
                for other in model.elems_in_func(func.id):
                    if other.kind == "stmt" and other.text.lstrip().startswith(
                            "return"):
                        if self.include_elem(model, other,
                                             f"return in {func.name}()"):
                            queue.append((model, other))
                    for guard in self._preceding_guards(model, other):
                        if guard.id == elem.id:
                            continue
                        self._include_guard(
                            model, guard,
                            f"early-exit guard [{guard.start}-{guard.end}]")
                        queue.append((model, guard))
                caller_queue.extend(self._include_callers_of(
                    model, func, "shared-state writer"))
        self._drain_queue(queue)
        if caller_queue:
            self._drain_queue(caller_queue)

    def _drain_queue(self, queue: list[tuple[FileModel, Elem]]):
        while queue:
            model, elem = queue.pop(0)
            self._process_element(model, elem, queue)

    def _process_element(self, model: FileModel, elem: Elem,
                         queue: list[tuple[FileModel, Elem]]):
        # Control dependencies of this element.
        for cid in elem.controls:
            control = model.elems_by_id.get(cid)
            if control is None:
                continue
            if self.include_elem(model, control,
                                 f"control dependence at line {control.start}"):
                queue.append((model, control))
        # Preceding early-exit guards that dominate this statement.
        for guard in self._preceding_guards(model, elem):
            gstart, gend = self._full_control_region(model, guard)
            # Only include a guard once; register its region even when the
            # header elem was already included.
            reason = f"early-exit guard [{gstart}-{gend}]"
            self.include_region(model.path, gstart, gend, reason)
            if self.include_elem(model, guard, reason):
                queue.append((model, guard))
            for cid in guard.controls:
                parent = model.elems_by_id.get(cid)
                if parent is not None and self.include_elem(
                        model, parent, "enclosing branch condition"):
                    queue.append((model, parent))
        # Data dependences of every variable this element reads.
        for name in sorted(elem.uses):
            if not name or name in {"self", "this", "true", "false", "null",
                                    "None", "True", "False", "undefined",
                                    "nil"}:
                continue
            found = self._find_defs(model, elem, name)
            for dep_model, dep, reason in found:
                if self.include_elem(dep_model, dep, reason):
                    queue.append((dep_model, dep))
            # Shared mutable state: writers of a module-level container.
            for dep_model, dep, _reason in found:
                if dep.func_id is None and dep.defs and name in dep.defs:
                    self._include_state_writers(dep_model, {name})
        # Inter-procedural calls on this chain.
        self._process_calls(model, elem, f"call from line {elem.start}")

    def slice(self, path: Path, line: int,
              include_functions: list[str] | None = None,
              include_values: list[str] | None = None) -> DataflowResult:
        path = Path(path).resolve()
        self.primary_path = path
        model = self.model(path)
        if model is None:
            empty = CodeSlice(file=str(path), focus_line=line, source_lines=[])
            return DataflowResult(primary=empty, notes=[
                f"dataflow slicer could not parse {path.name}: "
                f"{self.model_errors.get(path, 'unknown error')}"])
        sink = self._find_sink_elem(model, line)
        if sink is None:
            # Fallback: no statement node covers the line.  Build a small
            # window so the caller still gets a visible, labelled result.
            start = max(1, line - 12)
            end = min(len(model.lines), line + 12)
            self.include_region(path, start, end, "no statement covers sink line")
            self.notes.append("no statement AST node covers the flagged line; "
                              "fell back to a 25-line window")
        else:
            self.sink_keys.add((model.path, sink.id))
            self.include_elem(model, sink, f"sink statement at line {sink.start}")
            # Enclosing function signatures (route handler plus nested helper).
            func_ids = model.enclosing_func_ids(sink.func_id)
            for fid in func_ids:
                func = model.funcs[fid]
                # Include signatures of enclosing route/nearby functions; skip
                # a huge container (e.g. createApp wrapping 30 route arrows).
                if (func.end - func.start) > 220 and fid != func_ids[0]:
                    continue
                self.include_signature(model, func,
                                       f"signature of {func.name}()")
            queue = [(model, sink)]
            if sink.func_id is not None:
                queue.extend(self._include_callers_of(
                    model, model.funcs[sink.func_id], "sink helper"))
            self._drain_queue(queue)

        # Ask-back from the LLM judge: include named functions/constants.
        for fname in include_functions or []:
            clean = fname.split("(")[0].strip()
            fn = model.func_named(clean)
            if fn is not None:
                self.include_signature(model, fn,
                                       f"requested by the judge: {fname}")
                elems = model.elems_in_func(fn.id)
                queue = []
                for e in elems:
                    if e.kind == "stmt" and (e.text.lstrip().startswith("return")
                                             or self._is_state_write(model, e)):
                        if self.include_elem(model, e, f"requested by the judge: {fname}"):
                            queue.append((model, e))
                if not queue and elems:
                    self.include_elem(model, elems[0], f"requested by the judge: {fname}")
                    queue.append((model, elems[0]))
                self._drain_queue(queue)
            else:
                resolved = None
                for alias, target in model.module_aliases.items():
                    tm = self.model(target)
                    if tm is not None:
                        cand = tm.func_named(clean)
                        if cand is not None:
                            resolved = (tm, cand)
                            break
                if resolved is not None:
                    self._expand_function(resolved[0], resolved[1],
                                          f"requested by the judge: {fname}")
                else:
                    self.notes.append(
                        f"judge asked for {fname!r}, which is not a module-level "
                        f"function in this file")
        for vname in include_values or []:
            found = False
            for other in model.elems:
                if other.func_id is None and vname in other.defs:
                    self.include_elem(model, other,
                                      f"requested by the judge: {vname}")
                    queue = [(model, other)]
                    for e in model.elems_in_func(other.func_id) if other.func_id is not None else []:
                        pass
                    self._drain_queue(queue)
                    found = True
            if not found:
                self.notes.append(
                    f"judge asked for value {vname!r}, which is not defined at "
                    f"module level in this file")

        # Build per-file slices.
        all_paths = sorted({p for p, _ in self.included} |
                           {p for p in self.extra_regions}
                           | {p for p in self.guard_regions})
        primary = self._render_file_slice(model, path)
        contexts: list[DataflowContext] = []
        for p in all_paths:
            if p == path:
                continue
            other_model = self.models.get(p)
            if other_model is None:
                continue
            # Include PHP require/include lines in the route file when its
            # helper is actually used.
            cs = self._render_file_slice(other_model, p)
            if cs.line_count() == 0:
                continue
            contexts.append(DataflowContext(
                path=p, label=f"{p.name} (backward dataflow slice)", slice=cs))
        # Ensure include lines in primary file appear when helpers are used.
        if model.lang == "php" and contexts:
            for s, e, cand in model.include_lines:
                if any(ctx.path == cand.resolve() for ctx in contexts):
                    self.include_region(path, s, e,
                                        f"import {cand.name}")
            primary = self._render_file_slice(model, path)

        self.unresolved = {u for u in self.unresolved if u}
        unresolved_sites = sum(self.unresolved_counts.values())
        if unresolved_sites:
            self.notes.append(
                f"external/dynamic calls not expanded: {unresolved_sites} "
                f"call site(s)")
        if self.unresolved:
            self.notes.append(
                "module-qualified calls the dataflow slicer did not expand: "
                + ", ".join(sorted(self.unresolved)[:12]))
        total_code = sum(
            1 for _ in model.lines)
        self.stats["primary_code_lines"] = total_code
        self.stats["files_touched"] = len(all_paths)
        self.stats["unresolved_call_sites"] = unresolved_sites
        self.stats["unresolved_calls"] = dict(sorted(
            self.unresolved_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:20])
        return DataflowResult(
            primary=primary, contexts=contexts,
            unresolved_calls=sorted(self.unresolved),
            notes=self.notes, stats=self.stats)

    # -- rendering ------------------------------------------------------------

    def _render_file_slice(self, model: FileModel, path: Path) -> CodeSlice:
        path = Path(path).resolve()
        try:
            if model.lang == "python":
                from ssrefuse.slicing import strip_annotations
                rendered_lines, removed = strip_annotations(model.source)
            elif model.lang == "javascript":
                from ssrefuse.slicing_js import strip_annotations
                rendered_lines, removed = strip_annotations(model.source)
            elif model.lang == "php":
                from ssrefuse.slicing_php import strip_annotations
                rendered_lines, removed = strip_annotations(model.source)
            else:  # pragma: no cover
                rendered_lines, removed = model.lines, {}
        except Exception:  # noqa: BLE001 - a stripping failure must not hide code
            rendered_lines, removed = model.lines, {}

        events: list[tuple[int, int, str]] = []
        for (p, eid), reasons in self.included.items():
            if p != path:
                continue
            elem = model.elems_by_id.get(eid)
            if elem is None:
                continue
            label = "; ".join(sorted(reasons))
            events.append((elem.start, elem.end, label))
        for (s, e, label) in self.extra_regions.get(path, []):
            events.append((s, e, label))
        for (s, e, label) in self.guard_regions.get(path, []):
            events.append((s, e, label))
        if not events:
            return CodeSlice(file=str(path), focus_line=0, source_lines=rendered_lines,
                             stripped=self.strip, removed=removed)
        events.sort(key=lambda x: (x[0], -x[1]))
        merged: list[tuple[int, int, set[str]]] = []
        for s, e, label in events:
            s = max(1, s)
            e = min(len(rendered_lines), e)
            if s > e:
                continue
            labels = {part for part in label.split("; ") if part}
            if merged and s <= merged[-1][1]:
                ms, me, ml = merged[-1]
                ml.update(labels)
                merged[-1] = (ms, max(me, e), ml)
            else:
                merged.append((s, e, labels))
        regions = [(s, e, "; ".join(sorted(labels))) for s, e, labels in merged]
        focus = self._focus_line if path == self.primary_path else 0
        return CodeSlice(
            file=str(path), focus_line=focus or 0, regions=regions,
            unresolved_calls=[], notes=[],
            source_lines=rendered_lines, stripped=self.strip, removed=removed)

    @property
    def _focus_line(self) -> int:
        return getattr(self, "focus_line_value", 0)


def slice_dataflow(path: str | Path, line: int, strip: bool = True,
                   include_functions: list[str] | None = None,
                   include_values: list[str] | None = None) -> DataflowResult:
    """Return the backward dataflow slice for ``line`` in ``path``."""
    builder = _Builder(strip=strip)
    builder.focus_line_value = line
    return builder.slice(Path(path), line,
                         include_functions=include_functions,
                         include_values=include_values)
