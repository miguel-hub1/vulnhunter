"""AST parsing utilities for VulnHunter."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Any


@dataclass
class CodeContext:
    """Context information about a code location."""

    file_path: Path
    line_number: int
    column: int
    end_line: Optional[int] = None
    end_column: Optional[int] = None
    function_name: Optional[str] = None
    class_name: Optional[str] = None
    code_snippet: str = ""
    node_type: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def location(self) -> str:
        """Return formatted location string."""
        return f"{self.file_path}:{self.line_number}:{self.column}"


@dataclass
class FunctionInfo:
    """Information about a function in the code."""

    name: str
    line_number: int
    end_line: int
    args: list[str]
    decorators: list[str]
    is_async: bool
    class_name: Optional[str] = None


@dataclass
class CallInfo:
    """Information about a function call."""

    name: str
    full_name: str  # e.g., os.system, subprocess.run
    line_number: int
    column: int
    args: list[str]
    kwargs: dict[str, str]
    context: Optional[CodeContext] = None


class CodeParser:
    """Parse Python code and extract relevant information."""

    def __init__(self, content: str, file_path: Optional[Path] = None):
        self.content = content
        self.file_path = file_path or Path("<unknown>")
        self.lines = content.splitlines()
        self._tree: Optional[ast.AST] = None
        self._parse_error: Optional[str] = None

    @property
    def tree(self) -> Optional[ast.AST]:
        """Lazily parse and return AST."""
        if self._tree is None and self._parse_error is None:
            try:
                self._tree = ast.parse(self.content)
            except SyntaxError as e:
                self._parse_error = str(e)
        return self._tree

    @property
    def is_valid(self) -> bool:
        """Check if the code is valid Python."""
        return self.tree is not None

    def get_line(self, line_number: int) -> str:
        """Get a specific line (1-indexed)."""
        if 1 <= line_number <= len(self.lines):
            return self.lines[line_number - 1]
        return ""

    def get_lines(self, start: int, end: int) -> list[str]:
        """Get a range of lines (1-indexed, inclusive)."""
        start_idx = max(0, start - 1)
        end_idx = min(len(self.lines), end)
        return self.lines[start_idx:end_idx]

    def find_functions(self) -> list[FunctionInfo]:
        """Find all function definitions in the code."""
        if not self.tree:
            return []

        functions: list[FunctionInfo] = []

        class FunctionVisitor(ast.NodeVisitor):
            def __init__(self, outer: CodeParser):
                self.outer = outer
                self.current_class: Optional[str] = None

            def visit_ClassDef(self, node: ast.ClassDef) -> None:
                old_class = self.current_class
                self.current_class = node.name
                self.generic_visit(node)
                self.current_class = old_class

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                self._add_function(node, is_async=False)
                self.generic_visit(node)

            def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
                self._add_function(node, is_async=True)
                self.generic_visit(node)

            def _add_function(
                self, node: ast.FunctionDef | ast.AsyncFunctionDef, is_async: bool
            ) -> None:
                args = [arg.arg for arg in node.args.args]
                decorators = []
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Name):
                        decorators.append(dec.id)
                    elif isinstance(dec, ast.Attribute):
                        decorators.append(ast.unparse(dec))
                    elif isinstance(dec, ast.Call):
                        if isinstance(dec.func, ast.Name):
                            decorators.append(dec.func.id)
                        elif isinstance(dec.func, ast.Attribute):
                            decorators.append(ast.unparse(dec.func))

                functions.append(
                    FunctionInfo(
                        name=node.name,
                        line_number=node.lineno,
                        end_line=node.end_lineno or node.lineno,
                        args=args,
                        decorators=decorators,
                        is_async=is_async,
                        class_name=self.current_class,
                    )
                )

        visitor = FunctionVisitor(self)
        visitor.visit(self.tree)
        return functions

    def find_calls(self, target_names: Optional[set[str]] = None) -> list[CallInfo]:
        """
        Find function calls in the code.

        Args:
            target_names: Optional set of function names to filter for.
                         If None, returns all calls.
        """
        if not self.tree:
            return []

        calls: list[CallInfo] = []

        class CallVisitor(ast.NodeVisitor):
            def __init__(self, outer: CodeParser):
                self.outer = outer

            def visit_Call(self, node: ast.Call) -> None:
                name, full_name = self._get_call_name(node.func)

                if target_names is None or name in target_names or full_name in target_names:
                    args = [ast.unparse(arg) for arg in node.args]
                    kwargs = {kw.arg: ast.unparse(kw.value) for kw in node.keywords if kw.arg}

                    calls.append(
                        CallInfo(
                            name=name,
                            full_name=full_name,
                            line_number=node.lineno,
                            column=node.col_offset,
                            args=args,
                            kwargs=kwargs,
                        )
                    )

                self.generic_visit(node)

            def _get_call_name(self, node: ast.expr) -> tuple[str, str]:
                """Extract function name and full qualified name."""
                if isinstance(node, ast.Name):
                    return node.id, node.id
                elif isinstance(node, ast.Attribute):
                    parts = []
                    current = node
                    while isinstance(current, ast.Attribute):
                        parts.append(current.attr)
                        current = current.value
                    if isinstance(current, ast.Name):
                        parts.append(current.id)
                    parts.reverse()
                    full_name = ".".join(parts)
                    return parts[-1] if parts else "", full_name
                return "", ""

        visitor = CallVisitor(self)
        visitor.visit(self.tree)
        return calls

    def find_string_literals(self) -> list[tuple[int, int, str]]:
        """Find all string literals in the code."""
        if not self.tree:
            return []

        strings: list[tuple[int, int, str]] = []

        class StringVisitor(ast.NodeVisitor):
            def visit_Constant(self, node: ast.Constant) -> None:
                if isinstance(node.value, str):
                    strings.append((node.lineno, node.col_offset, node.value))
                self.generic_visit(node)

        visitor = StringVisitor()
        visitor.visit(self.tree)
        return strings

    def find_imports(self) -> list[tuple[str, Optional[str], int]]:
        """
        Find all imports in the code.

        Returns:
            List of (module_name, alias, line_number) tuples
        """
        if not self.tree:
            return []

        imports: list[tuple[str, Optional[str], int]] = []

        class ImportVisitor(ast.NodeVisitor):
            def visit_Import(self, node: ast.Import) -> None:
                for alias in node.names:
                    imports.append((alias.name, alias.asname, node.lineno))

            def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
                module = node.module or ""
                for alias in node.names:
                    full_name = f"{module}.{alias.name}" if module else alias.name
                    imports.append((full_name, alias.asname, node.lineno))

        visitor = ImportVisitor()
        visitor.visit(self.tree)
        return imports

    def get_context_for_line(self, line_number: int) -> CodeContext:
        """Get context information for a specific line."""
        # Find containing function/class
        function_name = None
        class_name = None

        for func in self.find_functions():
            if func.line_number <= line_number <= func.end_line:
                function_name = func.name
                class_name = func.class_name
                break

        # Get code snippet
        start = max(1, line_number - 3)
        end = min(len(self.lines), line_number + 3)
        snippet_lines = self.get_lines(start, end)
        snippet = "\n".join(snippet_lines)

        return CodeContext(
            file_path=self.file_path,
            line_number=line_number,
            column=0,
            function_name=function_name,
            class_name=class_name,
            code_snippet=snippet,
        )


def validate_python_syntax(code: str) -> tuple[bool, Optional[str]]:
    """
    Validate Python code syntax.

    Returns:
        Tuple of (is_valid, error_message)
    """
    try:
        ast.parse(code)
        return True, None
    except SyntaxError as e:
        return False, f"Syntax error at line {e.lineno}: {e.msg}"
