"""Custom import-linter contracts enforcing this project's module tree rules.

Registered in ``pyproject.toml`` under ``[tool.importlinter] contract_types``;
``lint-imports`` puts the working directory on ``sys.path``, so no packaging
step is needed for this module to be importable.
"""

import grimp
from importlinter import Contract, ContractCheck, fields, output
from importlinter.application import contract_utils

_TESTS_PACKAGE = "_tests"


def describe_violation(importer: str, imported: str) -> str | None:
    """Judge a single import against the module tree rules.

    Both arguments are fully qualified module names inside the root package.

    A ``_tests`` package holds the unit tests of its parent package, the
    package under test. Its modules see what a module placed directly in the
    package under test would see, plus the package under test itself, so that
    they can test its private modules and its facade. Nothing outside a
    ``_tests`` package may import from it.

    Returns:
        None if the import is allowed, otherwise a phrase describing why it is
        not, worded to read after the imported module's name.
    """
    importer_parts = tuple(importer.split("."))
    imported_parts = tuple(imported.split("."))

    imported_tests = _find_tests_package(imported_parts)
    if imported_tests is not None:
        if importer_parts[: len(imported_tests)] != imported_tests:
            return f"is test code private to {'.'.join(imported_tests)}"
        return _describe_tree_violation(importer_parts, imported_parts)

    importer_tests = _find_tests_package(importer_parts)
    if importer_tests is None:
        return _describe_tree_violation(importer_parts, imported_parts)

    package_under_test = importer_tests[:-1]
    if imported_parts == package_under_test:
        return None
    stand_in = package_under_test + importer_parts[len(importer_tests) :]
    return _describe_tree_violation(stand_in, imported_parts)


def _find_tests_package(parts: tuple[str, ...]) -> tuple[str, ...] | None:
    """Return the path to the outermost ``_tests`` package containing a module."""
    if _TESTS_PACKAGE not in parts:
        return None
    return parts[: parts.index(_TESTS_PACKAGE) + 1]


def _describe_tree_violation(
    importer_parts: tuple[str, ...], imported_parts: tuple[str, ...]
) -> str | None:
    """Judge an import against the module tree rules, ignoring test packages."""
    imported_parent = imported_parts[:-1]

    if imported_parts == importer_parts[: len(imported_parts)]:
        return "is an ancestor of the importing module"

    if (
        importer_parts == imported_parts[: len(importer_parts)]
        and len(imported_parts) > len(importer_parts) + 1
    ):
        return "is a descendant of the importing module but not a direct child"

    if imported_parent != importer_parts[: len(imported_parent)]:
        return (
            "is neither a direct child nor a sibling of the importing module "
            "or of one of its ancestors"
        )

    if imported_parts[-1].startswith("_") and len(imported_parent) < len(importer_parts) - 1:
        return f"is private to {'.'.join(imported_parent)}"

    return None


def _check_import(
    graph: grimp.ImportGraph, importer: str, imported: str, verbose: bool
) -> dict[str, object] | None:
    """Judge a single import in the graph against the module tree rules.

    Returns:
        None if the import is allowed, otherwise the violation as stored in the
        contract check's metadata.
    """
    reason = describe_violation(importer, imported)
    if reason is None:
        output.verbose_print(verbose, f"{importer} -> {imported} is allowed.")
        return None
    return {
        "importer": importer,
        "imported": imported,
        "reason": reason,
        "line_numbers": tuple(
            detail["line_number"]
            for detail in graph.get_import_details(importer=importer, imported=imported)
        ),
    }


class TreeVisibilityContract(Contract):
    """Restrict imports to what is visible from a module's place in the tree.

    A module may import its direct children, its siblings, and the siblings of
    any of its ancestors - the same shape as lexical scoping. Consequently it
    may not import an ancestor (which is how import cycles through re-exporting
    ``__init__`` modules arise), nor reach past a sibling into that sibling's
    subtree, which forces every package to expose a facade.

    A module whose name starts with an underscore is further restricted to its
    own package: only its siblings and its parent's ``__init__`` may import it.

    Unit tests in a ``_tests`` package see what the package under test sees,
    and are invisible to everything else; see ``describe_violation``.

    Configuration options:
        - ignore_imports:       A set of ImportExpressions. Matching imports are
                                exempt from the contract. (Optional.)
        - unmatched_ignore_imports_alerting: How to report an expression in
                                `ignore_imports` that matches no import in the
                                graph. One of "none", "warn", "error" (default).
        - broken_contract_guidance:         Guidance displayed after the
                                contract's violations. (Optional.)
    """

    type_name = "tree_visibility"

    ignore_imports = fields.SetField(subfield=fields.ImportExpressionField(), required=False)
    unmatched_ignore_imports_alerting = fields.EnumField(
        contract_utils.AlertLevel, default=contract_utils.AlertLevel.ERROR
    )
    broken_contract_guidance = fields.TextField(required=False)

    def check(self, graph: grimp.ImportGraph, verbose: bool) -> ContractCheck:
        # import-linter annotates contract fields as the Field descriptors
        # declared on the class, not as the values they hold on an instance.
        import_removal = contract_utils.remove_ignored_imports_and_report(
            graph=graph,
            ignore_imports=self.ignore_imports,  # type: ignore[ty:invalid-argument-type]
            unmatched_alerting=self.unmatched_ignore_imports_alerting,  # type: ignore[ty:invalid-argument-type]
        )

        internal_modules = self._find_internal_modules(graph)
        violations = [
            violation
            for importer in sorted(internal_modules)
            for imported in sorted(
                graph.find_modules_directly_imported_by(importer) & internal_modules
            )
            if (violation := _check_import(graph, importer, imported, verbose))
        ]

        return ContractCheck(
            kept=not violations,
            warnings=list(import_removal.warnings),
            ignored_import_count=import_removal.ignored_import_count,
            metadata={"violations": violations},
        )

    def _find_internal_modules(self, graph: grimp.ImportGraph) -> set[str]:
        """Return the root packages and all their descendants."""
        internal_modules: set[str] = set()
        for root_package in self.session_options["root_packages"]:
            internal_modules.add(root_package)
            internal_modules |= graph.find_descendants(root_package)
        return internal_modules

    def render_broken_contract(self, check: ContractCheck) -> None:
        for violation in check.metadata["violations"]:
            line_numbers = violation["line_numbers"]
            location = f" (l.{', '.join(map(str, line_numbers))})" if line_numbers else ""
            output.print_error(
                f"- {violation['importer']} -> {violation['imported']}{location}: "
                f"{violation['imported']} {violation['reason']}.",
                bold=False,
            )
            output.new_line()

        contract_utils.render_broken_contract_guidance(str(self.broken_contract_guidance))
