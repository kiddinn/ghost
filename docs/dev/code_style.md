# Code Style

This project follows the [Google Python Style Guide](https://google.github.io/styleguide/pyguide.html). Key rules:

## Naming
| Element | Convention | Example |
|---------|-----------|---------|
| Modules/packages | `lower_with_under` | `query_expert.py` |
| Classes | `CapWords` | `AgenticSubQuestionRunner` |
| Functions/methods | `lower_with_under()` | `run_investigation()` |
| Constants | `CAPS_WITH_UNDER` | `MAX_ITERATIONS` |
| Internal items | leading `_` | `_use_lm()` |

Avoid single-character names except loop counters (`i`, `j`), exception identifiers (`e`), and file handles (`f`).

## Formatting
- Max line length: **80 characters**
- Indent: **4 spaces** (no tabs)
- Two blank lines between top-level definitions; one between methods
- Use implicit line joining (parentheses/brackets) instead of backslash continuation
- No semicolons

## Imports
- Order: future → standard library → third-party → local; sort lexicographically within groups
- `import x` for packages/modules; `from x import y` for specific names
- No relative imports
- Typing-only imports go inside `if TYPE_CHECKING:` blocks

## Docstrings
- Use `"""triple double quotes"""`
- First line: one-line summary ≤80 chars, ending with `.`/`?`/`!`
- Multi-line: blank line after summary, then details
- Functions use `Args:`, `Returns:`/`Yields:`, `Raises:` sections
- Class docstrings describe what instances represent (not "This class...")

## Type Annotations
- Required on all public API functions and methods
- Use `str | None` union syntax (Python 3.10+)
- Annotate default values with spaces: `def f(a: int = 0)`
- Prefer abstract types for parameters: `collections.abc.Sequence` over `list`
- Don't annotate `self`, `cls`, or `__init__` return type

## Other Rules
- Use `with` statements for files and sockets (never manual `.close()`)
- Never use bare `except:`; catch specific exception types
- Don't use `assert` for runtime validation — only in tests
- Prefer `if foo:` over `if foo != []:` (implicit falsy)
- Avoid mutable global state; use leading `_` for internal module globals
- Wrap executable code in `if __name__ == '__main__':`
- List comprehensions: single `for` clause only; favour readability over brevity
- Don't accumulate strings with `+` in loops — build a list and `''.join()`
- Use `staticmethod` sparingly; prefer module-level functions
