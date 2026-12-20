# Copyright 2026 Kiddaland ehf. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied. See the License for the specific language governing
# permissions and limitations under the License.
"""Plugin layer for ``--report`` output formatters.

Each plugin = one module that ``@register``s a
:class:`ReportFormatter`. Two consumers read from the registry:

- ``cli.main`` populates the ``--report`` ``click.Choice`` from
  :func:`names` at click-load time.
- ``cli.runner`` / ``cli.interactive`` dispatch each selected
  format through :func:`lookup`.

Adding a new format (sarif, misp, stix, ...) is one new module
file -- no edits to ``main``, ``runner``, or ``interactive``.
"""

# Trigger ``@register`` side effects so the registry is populated
# whenever someone imports the package. The choice list shown by
# ``--report`` depends on this happening before click decorates
# ``main()``.
from . import (  # noqa: F401
    html,
    json_format,
    markdown,
    story,
)
from .base import ReportFormatter
from .registry import (
    all_formatters,
    clear_registry,
    lookup,
    names,
    register,
)

__all__ = [
    'ReportFormatter',
    'all_formatters',
    'clear_registry',
    'lookup',
    'names',
    'register',
]
