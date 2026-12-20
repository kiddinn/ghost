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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Datastore specifics stay inside their backend plugin.

Nothing outside a backend plugin (``backends/opensearch/``,
``backends/timesketch/``) may touch a datastore client, luqum, or raw
OpenSearch DSL. Core code may import the plugin only
where the backend is chosen and built, or for type checking.
"""

import ast
import pathlib

import pytest

_PACKAGE = pathlib.Path(__file__).resolve().parent.parent / (
    'ghost_investigator')
_PLUGIN = _PACKAGE / 'backends' / 'opensearch'
_PLUGINS = (_PLUGIN, _PACKAGE / 'backends' / 'timesketch')

# Modules that may import the OpenSearch plugin at run time: the
# composition roots that build a backend, the registry that loads
# bundled plugins, and the shim that upgrades legacy QuerySpecs.
_PLUGIN_IMPORT_ALLOWED = {
    'pipeline.py',
    'cli/runner.py',
    'backends/registry.py',
    'sigs/query.py',
}

_FORBIDDEN_MODULES = (
    'luqum',
    'timesketch_api_client.search',
    'timesketch_api_client.aggregation',
)
_FORBIDDEN_FROM_CLIENT = {'search', 'aggregation'}


def _core_files():
    for path in sorted(_PACKAGE.rglob('*.py')):
        if any(plugin in path.parents for plugin in _PLUGINS):
            continue
        yield path


def _runtime_imports(tree: ast.AST):
    """Import nodes not guarded by ``if TYPE_CHECKING:``."""
    def walk(node, guarded):
        for child in ast.iter_child_nodes(node):
            is_guard = isinstance(child, ast.If) and (
                getattr(child.test, 'id', None) == 'TYPE_CHECKING'
                or getattr(child.test, 'attr', None) == 'TYPE_CHECKING')
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                yield child, guarded
            if is_guard:
                yield from walk(child, True)
            else:
                yield from walk(child, guarded)
    yield from walk(tree, False)


def _names(node) -> list[str]:
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    module = node.module or ''
    return [module] + ['{0}.{1}'.format(module, a.name) for a in node.names]


@pytest.mark.parametrize(
    'path', list(_core_files()),
    ids=lambda p: str(p.relative_to(_PACKAGE)))
def test_core_module_respects_backend_boundary(path):
    relative = path.relative_to(_PACKAGE).as_posix()
    source = path.read_text(encoding='utf-8')
    assert 'query_dsl' not in source, (
        '{0} mentions query_dsl; OpenSearch DSL belongs in '
        'backends/opensearch/'.format(relative))
    tree = ast.parse(source)
    for node, guarded in _runtime_imports(tree):
        for name in _names(node):
            assert not name.startswith(_FORBIDDEN_MODULES), (
                '{0} imports {1}'.format(relative, name))
            if (name.startswith('ghost_investigator.backends.'
                                'opensearch')
                    and not guarded
                    and relative not in _PLUGIN_IMPORT_ALLOWED):
                pytest.fail('{0} imports the OpenSearch plugin ({1}); go '
                            'through backends.active_dialect() or the '
                            'backend instead'.format(relative, name))
        if isinstance(node, ast.ImportFrom) and (
                node.module == 'timesketch_api_client'):
            used = {a.name for a in node.names} & _FORBIDDEN_FROM_CLIENT
            assert not used, '{0} imports timesketch_api_client.{1}'.format(
                relative, sorted(used))


def test_boundary_test_sees_the_plugin():
    assert (_PLUGIN / 'backend.py').exists()
    assert any(True for _ in _core_files())
