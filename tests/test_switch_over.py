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
"""Running Ghost against the rewritten Timesketch server."""

import json
from unittest import mock

import pytest
from click.testing import CliRunner

from ghost_investigator import backends
from ghost_investigator import paths
from ghost_investigator import pipeline
from ghost_investigator.backends.timesketch import ApiError
from ghost_investigator.backends.timesketch import TimesketchBackend
from ghost_investigator.backends.timesketch import TsqDialect
from ghost_investigator.backends.timesketch import sketch as ts_sketch
from ghost_investigator.cli.formatters.story import StoryFormatter
from ghost_investigator.cli.main import main
from ghost_investigator.config import (
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
    load_config,
)

from tests import timesketch_fake as fake


def _config():
    return InvestigatorConfig(
        default_model=ModelConfig(provider='openai', model='m'),
        investigation=InvestigationConfig(),
    )


def _connect(server, sketch_id=fake.SKETCH):
    return ts_sketch.connect(
        sketch_id, 'https://ts.example', fake.API_KEY,
        session=server.session)


class TestConnect:

    def test_opens_the_sketch(self):
        sketch = _connect(fake.FakeServer([fake.event('e1', 'm', 't')]))
        assert sketch.id == fake.SKETCH
        assert sketch.name == 'Test sketch'
        assert sketch.events == 1

    def test_server_and_key_from_environment(self, monkeypatch):
        server = fake.FakeServer()
        monkeypatch.setenv(ts_sketch.SERVER_ENV, 'https://ts.example')
        monkeypatch.setenv(ts_sketch.API_KEY_ENV, fake.API_KEY)
        sketch = ts_sketch.connect(fake.SKETCH, session=server.session)
        assert sketch.client.server_url == 'https://ts.example'

    @pytest.mark.parametrize('sketch_id', ['42', 'AB12CD34E', 'AB12CD34EU'])
    def test_rejects_ids_that_are_not_public_ids(self, sketch_id):
        # Old servers used integers; U is not Crockford Base32.
        with pytest.raises(ValueError, match='not a sketch id'):
            _connect(fake.FakeServer(), sketch_id)

    def test_missing_key(self, monkeypatch):
        monkeypatch.delenv(ts_sketch.API_KEY_ENV, raising=False)
        with pytest.raises(ValueError, match='TIMESKETCH_API_KEY'):
            ts_sketch.connect(fake.SKETCH, 'https://ts.example')

    def test_unknown_sketch(self):
        with pytest.raises(ApiError) as info:
            _connect(fake.FakeServer(), 'ZZ12CD34EF')
        assert info.value.status == 404


def test_make_tools_uses_the_new_backend():
    sketch = _connect(fake.FakeServer())
    tools = pipeline.make_tools(_config(), sketch)
    assert isinstance(tools.backend, TimesketchBackend)
    assert tools.backend.sketch_id == fake.SKETCH
    # Code-built queries now compile to TSQ.
    assert isinstance(backends.active_dialect(), TsqDialect)
    assert backends.compile_filter(
        backends.filters.eq('tag', 'x')) == 'tag:"x"'


class TestConfig:

    def test_timesketch_section(self, tmp_path):
        path = tmp_path / 'c.yaml'
        path.write_text(
            'default_model: {provider: openai, model: m}\n'
            'timesketch:\n  server_url: https://ts.example\n'
            '  ui_url: https://ui.example\n  verify_tls: false\n'
            'openrelik:\n  folders: {AB12CD34EF: 3}\n',
            encoding='utf-8')
        config = load_config(str(path))
        assert config.timesketch.server_url == 'https://ts.example'
        assert config.timesketch.ui_url == 'https://ui.example'
        assert config.timesketch.verify_tls is False
        assert config.openrelik.folders == {'AB12CD34EF': 3}

    def test_api_key_is_refused_in_the_file(self, tmp_path):
        path = tmp_path / 'c.yaml'
        path.write_text(
            'default_model: {provider: openai, model: m}\n'
            'timesketch: {api_key: secret}\n', encoding='utf-8')
        with pytest.raises(ValueError, match='TIMESKETCH_API_KEY'):
            load_config(str(path))


class TestCli:

    def test_missing_key_is_a_usage_error(self, monkeypatch):
        monkeypatch.delenv(ts_sketch.API_KEY_ENV, raising=False)
        result = CliRunner().invoke(main, [
            '--sketch-id', fake.SKETCH, '--server', 'https://ts.example',
            '--question', 'q'])
        assert result.exit_code == 2
        assert 'TIMESKETCH_API_KEY' in result.output

    def test_integer_sketch_id_is_explained(self, monkeypatch):
        monkeypatch.setenv(ts_sketch.API_KEY_ENV, fake.API_KEY)
        result = CliRunner().invoke(main, [
            '--sketch-id', '42', '--host', 'https://ts.example',
            '--question', 'q'])
        assert result.exit_code == 2
        assert 'not a sketch id' in result.output

    def test_connects_with_server_and_key(self, monkeypatch):
        server = fake.FakeServer()
        monkeypatch.setenv(ts_sketch.API_KEY_ENV, fake.API_KEY)
        real_client = ts_sketch.ts_client.Client

        def client(*args, **kwargs):
            kwargs['session'] = server.session
            return real_client(*args, **kwargs)

        with mock.patch.object(ts_sketch.ts_client, 'Client', client), \
                mock.patch('ghost_investigator.cli.main._run_single') as run:
            result = CliRunner().invoke(main, [
                '--sketch-id', fake.SKETCH, '--server',
                'https://ts.example', '--question', 'q', '--quiet'])
        assert result.exit_code == 0, result.output
        sketch = run.call_args.args[0]
        assert sketch.id == fake.SKETCH


def test_run_summary_is_saved_locally(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, 'last_job_path',
                        lambda sid: paths.last_job_path(sid, tmp_path))
    result = mock.MagicMock(
        sketch_id=fake.SKETCH, question='q', iterations_used=2,
        findings=[1, 2, 3])
    result.assessment.is_complete = True
    result.assessment.confidence = 0.8
    # pylint: disable-next=protected-access
    pipeline._save_resume_state(None, result)
    saved = json.loads((tmp_path / (fake.SKETCH + '.json')).read_text())
    assert saved['findings_count'] == 3 and saved['is_complete'] is True


def test_story_falls_back_to_markdown(capsys):
    tools = pipeline.make_tools(_config(), _connect(fake.FakeServer()))
    result = mock.MagicMock()
    with mock.patch(
            'ghost_investigator.cli.formatters.markdown.MarkdownFormatter'
            '.render') as render:
        StoryFormatter().render(result, ts_tools=tools)
    render.assert_called_once()
    assert 'no stories' in capsys.readouterr().err
