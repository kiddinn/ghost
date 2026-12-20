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
"""Unit tests for the audit module."""

import json

import pytest

from ghost_investigator.audit import AuditLogger


class TestAuditLogger:

    def test_noop_when_no_path(self):
        logger = AuditLogger()
        logger('step', 'agent', {'k': 'v'}, {'out': 1})
        assert logger.path is None

    def test_writes_jsonl(self, tmp_path):
        path = tmp_path / 'audit.jsonl'
        logger = AuditLogger(path)
        logger(
            'explore_schema', 'schema_explorer',
            {'sketch_id': 42},
            {'data_sources': 3},
        )
        lines = path.read_text().strip().split('\n')
        assert len(lines) == 1
        record = json.loads(lines[0])
        assert record['step'] == 'explore_schema'
        assert record['agent'] == 'schema_explorer'
        assert record['inputs']['sketch_id'] == 42
        assert record['outputs']['data_sources'] == 3
        assert 'timestamp' in record

    def test_appends_multiple_records(self, tmp_path):
        path = tmp_path / 'audit.jsonl'
        logger = AuditLogger(path)
        logger('step1', 'agent1', {}, {})
        logger('step2', 'agent2', {}, {})
        lines = path.read_text().strip().split('\n')
        assert len(lines) == 2
        assert json.loads(lines[0])['step'] == 'step1'
        assert json.loads(lines[1])['step'] == 'step2'

    def test_timestamp_is_utc_iso(self, tmp_path):
        path = tmp_path / 'audit.jsonl'
        logger = AuditLogger(path)
        logger('step', 'agent', {}, {})
        record = json.loads(
            path.read_text().strip()
        )
        ts = record['timestamp']
        assert 'T' in ts
        assert '+00:00' in ts or ts.endswith('Z')

    def test_handles_non_serializable(self, tmp_path):
        path = tmp_path / 'audit.jsonl'
        logger = AuditLogger(path)
        logger(
            'step', 'agent',
            {'value': {1, 2, 3}},
            {},
        )
        record = json.loads(
            path.read_text().strip()
        )
        assert record['step'] == 'step'

    def test_survives_write_error(self, tmp_path):
        path = tmp_path / 'nonexistent_dir' / 'audit.jsonl'
        logger = AuditLogger(path)
        logger('step', 'agent', {}, {})

    def test_path_property(self, tmp_path):
        path = tmp_path / 'audit.jsonl'
        logger = AuditLogger(path)
        assert logger.path == path

    def test_callable_interface(self):
        logger = AuditLogger()
        assert callable(logger)
