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
"""Tests for structured logging configuration."""

import json
import logging

import pytest

from ghost_investigator.logging_config import (
    InvestigationContext,
    InvestigationFilter,
    StructuredFormatter,
    get_context,
    investigation_scope,
)


class TestInvestigationContext:

    def test_new_investigation_generates_id(self):
        ctx = InvestigationContext()
        inv_id = ctx.new_investigation()
        assert len(inv_id) == 12
        assert ctx.investigation_id == inv_id

    def test_new_investigation_resets_fields(self):
        ctx = InvestigationContext()
        ctx.iteration = 5
        ctx.agent = 'old'
        ctx.step = 'old_step'
        ctx.new_investigation()
        assert ctx.iteration == 0
        assert ctx.agent == ''
        assert ctx.step == ''

    def test_to_dict_empty_when_no_investigation(self):
        ctx = InvestigationContext()
        assert ctx.to_dict() == {}

    def test_to_dict_includes_active_fields(self):
        ctx = InvestigationContext()
        ctx.new_investigation()
        ctx.iteration = 2
        ctx.agent = 'investigator'
        ctx.step = 'decompose'
        d = ctx.to_dict()
        assert 'investigation_id' in d
        assert d['iteration'] == 2
        assert d['agent'] == 'investigator'
        assert d['step'] == 'decompose'

    def test_to_dict_omits_zero_iteration(self):
        ctx = InvestigationContext()
        ctx.new_investigation()
        d = ctx.to_dict()
        assert 'iteration' not in d

    def test_get_context_returns_singleton(self):
        ctx1 = get_context()
        ctx2 = get_context()
        assert ctx1 is ctx2


class TestStructuredFormatter:

    def test_json_output(self):
        formatter = StructuredFormatter()
        record = logging.LogRecord(
            name='test.logger',
            level=logging.INFO,
            pathname='test.py',
            lineno=1,
            msg='hello %s',
            args=('world',),
            exc_info=None,
        )
        output = formatter.format(record)
        parsed = json.loads(output)
        assert parsed['level'] == 'INFO'
        assert parsed['logger'] == 'test.logger'
        assert parsed['message'] == 'hello world'
        assert 'timestamp' in parsed

    def test_includes_context(self):
        ctx = get_context()
        old_id = ctx.investigation_id
        ctx.new_investigation()
        ctx.iteration = 3

        formatter = StructuredFormatter()
        record = logging.LogRecord(
            name='test', level=logging.INFO,
            pathname='', lineno=0,
            msg='test', args=(), exc_info=None,
        )
        output = formatter.format(record)
        parsed = json.loads(output)
        assert 'context' in parsed
        assert parsed['context']['iteration'] == 3

        ctx.investigation_id = old_id

    def test_includes_exception(self):
        formatter = StructuredFormatter()
        try:
            raise ValueError('boom')
        except ValueError:
            import sys
            exc_info = sys.exc_info()

        record = logging.LogRecord(
            name='test', level=logging.ERROR,
            pathname='', lineno=0,
            msg='failed', args=(),
            exc_info=exc_info,
        )
        output = formatter.format(record)
        parsed = json.loads(output)
        assert 'boom' in parsed['exception']


class TestInvestigationFilter:

    def test_adds_fields_to_record(self):
        ctx = get_context()
        old_id = ctx.investigation_id
        ctx.new_investigation()
        ctx.iteration = 7
        ctx.agent = 'query_expert'

        filt = InvestigationFilter()
        record = logging.LogRecord(
            name='test', level=logging.INFO,
            pathname='', lineno=0,
            msg='test', args=(), exc_info=None,
        )
        result = filt.filter(record)
        assert result is True
        assert record.investigation_id == (
            ctx.investigation_id
        )
        assert record.iteration == 7
        assert record.agent == 'query_expert'

        ctx.investigation_id = old_id


class TestAuditLoggerContext:

    def test_audit_record_includes_investigation_id(
        self, tmp_path,
    ):
        from ghost_investigator.audit import (
            AuditLogger,
        )
        ctx = get_context()
        inv_id = ctx.new_investigation()

        path = tmp_path / 'audit.jsonl'
        audit = AuditLogger(path)
        audit('test_step', 'test_agent', {}, {})

        line = path.read_text().strip()
        record = json.loads(line)
        assert record['investigation_id'] == inv_id
        assert record['step'] == 'test_step'
        assert record['agent'] == 'test_agent'
        assert 'iteration' in record

    def test_audit_updates_context(self, tmp_path):
        from ghost_investigator.audit import (
            AuditLogger,
        )
        ctx = get_context()
        ctx.new_investigation()

        path = tmp_path / 'audit.jsonl'
        audit = AuditLogger(path)
        audit('my_step', 'my_agent', {}, {})

        assert ctx.step == 'my_step'
        assert ctx.agent == 'my_agent'


class TestInvestigationScope:

    def test_scope_returns_fresh_context(self):
        outer = get_context()
        outer_id = outer.new_investigation()

        with investigation_scope() as inner:
            assert inner is not outer
            inner.new_investigation()
            assert inner.investigation_id != outer_id
            assert get_context() is inner

        assert get_context() is outer
        assert outer.investigation_id == outer_id

    def test_scope_installs_provided_context(self):
        provided = InvestigationContext()
        provided.new_investigation()
        target_id = provided.investigation_id

        with investigation_scope(provided) as scoped:
            assert scoped is provided
            assert get_context() is provided
            assert get_context().investigation_id == (
                target_id
            )

    def test_scope_restores_on_exception(self):
        outer = get_context()
        outer_id = outer.new_investigation()

        with pytest.raises(RuntimeError):
            with investigation_scope() as inner:
                inner.new_investigation()
                assert inner is not outer
                raise RuntimeError('boom')

        assert get_context() is outer
        assert outer.investigation_id == outer_id

    def test_scopes_isolated_across_threads(self):
        import threading
        import time

        results: dict[str, dict] = {}
        barrier = threading.Barrier(2)

        def worker(name: str) -> None:
            with investigation_scope() as ctx:
                ctx.new_investigation()
                ctx.agent = name
                ctx.iteration = ord(name)
                # Both threads park here before reading
                # back, so any ContextVar leakage across
                # threads would show up as field collision.
                barrier.wait()
                time.sleep(0.01)
                results[name] = {
                    'id': ctx.investigation_id,
                    'agent': ctx.agent,
                    'iteration': ctx.iteration,
                }

        t1 = threading.Thread(target=worker, args=('a',))
        t2 = threading.Thread(target=worker, args=('b',))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        assert results['a']['agent'] == 'a'
        assert results['b']['agent'] == 'b'
        assert results['a']['iteration'] == ord('a')
        assert results['b']['iteration'] == ord('b')
        assert results['a']['id'] != results['b']['id']

    def test_audit_records_are_scoped(self, tmp_path):
        from ghost_investigator.audit import (
            AuditLogger,
        )
        import json

        path = tmp_path / 'scoped.jsonl'
        audit = AuditLogger(path)

        with investigation_scope() as ctx_a:
            ctx_a.new_investigation()
            id_a = ctx_a.investigation_id
            audit('step_a', 'agent_a', {}, {})

        with investigation_scope() as ctx_b:
            ctx_b.new_investigation()
            id_b = ctx_b.investigation_id
            audit('step_b', 'agent_b', {}, {})

        lines = [
            json.loads(line)
            for line in path.read_text().splitlines()
            if line.strip()
        ]
        assert lines[0]['investigation_id'] == id_a
        assert lines[1]['investigation_id'] == id_b
        assert id_a != id_b
