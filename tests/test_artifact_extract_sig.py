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
"""Tests for the ``ExtractFromArtefact`` DSPy signature (Phase 8.1)."""

import pytest

from ghost_investigator import llm_runtime
from ghost_investigator.sigs.artifact_extract import (
    ExtractFromArtefact,
)


class TestSignatureShape:
    """Structural assertions: the spec has the fields the callers expect."""

    def test_is_prompt_spec(self):
        assert issubclass(ExtractFromArtefact, llm_runtime.PromptSpec)

    def test_input_fields_present(self):
        fields = ExtractFromArtefact.input_fields
        for name in (
            'sub_question',
            'artifact_summary',
            'artifact_excerpt',
            'available_workers',
            'domain_hints',
        ):
            assert name in fields, (
                'Missing required InputField {0!r}'.format(name)
            )

    def test_output_fields_present(self):
        fields = ExtractFromArtefact.output_fields
        for name in (
            'should_extract',
            'worker_name',
            'pattern',
            'case_insensitive',
            'rationale',
        ):
            assert name in fields, (
                'Missing required OutputField {0!r}'.format(name)
            )

    def test_should_extract_is_bool(self):
        annotation = ExtractFromArtefact.__annotations__.get(
            'should_extract',
        )
        assert annotation is bool

    def test_case_insensitive_is_bool(self):
        annotation = ExtractFromArtefact.__annotations__.get(
            'case_insensitive',
        )
        assert annotation is bool

    def test_string_outputs_are_strings(self):
        for name in ('worker_name', 'pattern', 'rationale'):
            annotation = ExtractFromArtefact.__annotations__.get(name)
            assert annotation is str, (
                '{0!r} should be typed as ``str``, got {1!r}'.format(
                    name, annotation,
                )
            )


class TestPredictWrapping:
    """``StructuredCaller`` should accept the spec without error."""

    def test_predict_constructs(self):
        caller = llm_runtime.StructuredCaller(ExtractFromArtefact)
        assert caller is not None
        assert ExtractFromArtefact.output_model() is not None


class TestSkipPathContract:
    """The caller relies on a specific shape when extraction is skipped."""

    def test_skip_shape_has_empty_worker(self):
        skip = llm_runtime.Prediction(
            should_extract=False,
            worker_name='',
            pattern='',
            case_insensitive=False,
            rationale='Summary already states the Date header value.',
        )
        assert skip.should_extract is False
        assert skip.worker_name == ''
        assert skip.pattern == ''

    def test_extract_shape_has_worker_and_regex(self):
        extract = llm_runtime.Prediction(
            should_extract=True,
            worker_name='grep',
            pattern='^Date:',
            case_insensitive=False,
            rationale=(
                'The Date header line is anchored at column 0 of an '
                '.eml; grep with ^Date: surfaces the answer line.'
            ),
        )
        assert extract.should_extract is True
        assert extract.worker_name == 'grep'
        assert extract.pattern == '^Date:'


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-v']))
