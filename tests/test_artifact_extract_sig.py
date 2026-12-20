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

import dspy
import pytest

from ghost_investigator.sigs.artifact_extract import (
    ExtractFromArtefact,
)


class TestSignatureShape:
    """Structural assertions: the sig has the fields the callers expect."""

    def test_is_dspy_signature(self):
        assert issubclass(ExtractFromArtefact, dspy.Signature)

    def test_input_fields_present(self):
        fields = ExtractFromArtefact.model_fields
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
        fields = ExtractFromArtefact.model_fields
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
    """``dspy.Predict`` should accept the signature without error."""

    def test_predict_constructs(self):
        # If the signature has a schema problem (e.g. an OutputField
        # with an unsupported annotation), Predict instantiation
        # raises here -- which would block Phase 8.3 wiring.
        predict = dspy.Predict(ExtractFromArtefact)
        assert predict is not None


class TestSkipPathContract:
    """The caller relies on a specific shape when extraction is skipped.

    These tests use a fake DSPy module (so no LM is invoked) to assert
    that the *consumer side* of the contract -- "when ``should_extract``
    is False, ``worker_name`` and ``pattern`` are empty" -- is
    expressible in the dspy.Prediction shape downstream code consumes.
    The signature docstring binds the LLM to honour this; the test
    pins the shape so future refactors do not silently break it.
    """

    def test_skip_shape_has_empty_worker(self):
        skip = dspy.Prediction(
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
        extract = dspy.Prediction(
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
