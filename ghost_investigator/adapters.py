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
"""DSPy adapter that uses provider structured outputs portably.

Current models fill typed output fields reliably when the provider
enforces the schema (native structured outputs), and unreliably when
they free-write text that DSPy parses afterwards (a reasoning model
without a CoT field puts its explanation into a ``bool`` field).

Providers accept different JSON-schema subsets: Anthropic rejects
numeric and length bounds. The adapter removes those keywords from
the schema sent on the wire and restates them in the field
description. Because the API no longer enforces them, a response
that breaks a bound (``priority: 6`` where the maximum is 5) is
repaired on parse: numbers are clamped and over-long strings/lists
truncated. Any other validation error still fails the parse.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import dspy
import json_repair
import pydantic
from dspy.utils.exceptions import AdapterParseError


logger = logging.getLogger('ghost_investigator.adapters')


# Keyword -> phrase used to restate it in the description.
_BOUND_KEYWORDS = {
    'minimum': '>= {0}',
    'maximum': '<= {0}',
    'exclusiveMinimum': '> {0}',
    'exclusiveMaximum': '< {0}',
    'multipleOf': 'a multiple of {0}',
    'minLength': 'at least {0} characters',
    'maxLength': 'at most {0} characters',
    'maxItems': 'at most {0} items',
}


def strip_unsupported_keywords(schema: Any) -> Any:
    """Remove bound keywords in place, restating them in descriptions.

    ``minItems`` of 0 or 1 is kept (widely supported); larger values
    are removed like the other bounds.

    Args:
        schema: A JSON schema (dict/list tree). Modified in place.

    Returns:
        The same object, for chaining.
    """
    if isinstance(schema, list):
        for item in schema:
            strip_unsupported_keywords(item)
        return schema
    if not isinstance(schema, dict):
        return schema
    notes = []
    for keyword, phrase in _BOUND_KEYWORDS.items():
        if keyword in schema:
            notes.append(phrase.format(schema.pop(keyword)))
    min_items = schema.get('minItems')
    if isinstance(min_items, int) and min_items > 1:
        notes.append('at least {0} items'.format(schema.pop('minItems')))
    if notes:
        description = schema.get('description', '')
        suffix = '(must be {0})'.format(', '.join(notes))
        schema['description'] = (
            '{0} {1}'.format(description, suffix).strip()
        )
    for key, value in schema.items():
        # Property names are data, not schemas; recurse into values.
        if key in ('properties', '$defs', 'definitions'):
            for sub_schema in value.values():
                strip_unsupported_keywords(sub_schema)
        elif isinstance(value, (dict, list)):
            strip_unsupported_keywords(value)
    return schema


# Pydantic error type -> ctx key holding the bound to clamp to.
_CLAMPS = {'less_than_equal': 'le', 'greater_than_equal': 'ge'}
_MAX_REPAIR_PASSES = 20


def _set_at(root: Any, loc: tuple, value: Any) -> Any:
    """Set ``value`` at ``loc`` inside ``root``; return the new root."""
    if not loc:
        return value
    container = root
    for key in loc[:-1]:
        container = container[key]
    container[loc[-1]] = value
    return root


def _get_at(root: Any, loc: tuple) -> Any:
    for key in loc:
        root = root[key]
    return root


def repair_bounds(annotation: Any, value: Any) -> tuple[Any, bool]:
    """Clamp/truncate values that break declared bounds.

    Args:
        annotation: The output field's type.
        value: The decoded JSON value (modified in place).

    Returns:
        ``(value, changed)``. Errors other than bound violations are
        left for the normal parse to report.
    """
    adapter = pydantic.TypeAdapter(annotation)
    changed = False
    for _ in range(_MAX_REPAIR_PASSES):
        try:
            adapter.validate_python(value)
            return value, changed
        except pydantic.ValidationError as error:
            fixed = False
            for detail in error.errors():
                loc = tuple(detail['loc'])
                ctx = detail.get('ctx') or {}
                try:
                    if detail['type'] in _CLAMPS:
                        bound = ctx[_CLAMPS[detail['type']]]
                        value = _set_at(value, loc, bound)
                    elif detail['type'] == 'too_long':
                        current = _get_at(value, loc)
                        value = _set_at(
                            value, loc, current[:ctx['max_length']],
                        )
                    else:
                        continue
                except (KeyError, IndexError, TypeError):
                    continue
                fixed = changed = True
            if not fixed:
                return value, changed
    return value, changed


class StructuredJSONAdapter(dspy.JSONAdapter):
    """``JSONAdapter`` whose response schema every provider accepts."""

    def parse(self, signature, completion):
        """Parse, repairing bound violations once before failing."""
        try:
            return super().parse(signature, completion)
        except AdapterParseError as error:
            repaired = _repair_completion(signature, completion)
            if repaired is None:
                raise
            try:
                fields = super().parse(signature, repaired)
            except AdapterParseError:
                raise error from None
            logger.info(
                'Repaired out-of-bounds output for %s.',
                signature.__name__,
            )
            return fields

    def _prepare_response_format(self, lm, lm_kwargs, signature):
        super()._prepare_response_format(lm, lm_kwargs, signature)
        response_format = lm_kwargs.get('response_format')
        schema_fn = getattr(response_format, 'model_json_schema', None)
        if schema_fn is not None:
            # DSPy's model returns one precomputed dict; edit it in place.
            strip_unsupported_keywords(schema_fn())


def _repair_completion(signature, completion: str) -> str | None:
    """Return the completion with bounds repaired, or None if unchanged."""
    fields = json_repair.loads(completion)
    if not isinstance(fields, dict):
        return None
    changed = False
    for name, field in signature.output_fields.items():
        if name in fields:
            fields[name], field_changed = repair_bounds(
                field.annotation, fields[name],
            )
            changed = changed or field_changed
    return json.dumps(fields) if changed else None
