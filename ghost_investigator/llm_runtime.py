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
"""Thin native LLM runtime: multi-provider HTTP, structured outputs, tool loop.

Replaces DSPy with direct, zero-magic calls to OpenAI, Anthropic, Google
Gemini, Ollama, and OpenAI-compatible endpoints using Python's stdlib
``urllib.request`` plus ``pydantic`` and ``json_repair``.

Key capabilities:
- Native multi-tool-calls-per-turn agent loop (``run_tool_loop``) with
  parallel tool execution and prompt-caching breakpoints.
- Native JSON-schema structured outputs (``PromptSpec`` + ``StructuredCaller``)
  with portable schema sanitization and bound-violation repair.
- Thread- and async-safe active LM context (``use_lm`` / ``configure``).
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import contextvars
import dataclasses
import datetime
import inspect
import json
import logging
import os
import re
import socket
import threading
import types
import typing
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Iterator
from typing import Any, Literal, Union, get_args, get_origin

import json_repair
import pydantic

from ghost_investigator import adapters
from ghost_investigator import untrusted

logger = logging.getLogger('ghost_investigator.llm_runtime')

_DEFAULT_TIMEOUT_SECONDS = 180.0
_MAX_HISTORY = 100
_MAX_GLOBAL_HISTORY = 2000
_ANTHROPIC_VERSION = '2023-06-01'
_ANTHROPIC_DEFAULT_MAX_TOKENS = 8192

_GLOBAL_HISTORY_LOCK = threading.Lock()
GLOBAL_HISTORY: list[dict[str, Any]] = []


# =====================================================================
# Exception hierarchy (provider-agnostic error classification)
# =====================================================================

class LMError(Exception):
    """Base error raised by the LLM transport or parser."""


class LMAuthError(LMError):
    """Authentication or authorization failure (401/403)."""


class LMBillingError(LMError):
    """Billing, credit, or hard quota failure (402)."""


class LMUnsupportedModelError(LMError):
    """Requested model does not exist or is unsupported (404)."""


class LMNotConfiguredError(LMError):
    """Missing credentials, unknown provider, or unconfigured LM."""


class LMRateLimitError(LMError):
    """Rate limit / throttling (429)."""


class LMServerError(LMError):
    """Provider 5xx or overloaded error."""


class LMTimeoutError(LMError):
    """Network or read timeout."""


class LMTransportError(LMError):
    """Connection, DNS, or TLS transport error."""


class LMInvalidRequestError(LMError):
    """Client-side invalid request (400/422)."""


class StructuredOutputError(LMError):
    """Model output could not be parsed or validated against schema."""


# =====================================================================
# Active LM context (replaces dspy.settings.lm / dspy.context)
# =====================================================================

_DEFAULT_LM: Any = None
_ACTIVE_LM: contextvars.ContextVar[Any] = contextvars.ContextVar(
    'ghost_active_lm', default=None,
)


def configure(lm: Any) -> None:
    """Set the process-wide default LM."""
    global _DEFAULT_LM  # pylint: disable=global-statement
    _DEFAULT_LM = lm


def get_active_lm() -> Any:
    """Return the active LM for the current context, or the default."""
    active = _ACTIVE_LM.get()
    return active if active is not None else _DEFAULT_LM


@contextlib.contextmanager
def use_lm(lm: Any) -> Iterator[None]:
    """Temporarily bind ``lm`` for calls in the current context."""
    token = _ACTIVE_LM.set(lm)
    try:
        yield
    finally:
        _ACTIVE_LM.reset(token)


# =====================================================================
# Core data types
# =====================================================================

@dataclasses.dataclass
class ToolCall:
    """One native tool call requested by the model."""

    id: str
    name: str
    arguments: dict[str, Any]


@dataclasses.dataclass
class LLMResponse:
    """Normalized response from a single LLM completion call."""

    content: str = ''
    tool_calls: list[ToolCall] = dataclasses.field(default_factory=list)
    usage: dict[str, Any] = dataclasses.field(default_factory=dict)
    cost: float | None = None
    model: str = ''
    raw: dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class ToolLoopResult:
    """Outcome of a multi-turn ``run_tool_loop`` execution."""

    summary: str
    turns: int
    tool_calls_made: int
    messages: list[dict[str, Any]] = dataclasses.field(default_factory=list)


class Prediction:
    """Attribute-accessible, pickleable container for structured outputs."""

    def __init__(self, **fields: Any) -> None:
        self._store: dict[str, Any] = dict(fields)

    def __getattr__(self, name: str) -> Any:
        if name.startswith('_'):
            raise AttributeError(name)
        store = self.__dict__.get('_store', {})
        if name in store:
            return store[name]
        raise AttributeError(
            '{0!r} object has no attribute {1!r}'.format(
                type(self).__name__, name,
            )
        )

    def __getitem__(self, key: str) -> Any:
        return self._store[key]

    def __contains__(self, key: str) -> bool:
        return key in self._store

    def get(self, key: str, default: Any = None) -> Any:
        return self._store.get(key, default)

    def keys(self):
        return self._store.keys()

    def items(self):
        return self._store.items()

    def to_dict(self) -> dict[str, Any]:
        return dict(self._store)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Prediction):
            return self._store == other._store
        return NotImplemented

    def __repr__(self) -> str:
        return 'Prediction({0!s})'.format(
            ', '.join('{0}={1!r}'.format(k, v) for k, v in self._store.items())
        )

    def __getstate__(self) -> dict[str, Any]:
        return dict(self._store)

    def __setstate__(self, state: dict[str, Any]) -> None:
        self._store = dict(state)


# =====================================================================
# PromptSpec (declarative typed prompt schema — replaces dspy.Signature)
# =====================================================================

_MISSING = object()


@dataclasses.dataclass(frozen=True)
class FieldSpec:
    """Metadata for one input or output field on a ``PromptSpec``."""

    kind: Literal['input', 'output']
    desc: str = ''
    annotation: Any = str
    default: Any = _MISSING


def InputField(  # pylint: disable=invalid-name
    desc: str = '',
    default: Any = _MISSING,
    **_extra: Any,
) -> Any:
    """Declare an input field on a ``PromptSpec`` subclass."""
    return FieldSpec(kind='input', desc=desc, default=default)


def OutputField(  # pylint: disable=invalid-name
    desc: str = '',
    default: Any = _MISSING,
    **_extra: Any,
) -> Any:
    """Declare an output field on a ``PromptSpec`` subclass."""
    return FieldSpec(kind='output', desc=desc, default=default)


class PromptSpec:
    """Declarative typed prompt specification (inputs, outputs, docstring)."""

    instructions: str = ''
    input_fields: dict[str, FieldSpec] = {}
    output_fields: dict[str, FieldSpec] = {}
    _output_model_cache: type[pydantic.BaseModel] | None = None

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        cls.instructions = inspect.cleandoc(cls.__doc__ or '')
        cls._output_model_cache = None

        try:
            hints = typing.get_type_hints(cls)
        except Exception:  # pylint: disable=broad-except
            hints = getattr(cls, '__annotations__', {})

        inputs: dict[str, FieldSpec] = {}
        outputs: dict[str, FieldSpec] = {}
        # Walk MRO so subclasses inherit parent fields cleanly.
        for base in reversed(cls.__mro__):
            if base in (object, PromptSpec):
                continue
            for name, val in base.__dict__.items():
                if isinstance(val, FieldSpec):
                    ann = hints.get(name, val.annotation)
                    resolved = FieldSpec(
                        kind=val.kind,
                        desc=val.desc,
                        annotation=ann,
                        default=val.default,
                    )
                    if val.kind == 'input':
                        inputs[name] = resolved
                    else:
                        outputs[name] = resolved
        cls.input_fields = inputs
        cls.output_fields = outputs

    @classmethod
    def with_instructions(cls, instructions: str) -> type['PromptSpec']:
        """Return a copy of this spec with replaced ``instructions``."""
        sub = type(
            cls.__name__,
            (cls,),
            {'__doc__': instructions, '__module__': cls.__module__},
        )
        sub.instructions = instructions
        return sub

    @classmethod
    def output_model(cls) -> type[pydantic.BaseModel]:
        """Build (and cache) the Pydantic model for this spec's outputs."""
        if cls._output_model_cache is None:
            field_defs: dict[str, Any] = {}
            for name, spec in cls.output_fields.items():
                field_kwargs: dict[str, Any] = {}
                if spec.desc:
                    field_kwargs['description'] = spec.desc
                if spec.default is _MISSING:
                    field_info = pydantic.Field(..., **field_kwargs)
                else:
                    field_info = pydantic.Field(
                        default=spec.default, **field_kwargs,
                    )
                field_defs[name] = (spec.annotation, field_info)
            cls._output_model_cache = pydantic.create_model(
                '{0}Output'.format(cls.__name__),
                **field_defs,
            )
        return cls._output_model_cache


# =====================================================================
# Function -> JSON Schema tool definition
# =====================================================================

def _annotation_to_json_schema(ann: Any) -> dict[str, Any]:
    """Convert a Python type annotation into a portable JSON schema."""
    if ann is inspect.Parameter.empty or ann is Any:
        return {'type': 'string'}
    origin = get_origin(ann)
    args = get_args(ann)

    if origin is Union or origin is types.UnionType:
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return _annotation_to_json_schema(non_none[0])
        return {'anyOf': [_annotation_to_json_schema(a) for a in non_none]}

    if origin is Literal:
        vals = list(args)
        val_type = 'string'
        if vals and all(isinstance(v, int) and not isinstance(v, bool)
                        for v in vals):
            val_type = 'integer'
        return {'type': val_type, 'enum': vals}

    if origin in (list, tuple, set, frozenset):
        item_schema = (
            _annotation_to_json_schema(args[0]) if args else {'type': 'string'}
        )
        return {'type': 'array', 'items': item_schema}

    if origin is dict:
        return {'type': 'object'}

    if ann is str:
        return {'type': 'string'}
    if ann is bool:
        return {'type': 'boolean'}
    if ann is int:
        return {'type': 'integer'}
    if ann is float:
        return {'type': 'number'}
    if isinstance(ann, type) and issubclass(ann, pydantic.BaseModel):
        schema = ann.model_json_schema()
        adapters.strip_unsupported_keywords(schema)
        return schema
    return {'type': 'string'}


def function_to_tool_spec(func: Callable[..., Any]) -> dict[str, Any]:
    """Derive a provider-neutral tool schema from a Python callable."""
    sig = inspect.signature(func)
    try:
        hints = typing.get_type_hints(func)
    except Exception:  # pylint: disable=broad-except
        hints = {}

    properties: dict[str, Any] = {}
    required: list[str] = []
    for name, param in sig.parameters.items():
        if name in ('self', 'cls'):
            continue
        if param.kind in (
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        ):
            continue
        ann = hints.get(name, param.annotation)
        prop = _annotation_to_json_schema(ann)
        if param.default is inspect.Parameter.empty:
            required.append(name)
        elif param.default is not None:
            prop.setdefault('default', param.default)
        properties[name] = prop

    doc = inspect.cleandoc(func.__doc__ or '') or func.__name__
    return {
        'name': func.__name__,
        'description': doc,
        'parameters': {
            'type': 'object',
            'properties': properties,
            'required': required,
        },
    }


# =====================================================================
# Multi-provider HTTP helpers (OpenAI / Anthropic / Google Gemini)
# =====================================================================

def _split_provider_model(model_string: str) -> tuple[str, str]:
    """Split ``'provider/model-id'`` into ``(provider, model_id)``."""
    if '/' in model_string:
        provider, model_id = model_string.split('/', 1)
        return provider.lower(), model_id
    return 'openai', model_string


def _classify_http_error(
    status: int, body: str, model: str,
) -> LMError:
    """Map an HTTP status + body to the right ``LMError`` subclass."""
    lowered = body.lower()
    msg = 'LLM HTTP {0} for {1}: {2}'.format(status, model, body[:400])
    if status == 402 or any(
        tok in lowered
        for tok in ('insufficient_quota', 'credit balance', 'billing')
    ):
        return LMBillingError(msg)
    if status in (401, 403):
        return LMAuthError(msg)
    if status == 404 or 'model_not_found' in lowered:
        return LMUnsupportedModelError(msg)
    if status == 429:
        return LMRateLimitError(msg)
    if status >= 500:
        return LMServerError(msg)
    return LMInvalidRequestError(msg)


def _http_post_json(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    *,
    timeout: float,
    model: str,
) -> dict[str, Any]:
    """POST JSON using stdlib ``urllib.request`` and classify errors."""
    data = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(
        url, data=data, headers=headers, method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode('utf-8', errors='replace')
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        try:
            body = err.read().decode('utf-8', errors='replace')
        except Exception:  # pylint: disable=broad-except
            body = str(err)
        raise _classify_http_error(err.code, body, model) from err
    except (TimeoutError, socket.timeout) as err:
        raise LMTimeoutError(
            'LLM request timed out for {0}: {1}'.format(model, err),
        ) from err
    except urllib.error.URLError as err:
        if isinstance(err.reason, (TimeoutError, socket.timeout)):
            raise LMTimeoutError(
                'LLM request timed out for {0}: {1}'.format(
                    model, err.reason,
                ),
            ) from err
        raise LMTransportError(
            'LLM transport error for {0}: {1}'.format(model, err.reason),
        ) from err


def _inline_json_schema_refs(
    schema: dict[str, Any],
    *,
    strip_additional_properties: bool = False,
) -> dict[str, Any]:
    """Dereference local ``$defs``/``$ref`` for providers (e.g. Gemini)."""
    defs = dict(schema.get('$defs') or schema.get('definitions') or {})

    def _walk(node: Any, seen: frozenset[str]) -> Any:
        if isinstance(node, list):
            return [_walk(item, seen) for item in node]
        if not isinstance(node, dict):
            return node
        ref = node.get('$ref')
        if isinstance(ref, str) and ref.startswith('#/'):
            name = ref.rsplit('/', 1)[-1]
            if name in defs and name not in seen:
                resolved = _walk(defs[name], seen | {name})
                if isinstance(resolved, dict):
                    merged = dict(resolved)
                    for k, v in node.items():
                        if k != '$ref':
                            merged[k] = _walk(v, seen | {name})
                    return merged
        out: dict[str, Any] = {}
        for k, v in node.items():
            if k in ('$defs', 'definitions', '$schema', 'title'):
                continue
            if strip_additional_properties and k == 'additionalProperties':
                continue
            if k == 'properties' and isinstance(v, dict):
                out[k] = {pk: _walk(pv, seen) for pk, pv in v.items()}
            elif k == 'anyOf' and isinstance(v, list):
                non_null = [
                    x for x in v
                    if not (isinstance(x, dict) and x.get('type') == 'null')
                ]
                if len(non_null) == 1:
                    inner = _walk(non_null[0], seen)
                    if isinstance(inner, dict):
                        out.update(inner)
                        if strip_additional_properties:
                            out['nullable'] = True
                        continue
                out[k] = [_walk(x, seen) for x in v]
            else:
                out[k] = _walk(v, seen)
        return out

    return _walk(schema, frozenset())


def _parse_tool_args(raw_args: Any) -> dict[str, Any]:
    """Parse tool arguments from JSON string or dict."""
    if isinstance(raw_args, dict):
        return raw_args
    if not raw_args:
        return {}
    try:
        parsed = json.loads(str(raw_args))
    except ValueError:
        parsed = json_repair.loads(str(raw_args))
    return parsed if isinstance(parsed, dict) else {}


def _call_openai(
    model_id: str,
    full_model: str,
    messages: list[dict[str, Any]],
    *,
    provider: str,
    kwargs: dict[str, Any],
    tools: list[dict[str, Any]] | None,
    response_schema: dict[str, Any] | None,
    response_schema_name: str | None,
    max_tokens: int | None,
    timeout: float,
) -> LLMResponse:
    """Invoke an OpenAI, Ollama, or OpenAI-compatible Chat Completions API."""
    api_base = kwargs.get('api_base')
    if not api_base:
        api_base = (
            'http://localhost:11434/v1'
            if provider == 'ollama_chat'
            else 'https://api.openai.com/v1'
        )
    url = api_base.rstrip('/') + '/chat/completions'

    api_key = kwargs.get('api_key') or os.environ.get('OPENAI_API_KEY')
    headers = {'Content-Type': 'application/json'}
    if api_key:
        headers['Authorization'] = 'Bearer {0}'.format(api_key)
    elif provider == 'openai':
        raise LMNotConfiguredError(
            'No API key configured for {0} (set OPENAI_API_KEY).'.format(
                full_model,
            )
        )

    wire_messages: list[dict[str, Any]] = []
    for msg in messages:
        role = msg['role']
        if role == 'assistant' and msg.get('tool_calls'):
            wire_messages.append({
                'role': 'assistant',
                'content': msg.get('content') or None,
                'tool_calls': [
                    {
                        'id': tc['id'],
                        'type': 'function',
                        'function': {
                            'name': tc['name'],
                            'arguments': json.dumps(
                                tc['arguments'], ensure_ascii=False,
                            ),
                        },
                    }
                    for tc in msg['tool_calls']
                ],
            })
        elif role == 'tool':
            wire_messages.append({
                'role': 'tool',
                'tool_call_id': msg['tool_call_id'],
                'content': str(msg.get('content') or ''),
            })
        else:
            wire_messages.append({
                'role': role,
                'content': str(msg.get('content') or ''),
            })

    payload: dict[str, Any] = {
        'model': model_id,
        'messages': wire_messages,
    }
    if kwargs.get('temperature') is not None:
        payload['temperature'] = kwargs['temperature']
    effective_max = (
        max_tokens if max_tokens is not None else kwargs.get('max_tokens')
    )
    if effective_max is not None:
        payload['max_completion_tokens'] = int(effective_max)
    if kwargs.get('reasoning_effort') is not None:
        payload['reasoning_effort'] = kwargs['reasoning_effort']

    if tools:
        payload['tools'] = [
            {
                'type': 'function',
                'function': {
                    'name': t['name'],
                    'description': t['description'],
                    'parameters': t['parameters'],
                },
            }
            for t in tools
        ]
    elif response_schema is not None:
        payload['response_format'] = {
            'type': 'json_schema',
            'json_schema': {
                'name': response_schema_name or 'structured_output',
                'schema': response_schema,
                'strict': False,
            },
        }

    try:
        data = _http_post_json(
            url, headers, payload, timeout=timeout, model=full_model,
        )
    except LMInvalidRequestError:
        if 'response_format' not in payload:
            raise
        # Fallback for OpenAI-compatible servers that only accept json_object.
        payload['response_format'] = {'type': 'json_object'}
        data = _http_post_json(
            url, headers, payload, timeout=timeout, model=full_model,
        )

    choice = (data.get('choices') or [{}])[0]
    message = choice.get('message') or {}
    content = message.get('content') or ''
    if isinstance(content, list):
        content = ''.join(
            part.get('text', '') for part in content if isinstance(part, dict)
        )

    parsed_calls: list[ToolCall] = []
    for tc in message.get('tool_calls') or []:
        fn = tc.get('function') or {}
        parsed_calls.append(ToolCall(
            id=str(tc.get('id') or uuid.uuid4().hex[:12]),
            name=str(fn.get('name') or ''),
            arguments=_parse_tool_args(fn.get('arguments')),
        ))

    return LLMResponse(
        content=str(content),
        tool_calls=parsed_calls,
        usage=dict(data.get('usage') or {}),
        cost=None,
        model=str(data.get('model') or full_model),
        raw=data,
    )


def _call_anthropic(
    model_id: str,
    full_model: str,
    messages: list[dict[str, Any]],
    *,
    kwargs: dict[str, Any],
    tools: list[dict[str, Any]] | None,
    response_schema: dict[str, Any] | None,
    response_schema_name: str | None,
    max_tokens: int | None,
    timeout: float,
) -> LLMResponse:
    """Invoke the Anthropic Messages API with prompt caching & native tools."""
    api_base = kwargs.get('api_base') or 'https://api.anthropic.com'
    url = api_base.rstrip('/') + '/v1/messages'
    api_key = kwargs.get('api_key') or os.environ.get('ANTHROPIC_API_KEY')
    if not api_key:
        raise LMNotConfiguredError(
            'No API key configured for {0} (set ANTHROPIC_API_KEY).'.format(
                full_model,
            )
        )

    headers = {
        'Content-Type': 'application/json',
        'x-api-key': api_key,
        'anthropic-version': _ANTHROPIC_VERSION,
    }
    use_cache = bool(kwargs.get('prompt_cache'))

    system_parts: list[str] = []
    wire_messages: list[dict[str, Any]] = []
    for msg in messages:
        role = msg['role']
        if role == 'system':
            system_parts.append(str(msg.get('content') or ''))
            continue
        if role == 'assistant' and msg.get('tool_calls'):
            blocks: list[dict[str, Any]] = []
            if msg.get('content'):
                blocks.append({'type': 'text', 'text': str(msg['content'])})
            for tc in msg['tool_calls']:
                blocks.append({
                    'type': 'tool_use',
                    'id': tc['id'],
                    'name': tc['name'],
                    'input': tc['arguments'],
                })
            wire_messages.append({'role': 'assistant', 'content': blocks})
            continue
        if role == 'tool':
            block = {
                'type': 'tool_result',
                'tool_use_id': msg['tool_call_id'],
                'content': str(msg.get('content') or ''),
            }
            if (wire_messages and wire_messages[-1]['role'] == 'user'
                    and isinstance(wire_messages[-1]['content'], list)):
                wire_messages[-1]['content'].append(block)
            else:
                wire_messages.append({'role': 'user', 'content': [block]})
            continue
        wire_messages.append({
            'role': role,
            'content': [{'type': 'text', 'text': str(msg.get('content') or '')}],
        })

    if use_cache and len(wire_messages) >= 2:
        # Place a cache breakpoint on the latest user/tool turn so growing
        # multi-turn histories hit Anthropic's prompt cache.
        last_content = wire_messages[-1].get('content')
        if isinstance(last_content, list) and last_content:
            last_content[-1] = {
                **last_content[-1],
                'cache_control': {'type': 'ephemeral'},
            }

    effective_max = int(
        max_tokens if max_tokens is not None
        else (kwargs.get('max_tokens') or _ANTHROPIC_DEFAULT_MAX_TOKENS)
    )
    payload: dict[str, Any] = {
        'model': model_id,
        'max_tokens': effective_max,
        'messages': wire_messages,
    }
    if system_parts:
        system_text = '\n\n'.join(system_parts)
        if use_cache:
            payload['system'] = [{
                'type': 'text',
                'text': system_text,
                'cache_control': {'type': 'ephemeral'},
            }]
        else:
            payload['system'] = system_text

    if kwargs.get('temperature') is not None:
        payload['temperature'] = kwargs['temperature']

    forced_schema_tool: str | None = None
    if tools:
        payload['tools'] = [
            {
                'name': t['name'],
                'description': t['description'],
                'input_schema': t['parameters'],
            }
            for t in tools
        ]
    elif response_schema is not None:
        forced_schema_tool = response_schema_name or 'structured_output'
        payload['tools'] = [{
            'name': forced_schema_tool,
            'description': 'Return the structured JSON result.',
            'input_schema': response_schema,
        }]
        payload['tool_choice'] = {'type': 'tool', 'name': forced_schema_tool}

    data = _http_post_json(
        url, headers, payload, timeout=timeout, model=full_model,
    )

    text_chunks: list[str] = []
    parsed_calls: list[ToolCall] = []
    structured_json: str | None = None
    for block in data.get('content') or []:
        btype = block.get('type')
        if btype == 'text':
            text_chunks.append(str(block.get('text') or ''))
        elif btype == 'tool_use':
            name = str(block.get('name') or '')
            inp = block.get('input') or {}
            if forced_schema_tool and name == forced_schema_tool:
                structured_json = json.dumps(inp, ensure_ascii=False)
            else:
                parsed_calls.append(ToolCall(
                    id=str(block.get('id') or uuid.uuid4().hex[:12]),
                    name=name,
                    arguments=inp if isinstance(inp, dict) else {},
                ))

    raw_usage = data.get('usage') or {}
    norm_usage = {
        'prompt_tokens': int(raw_usage.get('input_tokens') or 0),
        'completion_tokens': int(raw_usage.get('output_tokens') or 0),
        'cache_read_input_tokens': int(
            raw_usage.get('cache_read_input_tokens') or 0,
        ),
        'cache_creation_input_tokens': int(
            raw_usage.get('cache_creation_input_tokens') or 0,
        ),
    }

    return LLMResponse(
        content=(
            structured_json if structured_json is not None
            else ''.join(text_chunks)
        ),
        tool_calls=parsed_calls,
        usage=norm_usage,
        cost=None,
        model=str(data.get('model') or full_model),
        raw=data,
    )


def _call_gemini(
    model_id: str,
    full_model: str,
    messages: list[dict[str, Any]],
    *,
    kwargs: dict[str, Any],
    tools: list[dict[str, Any]] | None,
    response_schema: dict[str, Any] | None,
    max_tokens: int | None,
    timeout: float,
) -> LLMResponse:
    """Invoke the Google Gemini ``generateContent`` REST API."""
    api_key = (
        kwargs.get('api_key')
        or os.environ.get('GEMINI_API_KEY')
        or os.environ.get('GOOGLE_API_KEY')
    )
    if not api_key:
        raise LMNotConfiguredError(
            'No API key configured for {0} (set GEMINI_API_KEY).'.format(
                full_model,
            )
        )
    api_base = (
        kwargs.get('api_base')
        or 'https://generativelanguage.googleapis.com/v1beta'
    )
    url = '{0}/models/{1}:generateContent?key={2}'.format(
        api_base.rstrip('/'), model_id, api_key,
    )
    headers = {'Content-Type': 'application/json'}

    system_parts: list[str] = []
    contents: list[dict[str, Any]] = []
    for msg in messages:
        role = msg['role']
        if role == 'system':
            system_parts.append(str(msg.get('content') or ''))
            continue
        if role == 'assistant' and msg.get('tool_calls'):
            parts: list[dict[str, Any]] = []
            if msg.get('content'):
                parts.append({'text': str(msg['content'])})
            for tc in msg['tool_calls']:
                parts.append({
                    'functionCall': {
                        'name': tc['name'],
                        'args': tc['arguments'],
                    },
                })
            contents.append({'role': 'model', 'parts': parts})
            continue
        if role == 'tool':
            part = {
                'functionResponse': {
                    'name': msg.get('name') or 'tool',
                    'response': {'result': str(msg.get('content') or '')},
                },
            }
            if contents and contents[-1]['role'] == 'user':
                contents[-1]['parts'].append(part)
            else:
                contents.append({'role': 'user', 'parts': [part]})
            continue
        gem_role = 'model' if role == 'assistant' else 'user'
        contents.append({
            'role': gem_role,
            'parts': [{'text': str(msg.get('content') or '')}],
        })

    gen_cfg: dict[str, Any] = {}
    if kwargs.get('temperature') is not None:
        gen_cfg['temperature'] = kwargs['temperature']
    effective_max = (
        max_tokens if max_tokens is not None else kwargs.get('max_tokens')
    )
    if effective_max is not None:
        gen_cfg['maxOutputTokens'] = int(effective_max)
    if response_schema is not None and not tools:
        gen_cfg['responseMimeType'] = 'application/json'
        gen_cfg['responseSchema'] = _inline_json_schema_refs(
            response_schema, strip_additional_properties=True,
        )

    payload: dict[str, Any] = {'contents': contents}
    if system_parts:
        payload['systemInstruction'] = {
            'parts': [{'text': '\n\n'.join(system_parts)}],
        }
    if gen_cfg:
        payload['generationConfig'] = gen_cfg
    if tools:
        payload['tools'] = [{
            'functionDeclarations': [
                {
                    'name': t['name'],
                    'description': t['description'],
                    'parameters': _inline_json_schema_refs(
                        t['parameters'], strip_additional_properties=True,
                    ),
                }
                for t in tools
            ],
        }]

    data = _http_post_json(
        url, headers, payload, timeout=timeout, model=full_model,
    )

    candidate = (data.get('candidates') or [{}])[0]
    parts = (candidate.get('content') or {}).get('parts') or []
    text_chunks: list[str] = []
    parsed_calls: list[ToolCall] = []
    for part in parts:
        if 'text' in part and not part.get('thought'):
            text_chunks.append(str(part['text']))
        if 'functionCall' in part:
            fc = part['functionCall']
            parsed_calls.append(ToolCall(
                id=uuid.uuid4().hex[:12],
                name=str(fc.get('name') or ''),
                arguments=_parse_tool_args(fc.get('args')),
            ))

    meta = data.get('usageMetadata') or {}
    norm_usage = {
        'prompt_tokens': int(meta.get('promptTokenCount') or 0),
        'completion_tokens': int(meta.get('candidatesTokenCount') or 0),
        'prompt_tokens_details': {
            'cached_tokens': int(meta.get('cachedContentTokenCount') or 0),
        },
        'completion_tokens_details': {
            'reasoning_tokens': int(meta.get('thoughtsTokenCount') or 0),
        },
    }

    return LLMResponse(
        content=''.join(text_chunks),
        tool_calls=parsed_calls,
        usage=norm_usage,
        cost=None,
        model=str(data.get('modelVersion') or full_model),
        raw=data,
    )


# =====================================================================
# LLMClient (replaces dspy.LM)
# =====================================================================

class LLMClient:
    """Thin multi-provider LLM client with history and copy support.

    Exposes ``.model``, ``.kwargs``, ``.copy(**overrides)``, and
    ``update_history(entry)`` so ``UsageRecordingLM``, ``FallbackLM``,
    ``llm_cache.lm_fingerprint``, and ``model_traits`` work directly.
    """

    def __init__(self, model: str, **kwargs: Any) -> None:
        self.model = model
        self.kwargs: dict[str, Any] = dict(kwargs)
        self.cache: bool = bool(self.kwargs.get('cache', False))
        self.history: list[dict[str, Any]] = []

    def copy(self, **overrides: Any) -> 'LLMClient':
        """Return a shallow copy with updated kwargs."""
        merged = dict(self.kwargs)
        merged.update(overrides)
        return type(self)(self.model, **merged)

    def update_history(self, entry: dict[str, Any]) -> None:
        """Record one completed call entry (hook for usage/call capture)."""
        self.history.append(entry)
        if len(self.history) > _MAX_HISTORY:
            del self.history[:-_MAX_HISTORY]
        with _GLOBAL_HISTORY_LOCK:
            GLOBAL_HISTORY.append(entry)
            if len(GLOBAL_HISTORY) > _MAX_GLOBAL_HISTORY:
                del GLOBAL_HISTORY[:-_MAX_GLOBAL_HISTORY]

    def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        response_schema: dict[str, Any] | None = None,
        response_schema_name: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        """Run one provider completion and record its history entry."""
        provider, model_id = _split_provider_model(self.model)
        timeout = float(self.kwargs.get('timeout') or _DEFAULT_TIMEOUT_SECONDS)

        if provider == 'anthropic':
            response = _call_anthropic(
                model_id, self.model, messages,
                kwargs=self.kwargs, tools=tools,
                response_schema=response_schema,
                response_schema_name=response_schema_name,
                max_tokens=max_tokens, timeout=timeout,
            )
        elif provider == 'gemini':
            response = _call_gemini(
                model_id, self.model, messages,
                kwargs=self.kwargs, tools=tools,
                response_schema=response_schema,
                max_tokens=max_tokens, timeout=timeout,
            )
        elif provider in ('openai', 'ollama_chat'):
            response = _call_openai(
                model_id, self.model, messages,
                provider=provider, kwargs=self.kwargs, tools=tools,
                response_schema=response_schema,
                response_schema_name=response_schema_name,
                max_tokens=max_tokens, timeout=timeout,
            )
        else:
            raise LMNotConfiguredError(
                'Unsupported provider prefix {0!r} in model {1!r}.'.format(
                    provider, self.model,
                )
            )

        entry = {
            'timestamp': datetime.datetime.now(
                datetime.timezone.utc,
            ).isoformat(),
            'uuid': uuid.uuid4().hex,
            'model': self.model,
            'response_model': response.model,
            'model_type': 'chat',
            'messages': messages,
            'outputs': [response.content] if response.content else [
                {'tool_calls': [dataclasses.asdict(tc)
                                for tc in response.tool_calls]},
            ],
            'usage': response.usage,
            'cost': response.cost,
            'kwargs': self.kwargs,
        }
        self.update_history(entry)
        return response

    def __call__(
        self,
        messages: list[dict[str, Any]] | None = None,
        *,
        prompt: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        response_schema: dict[str, Any] | None = None,
        response_schema_name: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        if messages is None:
            messages = [{'role': 'user', 'content': prompt or ''}]
        return self.complete(
            messages,
            tools=tools,
            response_schema=response_schema,
            response_schema_name=response_schema_name,
            max_tokens=max_tokens,
        )


# =====================================================================
# Structured Output Caller (replaces dspy.Predict / ChainOfThought)
# =====================================================================

_FENCE_RE = re.compile(
    r'^\s*```(?:json)?\s*(.*?)\s*```\s*$', re.DOTALL | re.IGNORECASE,
)


def _format_inputs(
    spec: type[PromptSpec], values: dict[str, Any],
) -> str:
    """Render named input fields cleanly into a single user message."""
    sections: list[str] = []
    for name in spec.input_fields:
        if name not in values:
            continue
        val = values[name]
        rendered = (
            val if isinstance(val, str)
            else json.dumps(val, ensure_ascii=False, default=str)
        )
        sections.append('## {0}\n{1}'.format(name, rendered))
    # Include any extra keys passed by callers.
    for name, val in values.items():
        if name in spec.input_fields:
            continue
        rendered = (
            val if isinstance(val, str)
            else json.dumps(val, ensure_ascii=False, default=str)
        )
        sections.append('## {0}\n{1}'.format(name, rendered))
    return '\n\n'.join(sections)


def _decode_json_dict(text: str) -> dict[str, Any]:
    """Parse JSON from model text, tolerating fences and minor syntax issues."""
    cleaned = text.strip()
    match = _FENCE_RE.match(cleaned)
    if match:
        cleaned = match.group(1).strip()
    try:
        parsed = json.loads(cleaned)
    except ValueError:
        parsed = json_repair.loads(cleaned)
    if not isinstance(parsed, dict):
        raise StructuredOutputError(
            'Expected JSON object from model, got {0}.'.format(
                type(parsed).__name__,
            )
        )
    return parsed


def _append_untrusted_clause(instructions: str) -> str:
    if untrusted.CLAUSE in instructions:
        return instructions
    return '{0}\n\n{1}'.format(
        instructions.rstrip(), untrusted.CLAUSE,
    ).strip()


class StructuredCaller:
    """Callable wrapper that executes a ``PromptSpec`` with JSON schema.

    Replaces ``StructuredOutput(AdaptiveReasoning(Sig))`` from DSPy.
    """

    def __init__(
        self,
        spec: type[PromptSpec],
        *,
        name: str = '',
        include_untrusted_clause: bool = True,
    ) -> None:
        self.spec = spec
        self.name = name or spec.__name__
        self.include_untrusted_clause = include_untrusted_clause

    @property
    def instructions(self) -> str:
        base = self.spec.instructions or ''
        return (
            _append_untrusted_clause(base)
            if self.include_untrusted_clause else base
        )

    def __call__(self, **kwargs: Any) -> Prediction:
        from ghost_investigator import usage as usage_mod

        lm = kwargs.pop('lm', None) or get_active_lm()
        if lm is None:
            raise LMNotConfiguredError(
                'No active LM configured for {0}.'.format(self.name),
            )
        max_tokens = kwargs.pop('max_tokens', None)

        output_model = self.spec.output_model()
        schema = output_model.model_json_schema()
        adapters.strip_unsupported_keywords(schema)

        system_prompt = (
            '{0}\n\nRespond with a single JSON object matching the '
            'requested schema. Do not wrap the response in prose.'
        ).format(self.instructions)
        messages = [
            {'role': 'system', 'content': system_prompt},
            {'role': 'user', 'content': _format_inputs(self.spec, kwargs)},
        ]

        with usage_mod.module_call(self.name):
            response = lm(
                messages=messages,
                response_schema=schema,
                response_schema_name=self.spec.__name__,
                max_tokens=max_tokens,
            )

        raw_dict = _decode_json_dict(response.content)
        try:
            validated = output_model.model_validate(raw_dict)
        except pydantic.ValidationError as first_err:
            # Repair bound violations once, matching adapters.py semantics.
            changed = False
            for field_name, field_spec in self.spec.output_fields.items():
                if field_name in raw_dict:
                    raw_dict[field_name], field_changed = (
                        adapters.repair_bounds(
                            field_spec.annotation, raw_dict[field_name],
                        )
                    )
                    changed = changed or field_changed
            if not changed:
                raise StructuredOutputError(
                    'Validation failed for {0}: {1}'.format(
                        self.name, first_err,
                    )
                ) from first_err
            try:
                validated = output_model.model_validate(raw_dict)
            except pydantic.ValidationError as second_err:
                raise StructuredOutputError(
                    'Validation failed for {0} after bound repair: '
                    '{1}'.format(self.name, second_err),
                ) from second_err
            logger.info('Repaired out-of-bounds output for %s.', self.name)

        return Prediction(**{
            name: getattr(validated, name)
            for name in self.spec.output_fields
        })


# =====================================================================
# Native Multi-Tool-Calling Agent Loop (replaces dspy.ReAct)
# =====================================================================

def _invoke_tool(
    func: Callable[..., Any],
    arguments: dict[str, Any],
) -> str:
    """Call one tool safely, returning its string result or error message."""
    try:
        sig = inspect.signature(func)
        accepted = {
            k: v for k, v in arguments.items()
            if k in sig.parameters
            or any(
                p.kind == inspect.Parameter.VAR_KEYWORD
                for p in sig.parameters.values()
            )
        }
        result = func(**accepted)
        if result is None:
            return ''
        return result if isinstance(result, str) else json.dumps(
            result, ensure_ascii=False, default=str,
        )
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning(
            'Tool %s raised %s: %s', func.__name__, type(exc).__name__, exc,
        )
        return 'Error calling {0}: {1}: {2}'.format(
            func.__name__, type(exc).__name__, exc,
        )


def run_tool_loop(
    *,
    instructions: str,
    inputs: dict[str, Any],
    tools: list[Callable[..., Any]],
    lm: Any = None,
    max_turns: int = 12,
    stop_when: Callable[[], bool] | None = None,
    parallel_tool_calls: bool = True,
    include_untrusted_clause: bool = True,
) -> ToolLoopResult:
    """Execute a native multi-turn tool-calling agent loop.

    Supports multiple parallel tool calls in a single model turn (unlike
    ``dspy.ReAct``, which forces one tool call per turn).

    Args:
        instructions: System instructions for the agent.
        inputs: Named input sections rendered into the initial user turn.
        tools: Python callables exposed as native tools.
        lm: ``LLMClient`` to invoke (defaults to active LM).
        max_turns: Maximum number of LLM turns before stopping.
        stop_when: Optional predicate checked after each tool batch;
            stops the loop early when True.
        parallel_tool_calls: Execute multiple tool calls from one turn
            concurrently when True.
        include_untrusted_clause: Append ``untrusted.CLAUSE`` to system
            instructions when True.

    Returns:
        ``ToolLoopResult`` with the closing summary text and counters.
    """
    active_lm = lm or get_active_lm()
    if active_lm is None:
        raise LMNotConfiguredError('No active LM configured for tool loop.')

    system_prompt = (
        _append_untrusted_clause(instructions)
        if include_untrusted_clause else instructions
    )
    user_sections = []
    for key, val in inputs.items():
        rendered = (
            val if isinstance(val, str)
            else json.dumps(val, ensure_ascii=False, default=str)
        )
        user_sections.append('## {0}\n{1}'.format(key, rendered))
    user_prompt = '\n\n'.join(user_sections)

    tool_map: dict[str, Callable[..., Any]] = {f.__name__: f for f in tools}
    tool_specs = [function_to_tool_spec(f) for f in tools]

    messages: list[dict[str, Any]] = [
        {'role': 'system', 'content': system_prompt},
        {'role': 'user', 'content': user_prompt},
    ]

    last_text = ''
    total_tool_calls = 0
    turns_run = 0

    for turn in range(1, max(1, int(max_turns)) + 1):
        turns_run = turn
        response = active_lm(messages=messages, tools=tool_specs)
        if response.content:
            last_text = response.content

        if not response.tool_calls:
            break

        messages.append({
            'role': 'assistant',
            'content': response.content,
            'tool_calls': [
                {
                    'id': tc.id,
                    'name': tc.name,
                    'arguments': tc.arguments,
                }
                for tc in response.tool_calls
            ],
        })

        calls = response.tool_calls
        total_tool_calls += len(calls)

        if parallel_tool_calls and len(calls) > 1:
            results: list[str] = [''] * len(calls)

            def _run_one(idx: int, tc: ToolCall) -> tuple[int, str]:
                fn = tool_map.get(tc.name)
                if fn is None:
                    return idx, 'Unknown tool: {0}'.format(tc.name)
                return idx, _invoke_tool(fn, tc.arguments)

            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(len(calls), 8),
            ) as pool:
                futures = [
                    pool.submit(
                        contextvars.copy_context().run, _run_one, i, tc,
                    )
                    for i, tc in enumerate(calls)
                ]
                for fut in concurrent.futures.as_completed(futures):
                    idx, out = fut.result()
                    results[idx] = out
        else:
            results = []
            for tc in calls:
                fn = tool_map.get(tc.name)
                if fn is None:
                    results.append('Unknown tool: {0}'.format(tc.name))
                else:
                    results.append(_invoke_tool(fn, tc.arguments))

        for tc, result_text in zip(calls, results):
            messages.append({
                'role': 'tool',
                'tool_call_id': tc.id,
                'name': tc.name,
                'content': result_text,
            })

        if stop_when is not None and stop_when():
            break

    return ToolLoopResult(
        summary=last_text,
        turns=turns_run,
        tool_calls_made=total_tool_calls,
        messages=messages,
    )
