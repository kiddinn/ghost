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
"""Centralized DSPy module factory.

Single point of creation for all DSPy modules used across
the investigator.  Enables consistent instrumentation,
caching, and testing.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import dspy

if TYPE_CHECKING:
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.llm_cache import LLMResponseCache

from ghost_investigator import adapters
from ghost_investigator import model_traits
from ghost_investigator import untrusted
from ghost_investigator import usage
from ghost_investigator.llm_cache import (
    CACHE_MODE_OFF,
    CachedModule,
)
from ghost_investigator.sigs.action import (
    ClassifyRequest,
    PlanAction,
)
from ghost_investigator.sigs.assessment import (
    AssessInvestigation,
    DetectContradiction,
    EvaluateHypothesis,
    SummariseIterations,
)
from ghost_investigator.sigs.correlation import (
    CorrelateFindings,
)
from ghost_investigator.sigs.data_requirements import (
    AssessDataRequirements,
    ClassifyDataGap,
)
from ghost_investigator.sigs.decomposition import (
    ClassifyToAttack,
    DecomposeQuestion,
    GenerateFollowup,
    ShouldAskHuman,
)
from ghost_investigator.sigs.platform import (
    AskLinuxExpert,
    AskMacOSExpert,
    AskWindowsExpert,
    ExtractSketchFacts,
)
from ghost_investigator.sigs.query import (
    ConsultCaseKnowledge,
    CraftQuery,
    ExploreSchema,
)
from ghost_investigator.sigs.quick_answer import (
    AnswerQuickly,
)
from ghost_investigator.sigs.report import (
    CompileReport,
)
from ghost_investigator.sigs.validation import (
    ExtractForensicLearning,
)
from ghost_investigator.sigs.verification import (
    VerifyFindings,
)


logger = logging.getLogger(
    'ghost_investigator.module_factory'
)


class AdaptiveReasoning(dspy.Module):
    """``ChainOfThought`` for plain models, ``Predict`` for reasoners.

    Models that think natively (Claude 5.x, OpenAI reasoning models,
    Gemini 2.5+) gain nothing from a prompt-level ``reasoning`` field
    and pay for it twice. The choice is made per call from the active
    LM, so one factory serves agents bound to different models.

    Args:
        signature: The DSPy signature to run.
    """

    def __init__(self, signature: type[dspy.Signature]) -> None:
        super().__init__()
        self.predict = dspy.Predict(signature)
        self.cot = dspy.ChainOfThought(signature)

    def forward(self, **kwargs: object) -> dspy.Prediction:
        """Run the variant suited to the active LM."""
        lm = kwargs.get('lm') or dspy.settings.lm
        if model_traits.lm_reasons_natively(lm):
            return self.predict(**kwargs)
        return self.cot(**kwargs)


class StructuredOutput(dspy.Module):
    """Runs a module with the structured-output adapter.

    Scoped per call (``dspy.context`` is thread-local), so modules
    built elsewhere keep DSPy's default adapter.

    Also records the call's token usage under ``name``.

    Args:
        inner: The module to run.
        name: Signature name used in usage accounting.
    """

    def __init__(self, inner: dspy.Module, name: str = '') -> None:
        super().__init__()
        self.inner = inner
        self.name = name or type(inner).__name__

    def forward(self, **kwargs: object) -> dspy.Prediction:
        """Call ``inner`` under the structured-output adapter."""
        with usage.module_call(self.name):
            with dspy.context(adapter=_STRUCTURED_ADAPTER):
                return self.inner(**kwargs)


_STRUCTURED_ADAPTER = adapters.StructuredJSONAdapter()


def add_untrusted_clause(module: dspy.Module) -> dspy.Module:
    """Append ``untrusted.CLAUSE`` to every predictor's instructions.

    One place for the prompt half of the untrusted-content boundary
    (the other half is ``untrusted.mark``). Idempotent.

    Args:
        module: A DSPy module; modified in place.

    Returns:
        The same module.
    """
    for _, predictor in module.named_predictors():
        signature = predictor.signature
        instructions = signature.instructions or ''
        if untrusted.CLAUSE not in instructions:
            predictor.signature = signature.with_instructions(
                '{0}\n\n{1}'.format(
                    instructions.rstrip(), untrusted.CLAUSE,
                ).strip(),
            )
    return module


class ModuleFactory:
    """Creates and caches DSPy modules for the investigator.

    All modules are lazily created on first access and
    cached for the lifetime of the factory instance.
    Agents and the orchestrator receive modules from a
    single factory, ensuring consistent configuration.

    Args:
        config: Investigator configuration (used for
            future instrumentation; modules themselves
            are stateless).
    """

    def __init__(
        self,
        config: 'InvestigatorConfig',
        llm_cache: 'LLMResponseCache | None' = None,
        cache_mode: str = CACHE_MODE_OFF,
    ) -> None:
        self._config = config
        self._cache: dict[str, object] = {}
        self._llm_cache = llm_cache
        self._cache_mode = cache_mode

    def _wrap_if_caching(
        self, name: str, module: object,
    ) -> object:
        if (
            self._llm_cache is None
            or self._cache_mode == CACHE_MODE_OFF
        ):
            return module
        return CachedModule(
            wrapped=module,
            signature=name,
            cache=self._llm_cache,
            mode=self._cache_mode,
        )

    def _get_or_create(
        self,
        name: str,
        factory_fn: object,
    ) -> object:
        if name not in self._cache:
            module = StructuredOutput(
                add_untrusted_clause(factory_fn()), name=name,
            )
            self._cache[name] = self._wrap_if_caching(
                name, module,
            )
            logger.debug('Created module: %s', name)
        return self._cache[name]

    @property
    def should_ask_human(self) -> object:
        return self._get_or_create(
            'should_ask_human',
            lambda: dspy.Predict(ShouldAskHuman),
        )

    @property
    def correlate_findings(self) -> object:
        return self._get_or_create(
            'correlate_findings',
            lambda: dspy.Predict(CorrelateFindings),
        )

    @property
    def detect_contradiction(self) -> object:
        return self._get_or_create(
            'detect_contradiction',
            lambda: dspy.Predict(DetectContradiction),
        )

    @property
    def evaluate_hypothesis(self) -> object:
        return self._get_or_create(
            'evaluate_hypothesis',
            lambda: AdaptiveReasoning(EvaluateHypothesis),
        )

    @property
    def classify_attack(self) -> object:
        return self._get_or_create(
            'classify_attack',
            lambda: dspy.Predict(ClassifyToAttack),
        )

    @property
    def decompose_question(self) -> object:
        return self._get_or_create(
            'decompose_question',
            lambda: AdaptiveReasoning(DecomposeQuestion),
        )

    @property
    def assess_completeness(self) -> object:
        return self._get_or_create(
            'assess_completeness',
            lambda: AdaptiveReasoning(AssessInvestigation),
        )

    @property
    def generate_followup(self) -> object:
        return self._get_or_create(
            'generate_followup',
            lambda: AdaptiveReasoning(GenerateFollowup),
        )

    @property
    def summarise_iterations(self) -> object:
        return self._get_or_create(
            'summarise_iterations',
            lambda: AdaptiveReasoning(SummariseIterations),
        )

    @property
    def compile_report(self) -> object:
        return self._get_or_create(
            'compile_report',
            lambda: AdaptiveReasoning(CompileReport),
        )

    @property
    def craft_query(self) -> object:
        return self._get_or_create(
            'craft_query',
            lambda: AdaptiveReasoning(CraftQuery),
        )

    @property
    def classify_request(self) -> object:
        return self._get_or_create(
            'classify_request',
            lambda: dspy.Predict(ClassifyRequest),
        )

    @property
    def answer_quickly(self) -> object:
        # ``Predict`` keeps the quick-answer path's two-LLM-call
        # budget; honesty rules in the sig docstring do the safety work.
        return self._get_or_create(
            'answer_quickly',
            lambda: dspy.Predict(AnswerQuickly),
        )

    @property
    def assess_data_requirements(self) -> object:
        # ``Predict`` because this is structured enumeration; a
        # reasoning chain adds tokens without adding faithfulness.
        return self._get_or_create(
            'assess_data_requirements',
            lambda: dspy.Predict(AssessDataRequirements),
        )

    @property
    def classify_data_gap(self) -> object:
        # ``Predict`` because this is a four-way labelling task.
        return self._get_or_create(
            'classify_data_gap',
            lambda: dspy.Predict(ClassifyDataGap),
        )

    @property
    def summarise_artifact(self) -> object:
        # ``Predict`` because faithful summarisation isn't a
        # reasoning step.
        from ghost_investigator.sigs.artifact_summary import (
            SummariseArtifact,
        )
        return self._get_or_create(
            'summarise_artifact',
            lambda: dspy.Predict(SummariseArtifact),
        )

    @property
    def extract_from_artefact(self) -> object:
        # Phase 8 -- single-call extraction step that proposes a
        # grep/strings invocation over an artefact's local bytes.
        # ``Predict`` (not ``ChainOfThought``) because the choice is
        # constrained to a tiny allow-list and the sig docstring
        # carries the honesty rules; reasoning would burn tokens
        # without changing the answer.
        from ghost_investigator.sigs.artifact_extract import (
            ExtractFromArtefact,
        )
        return self._get_or_create(
            'extract_from_artefact',
            lambda: dspy.Predict(ExtractFromArtefact),
        )

    @property
    def explore_schema(self) -> object:
        return self._get_or_create(
            'explore_schema',
            lambda: AdaptiveReasoning(ExploreSchema),
        )

    @property
    def ask_windows_expert(self) -> object:
        return self._get_or_create(
            'ask_windows_expert',
            lambda: AdaptiveReasoning(AskWindowsExpert),
        )

    @property
    def ask_macos_expert(self) -> object:
        return self._get_or_create(
            'ask_macos_expert',
            lambda: AdaptiveReasoning(AskMacOSExpert),
        )

    @property
    def ask_linux_expert(self) -> object:
        return self._get_or_create(
            'ask_linux_expert',
            lambda: AdaptiveReasoning(AskLinuxExpert),
        )

    @property
    def extract_learning(self) -> object:
        return self._get_or_create(
            'extract_learning',
            lambda: AdaptiveReasoning(ExtractForensicLearning),
        )

    @property
    def extract_sketch_facts(self) -> object:
        return self._get_or_create(
            'extract_sketch_facts',
            lambda: AdaptiveReasoning(ExtractSketchFacts),
        )

    @property
    def consult_case_knowledge(self) -> object:
        return self._get_or_create(
            'consult_case_knowledge',
            lambda: dspy.Predict(ConsultCaseKnowledge),
        )

    @property
    def verify_findings(self) -> object:
        return self._get_or_create(
            'verify_findings',
            lambda: dspy.Predict(VerifyFindings),
        )

    @property
    def plan_action(self) -> object:
        return self._get_or_create(
            'plan_action',
            lambda: AdaptiveReasoning(PlanAction),
        )

    def set_cache_audit(self, audit: object) -> None:
        """Attach an audit logger to the underlying LLM cache.

        Used by the orchestrator after it constructs its own
        ``AuditLogger`` so cache hit / miss / write events flow
        into the same JSONL stream as other audit records.

        Args:
            audit: An ``AuditLogger``-like callable. Pass
                ``None`` to detach.
        """
        if self._llm_cache is not None:
            self._llm_cache._audit = audit

    def get(self, name: str) -> object:
        """Get a module by name, raising if unknown.

        Args:
            name: Property name of the module.

        Returns:
            The DSPy module.

        Raises:
            AttributeError: If the name is not a known module.
        """
        if not hasattr(self, name):
            raise AttributeError(
                'Unknown module: {0!r}'.format(name)
            )
        return getattr(self, name)
