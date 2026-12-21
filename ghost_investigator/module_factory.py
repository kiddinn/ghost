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
"""Centralized structured-LLM caller factory.

Single point of creation for all ``StructuredCaller`` modules used
across the investigator. Enables consistent instrumentation, caching,
and testing.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.llm_cache import LLMResponseCache

from ghost_investigator.llm_cache import (
    CACHE_MODE_OFF,
    CachedModule,
)
from ghost_investigator.llm_runtime import (
    PromptSpec,
    StructuredCaller,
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


class ModuleFactory:
    """Creates and caches ``StructuredCaller`` instances for the investigator.

    All callers are lazily created on first access and cached for the
    lifetime of the factory instance.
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
        spec: type[PromptSpec],
    ) -> object:
        if name not in self._cache:
            module = StructuredCaller(spec, name=name)
            self._cache[name] = self._wrap_if_caching(
                name, module,
            )
            logger.debug('Created module: %s', name)
        return self._cache[name]

    @property
    def should_ask_human(self) -> object:
        return self._get_or_create('should_ask_human', ShouldAskHuman)

    @property
    def detect_contradiction(self) -> object:
        return self._get_or_create(
            'detect_contradiction', DetectContradiction,
        )

    @property
    def evaluate_hypothesis(self) -> object:
        return self._get_or_create(
            'evaluate_hypothesis', EvaluateHypothesis,
        )

    @property
    def classify_attack(self) -> object:
        return self._get_or_create('classify_attack', ClassifyToAttack)

    @property
    def decompose_question(self) -> object:
        return self._get_or_create('decompose_question', DecomposeQuestion)

    @property
    def assess_completeness(self) -> object:
        return self._get_or_create('assess_completeness', AssessInvestigation)

    @property
    def generate_followup(self) -> object:
        return self._get_or_create('generate_followup', GenerateFollowup)

    @property
    def summarise_iterations(self) -> object:
        return self._get_or_create('summarise_iterations', SummariseIterations)

    @property
    def compile_report(self) -> object:
        return self._get_or_create('compile_report', CompileReport)

    @property
    def craft_query(self) -> object:
        return self._get_or_create('craft_query', CraftQuery)

    @property
    def classify_request(self) -> object:
        return self._get_or_create('classify_request', ClassifyRequest)

    @property
    def answer_quickly(self) -> object:
        return self._get_or_create('answer_quickly', AnswerQuickly)

    @property
    def summarise_artifact(self) -> object:
        from ghost_investigator.sigs.artifact_summary import (
            SummariseArtifact,
        )
        return self._get_or_create('summarise_artifact', SummariseArtifact)

    @property
    def extract_from_artefact(self) -> object:
        from ghost_investigator.sigs.artifact_extract import (
            ExtractFromArtefact,
        )
        return self._get_or_create(
            'extract_from_artefact', ExtractFromArtefact,
        )

    @property
    def explore_schema(self) -> object:
        return self._get_or_create('explore_schema', ExploreSchema)

    @property
    def ask_windows_expert(self) -> object:
        return self._get_or_create('ask_windows_expert', AskWindowsExpert)

    @property
    def ask_macos_expert(self) -> object:
        return self._get_or_create('ask_macos_expert', AskMacOSExpert)

    @property
    def ask_linux_expert(self) -> object:
        return self._get_or_create('ask_linux_expert', AskLinuxExpert)

    @property
    def extract_learning(self) -> object:
        return self._get_or_create('extract_learning', ExtractForensicLearning)

    @property
    def extract_sketch_facts(self) -> object:
        return self._get_or_create('extract_sketch_facts', ExtractSketchFacts)

    @property
    def consult_case_knowledge(self) -> object:
        return self._get_or_create(
            'consult_case_knowledge', ConsultCaseKnowledge,
        )

    @property
    def verify_findings(self) -> object:
        return self._get_or_create('verify_findings', VerifyFindings)

    @property
    def plan_action(self) -> object:
        return self._get_or_create('plan_action', PlanAction)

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
