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
"""Service layer for standalone and long-running modes.

Architecture:

    Standalone (one-shot):
        service = InvestigationService(config_path='...')
        result  = service.run_once(sketch, question)

    Interactive (follow-up questions in same session):
        result2 = service.run_followup(
            sketch, question2, previous_result=result,
        )

    Service (continuous job processing):
        class MyQueue(BaseJobSource): ...
        service.run_service(MyQueue())

    To implement a custom job source (e.g. Redis, HTTP
    webhook, file watcher) subclass BaseJobSource and
    implement the three abstract methods.
"""

from __future__ import annotations

import abc
import collections.abc
import dataclasses
import logging
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

    from ghost_investigator.agents.action_agent import (
        ActionResult,
    )
    from ghost_investigator.graph.state import (
        QuickAnswerResult,
    )

logger = logging.getLogger(
    'ghost_investigator.service'
)


@dataclasses.dataclass
class InvestigationJobContext:
    """A single investigation job with its runtime context."""

    sketch_id: str
    question: str
    sketch: object = None
    config_path: str | None = None
    save_artifacts: bool = True
    metadata: dict = dataclasses.field(
        default_factory=dict,
    )


class BaseJobSource(abc.ABC):
    """Abstract interface for investigation job sources.

    Implement this to plug any backing store (Redis, file,
    HTTP endpoint, message bus) into
    :class:`InvestigationService`.
    """

    @abc.abstractmethod
    def next_job(self) -> InvestigationJobContext | None:
        """Return the next pending job or None if empty.

        Returns:
            InvestigationJobContext ready to be processed,
            or None.
        """

    @abc.abstractmethod
    def on_complete(
        self,
        job: InvestigationJobContext,
        result: object,
    ) -> None:
        """Called when a job finishes successfully.

        Args:
            job (InvestigationJobContext): The job that
                completed.
            result (object): The InvestigationResult
                produced.
        """

    @abc.abstractmethod
    def on_error(
        self,
        job: InvestigationJobContext,
        error: Exception,
    ) -> None:
        """Called when a job fails.

        Args:
            job (InvestigationJobContext): The job that
                failed.
            error (Exception): The exception that was
                raised.
        """


class InvestigationService:
    """Runs investigations against jobs or a single question.

    Decouples the execution engine from job delivery so the
    same core can power an interactive CLI session, a
    one-shot script, or a long-running service with an
    external queue.
    """

    def __init__(self, config_path: str | None = None):
        """Initialise the service.

        Args:
            config_path (str | None): Optional path to the
                investigator YAML config file.  Defaults to
                the built-in template or
                INVESTIGATOR_CONFIG env var.
        """
        self._config_path = config_path

    def run_once(
        self,
        sketch,
        question: str,
        config_path: str | None = None,
        progress_callback: 'Callable | None' = None,
        save_artifacts: bool = True,
    ) -> object:
        """Run a single fresh investigation.

        Args:
            sketch (object): ``backends.timesketch.Sketch``
                instance.
            question (str): The forensic investigation
                question.
            config_path (str | None): Optional config path
                override.  Falls back to the service-level
                config_path when not provided.
            progress_callback (Callable | None): Optional
                callable receiving (event, data) tuples
                for real-time progress reporting.
            save_artifacts (bool): Whether to persist
                views, labels, stories, and attributes to
                Timesketch. Defaults to True.

        Returns:
            InvestigationResult.
        """
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.pipeline import (
            run_investigation,
        )

        return run_investigation(
            sketch=sketch,
            question=question,
            config_path=config_path or self._config_path,
            progress_callback=progress_callback,
            save_artifacts=save_artifacts,
        )

    def run_followup(
        self,
        sketch,
        question: str,
        previous_result: object,
        progress_callback: 'Callable | None' = None,
    ) -> object:
        """Run a follow-up investigation from a prior result.

        Reuses the schema already discovered so no redundant
        API calls are made, and passes previous findings as
        context to the investigator agent so it avoids
        re-asking answered questions.

        Args:
            sketch (object): ``backends.timesketch.Sketch``
                instance.
            question (str): The follow-up forensic question.
            previous_result (object): InvestigationResult
                from a prior call.
            progress_callback (Callable | None): Optional
                progress reporting callable.

        Returns:
            InvestigationResult for the follow-up question.
        """
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.pipeline import (
            run_investigation,
        )

        return run_investigation(
            sketch=sketch,
            question=question,
            config_path=self._config_path,
            previous_result=previous_result,
            progress_callback=progress_callback,
        )

    def run_request(
        self,
        sketch: object,
        question: str,
        previous_result: object | None = None,
        progress_callback: (
            collections.abc.Callable[[str, dict], None]
            | None
        ) = None,
    ) -> 'InvestigationResult | ActionResult | QuickAnswerResult':
        """Route a request to investigation, action, or quick-answer.

        Classifies the request and delegates to the
        appropriate execution path. Action and quick-answer
        commands skip the investigation loop entirely.

        Args:
            sketch (object): Timesketch Sketch instance.
            question (str): Raw user input.
            previous_result (object | None): Prior result
                for follow-up context.
            progress_callback (Callable | None): Optional
                progress reporting callable.

        Returns:
            InvestigationResult, ActionResult, or
            QuickAnswerResult depending on the routed path.
        """
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.pipeline import (
            run_request,
        )

        return run_request(
            sketch,
            question,
            config_path=self._config_path,
            previous_result=previous_result,
            progress_callback=progress_callback,
        )

    def run_service(
        self,
        job_source: BaseJobSource,
        poll_interval: float = 5.0,
    ) -> None:
        """Poll job_source continuously and process jobs.

        Runs until interrupted with Ctrl-C / SIGINT.

        Args:
            job_source (BaseJobSource): Source of
                InvestigationJobContext objects to process.
            poll_interval (float): Seconds to sleep when
                the queue is empty.
        """
        logger.info(
            'Investigation service started.'
            ' Polling every %.1fs.',
            poll_interval,
        )

        while True:
            job: InvestigationJobContext | None = None
            try:
                job = job_source.next_job()
                if job is None:
                    time.sleep(poll_interval)
                    continue

                logger.info(
                    'Processing job: sketch=%s,'
                    ' question=%r',
                    job.sketch_id,
                    job.question,
                )

                result = self.run_once(
                    sketch=job.sketch,
                    question=job.question,
                    config_path=job.config_path,
                    save_artifacts=job.save_artifacts,
                )
                job_source.on_complete(job, result)

            except KeyboardInterrupt:
                logger.info(
                    'Investigation service stopped.',
                )
                break
            except Exception as exception:  # pylint: disable=broad-except
                logger.error(
                    'Job processing error: %s',
                    exception,
                    exc_info=True,
                )
                if job is not None:
                    job_source.on_error(
                        job, exception,
                    )
