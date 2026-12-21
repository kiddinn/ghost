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
"""Setup file for the Timesketch AI Investigator."""

from setuptools import find_packages, setup

setup(
    name='ghost-investigator',
    version='20240101',
    description=(
        'AI-powered multi-agent forensic investigation'
        ' tool for Timesketch'
    ),
    url='https://github.com/timesketch/timesketch',
    license='Apache License, Version 2.0',
    packages=find_packages(exclude=('evals', 'evals.*')),
    include_package_data=True,
    package_data={
        'ghost_investigator': [
            'investigator_config.yaml',
            'data/.gitkeep',
        ],
    },
    install_requires=[
        'dspy>=3.5.0',
        'json_repair>=0.30',
        'pandas',
        'pydantic>=2.0',
        'pyyaml',
        'click',
        'requests',
        'luqum>=0.13',
        'burr>=0.40',
        'plotly>=5.0',
        'markdown>=3.5',
        # Extraction plugins (v4 Phase 9.x). Pure-Python deps; the
        # plugin layer imports these lazily so a missing wheel only
        # disables the affected plugin rather than the whole tool.
        'pefile>=2024.8.26',
        'python-evtx>=0.7.4',
    ],
    entry_points={
        'console_scripts': [
            'ghost=ghost_investigator.cli:main',
            'ghost-mcp=ghost_investigator.mcp_server:main',
        ],
    },
    python_requires='>=3.10',
)
