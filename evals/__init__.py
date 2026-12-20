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
"""Live-model evaluation harness for the investigator.

Runs the real investigation pipeline against real LLMs over an
in-memory sketch whose query engine evaluates Lucene query strings
and OpenSearch DSL against synthetic fixture events. See
``plans/model_modernization_v1.md`` Step 1.
"""
