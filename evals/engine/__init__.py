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
"""In-memory stand-in for a Timesketch server.

``server.FakeServer(evaluate=True)`` serves the REST API from fixture
events and evaluates TSQ with ``tsq``, closely enough for judging
LLM-written queries; it is not a reimplementation. Known
approximations are listed in ``tsq.py``. Unsupported query features
raise ``UnsupportedQueryError`` and are recorded in the query log so
eval reports can flag engine gaps rather than blame the model.
"""
