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
"""Shared text utilities for keyword extraction and tokenisation."""

import re


_BASE_STOP_WORDS = frozenset({
    'a', 'an', 'the', 'is', 'are', 'was', 'were', 'be',
    'been', 'have', 'has', 'had', 'do', 'does', 'did',
    'will', 'would', 'could', 'should', 'may', 'might',
    'shall', 'can', 'need', 'for', 'in', 'on', 'at', 'to',
    'of', 'and', 'or', 'but', 'if', 'when', 'where', 'what',
    'which', 'who', 'how', 'why', 'any', 'all', 'some',
    'this', 'that', 'these', 'those', 'with', 'from', 'by',
    'about', 'into', 'through', 'during', 'there', 'their',
    'they', 'them', 'than', 'then', 'user', 'account',
    'event', 'log', 'windows', 'system',
})


def extract_keywords(
    text: str,
    extra_stop_words: frozenset[str] | None = None,
    max_keywords: int = 20,
) -> list[str]:
    """Extract meaningful keywords from a text string.

    Tokenises text into lowercase alphabetic tokens of three or
    more characters, removes stop words, deduplicates, and
    returns up to max_keywords results.

    Args:
        text (str): The question or phrase to tokenise.
        extra_stop_words (frozenset[str] | None): Optional
            domain-specific stop words to merge with the base
            set.
        max_keywords (int): Maximum number of keywords to
            return.

    Returns:
        List of lowercase keyword strings, deduplicated, with
        stop words removed.
    """
    stop_words = _BASE_STOP_WORDS
    if extra_stop_words:
        stop_words = _BASE_STOP_WORDS | extra_stop_words

    tokens = re.findall(r'[a-zA-Z]{3,}', text.lower())
    seen: set[str] = set()
    result: list[str] = []
    for token in tokens:
        if token not in stop_words and token not in seen:
            seen.add(token)
            result.append(token)
        if len(result) >= max_keywords:
            break
    return result


def keyword_similarity(
    text_a: str,
    text_b: str,
    extra_stop_words: frozenset[str] | None = None,
    max_keywords: int = 15,
) -> float:
    """Compute Jaccard similarity of keyword sets.

    Args:
        text_a (str): First text to compare.
        text_b (str): Second text to compare.
        extra_stop_words (frozenset[str] | None): Optional
            additional stop words.
        max_keywords (int): Maximum keywords extracted per
            text.

    Returns:
        Jaccard similarity between 0.0 and 1.0.  Returns
        0.0 when either text produces no keywords.
    """
    kw_a = set(extract_keywords(
        text_a,
        extra_stop_words=extra_stop_words,
        max_keywords=max_keywords,
    ))
    kw_b = set(extract_keywords(
        text_b,
        extra_stop_words=extra_stop_words,
        max_keywords=max_keywords,
    ))
    if not kw_a or not kw_b:
        return 0.0
    return len(kw_a & kw_b) / len(kw_a | kw_b)
