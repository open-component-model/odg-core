"""
Regression tests for the orjson key-cache poisoning vulnerability (Trail of Bits / OpenAI disclosure,
2026-12-10): orjson caches parsed dict keys process-wide by an unseeded `xxh3_64` hash and returns
the cached string on a hash match without comparing the actual key, so a crafted key that collides
with a previously parsed key is decoded as that key (and vice versa). `meteorjson` (Trail of Bits'
fork) compares the key on cache hits.
"""

import importlib
import importlib.util
import json
import subprocess
import sys
import types

import meteorjson
import pytest

# published `xxh3_64` collision for the key `admin`
COLLIDING_KEY = 'group:tkim2bobgfja6gmln7n'

JSON_LIB = 'meteorjson'


def _loads_in_fresh_process(*documents: str) -> object:
    """
    Parses `documents` in order within a fresh interpreter (the key cache is process-global and
    cannot be reset) and returns the result of the last document.
    """
    script = (
        f'import json, sys, {JSON_LIB} as lib\n'
        'documents = json.loads(sys.argv[1])\n'
        'for document in documents:\n'
        '    result = lib.loads(document)\n'
        'print(json.dumps(result))\n'
    )
    completed_process = subprocess.run(
        [sys.executable, '-I', '-c', script, json.dumps(documents)],
        capture_output=True,
        check=True,
        text=True,
    )
    return json.loads(completed_process.stdout)


def test_colliding_key_is_not_decoded_as_cached_key():
    parsed = _loads_in_fresh_process(
        '{"admin":false}',
        f'{{"{COLLIDING_KEY}":true}}',
    )

    assert parsed == {COLLIDING_KEY: True}


def test_cached_colliding_key_does_not_replace_later_key():
    parsed = _loads_in_fresh_process(
        f'{{"{COLLIDING_KEY}":1}}',
        '{"admin":false}',
    )

    assert parsed == {'admin': False}


def test_colliding_keys_within_single_document_stay_distinct():
    parsed = _loads_in_fresh_process(f'{{"admin":false,"{COLLIDING_KEY}":true}}')

    assert parsed == {'admin': False, COLLIDING_KEY: True}


def test_colliding_nested_key_is_not_decoded_as_cached_key():
    parsed = _loads_in_fresh_process(
        '{"x":{"admin":false}}',
        f'[{{"y":{{"{COLLIDING_KEY}":true}}}}]',
    )

    assert parsed == [{'y': {COLLIDING_KEY: True}}]


def test_vulnerable_orjson_is_not_installed():
    # also catches transitive dependencies (re-)introducing orjson
    assert importlib.util.find_spec('orjson') is None


@pytest.mark.parametrize(
    'module_name',
    [
        'artefacts',
        'deliverydb',
        'deliverydb_cache.util',
        'dockerutil',
        'middleware.auth',
        'odg.model',
        'rescore.utility',
    ],
)
def test_modules_use_fixed_json_library(module_name: str):
    module: types.ModuleType = importlib.import_module(module_name)

    assert module.orjson is meteorjson
