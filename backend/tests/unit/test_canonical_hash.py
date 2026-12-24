from __future__ import annotations

import json
import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agentshield.canonical import CanonicalizationError, canonical_json
from agentshield.gateway.pipeline import build_canonical_action, compute_action_hash

json_scalars = st.none() | st.booleans() | st.integers(-(2**53), 2**53) | st.floats(allow_nan=False, allow_infinity=False) | st.text(max_size=20)
json_values = st.recursive(json_scalars, lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=15)
args_strategy = st.dictionaries(st.text(min_size=1, max_size=8), json_values, min_size=1, max_size=6)


def action(args, **over):
    base = {"tenant_id": "t1", "agent_id": "a1", "environment": "production", "tool_name": "deployment.apply",
                "tool_version": "1.0.0", "target": "checkout", "arguments": args}
    base.update(over)
    return build_canonical_action(**base)


def test_known_vector():
    assert canonical_json({"b": 1, "a": [1.0, 0.5, "é"], "c": None}) == '{"a":[1,0.5,"é"],"b":1,"c":null}'
    h = compute_action_hash(action({"x": 1}))
    assert h.startswith("sha256:") and len(h) == 71


@given(args_strategy)
@settings(max_examples=200)
def test_key_order_invariant(args):
    reordered = dict(reversed(list(args.items())))
    assert compute_action_hash(action(args)) == compute_action_hash(action(reordered))


@given(args_strategy, st.data())
@settings(max_examples=200)
def test_any_argument_change_changes_hash(args, data):
    key = data.draw(st.sampled_from(sorted(args)))
    new_value = data.draw(json_values)
    # Values that are equal as JSON numbers (1 == 1.0) are the same action by design.
    if canonical_json(new_value) == canonical_json(args[key]):
        return
    changed = {**args, key: new_value}
    assert compute_action_hash(action(args)) != compute_action_hash(action(changed))


@given(args_strategy, st.text(min_size=1, max_size=8))
def test_added_argument_changes_hash(args, key):
    if key in args:
        return
    assert compute_action_hash(action(args)) != compute_action_hash(action({**args, key: None}))


@pytest.mark.parametrize("field,value", [("tenant_id", "t2"), ("agent_id", "a2"), ("environment", "staging"),
                                         ("tool_name", "x.y"), ("tool_version", "1.0.1"), ("target", "other")])
def test_envelope_change_changes_hash(field, value):
    assert compute_action_hash(action({"x": 1})) != compute_action_hash(action({"x": 1}, **{field: value}))


def test_whitespace_and_nfc_invariant():
    composed, decomposed = "caf\u00e9", "cafe\u0301"
    assert compute_action_hash(action({"s": composed})) == compute_action_hash(action({"s": decomposed}))
    assert canonical_json(json.loads('{ "a" :  1 }')) == '{"a":1}'


@pytest.mark.parametrize("bad", [{"x": math.nan}, {"x": math.inf}, {"x": b"bytes"}, {"x": {1, 2}},
                                 {"caf\u00e9": 1, "cafe\u0301": 2}])
def test_rejects_non_json(bad):
    with pytest.raises(CanonicalizationError):
        canonical_json(bad)
