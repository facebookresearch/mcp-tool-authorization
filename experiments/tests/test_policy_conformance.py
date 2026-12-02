# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Conformance cases for the closed policy's declaration traversal.  Each schema passes
check_schema, admits {"q": "ok"}, and declares q only through a construct the former traversal mishandled."""

import os, sys  # usort: skip

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import policy as POL  # usort: skip
import conformance as CF  # usort: skip

CASES = {
    "ref_chain_intermediate_siblings": {  # $ref -> A, where A has $ref -> B AND declares q (2020-12: siblings apply)
        "$defs": {
            "A": {"$ref": "#/$defs/B", "properties": {"q": {"type": "string"}}},
            "B": {"type": "object"},
        },
        "$ref": "#/$defs/A",
        "required": ["q"],
    },
    "pointer_through_array": {  # the only declaration of q is reached through an array index
        "type": "object",
        "prefixItems": [{"properties": {"q": {"type": "string"}}}],
        "$ref": "#/prefixItems/0",
        "required": ["q"],
    },
    "composition_deeper_than_eight": {  # q declared ten allOf levels down
        "required": ["q"]
    },
}
node = CASES["composition_deeper_than_eight"]
for _ in range(10):
    node["allOf"] = [{}]
    node = node["allOf"][0]
node["properties"] = {"q": {"type": "string"}}
DRAFT7_IGNORES_SIBLINGS = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "definitions": {"A": {"properties": {"z": {}}}},
    "$ref": "#/definitions/A",
    "properties": {"q": {}},
}  # Draft 7: q beside $ref is ignored

checks = failed = 0


def check(cond, msg):
    global checks, failed
    checks += 1
    if not cond:
        failed += 1
        print("FAIL", msg)


for name, s in CASES.items():
    v = POL.make_validator(s)
    v.check_schema(s)
    check(v.is_valid({"q": "ok"}), f"{name}: schema accepts the call")
    check("q" in POL.declared(s)[0], f"{name}: policy.declared contains q")
    check("q" in CF.declared_indep(s)[0], f"{name}: independent declared contains q")
    check(POL.c_keys_ok(s, {"q": "ok"}), f"{name}: C admits the call")
    check(not POL.allfail_C(s, s), f"{name}: no all-fail flag against itself")
    check(not POL.unsat_C(s), f"{name}: not flagged unusable under C")
check(
    POL.declared(DRAFT7_IGNORES_SIBLINGS)[0] == {"z"},
    "draft-07: siblings of $ref ignored (policy)",
)
check(
    CF.declared_indep(DRAFT7_IGNORES_SIBLINGS)[0] == {"z"},
    "draft-07: siblings of $ref ignored (independent)",
)
# structural test 3 (value disjointness of a property both schemas require)
_G = {
    "type": "object",
    "properties": {"offre": {"type": "string", "enum": ["essentiel", "pro", "volume"]}},
    "required": ["offre"],
}
_C = {
    "type": "object",
    "properties": {
        "offre": {"type": "string", "enum": ["pack25", "pack100", "illimite"]}
    },
    "required": ["offre"],
}
_O = {
    "type": "object",
    "properties": {"offre": {"type": "string", "enum": ["pro", "x"]}},
    "required": ["offre"],
}
check(
    POL.allfail_value(_G, _C) is True
    and POL.allfail_C(_G, _C)
    and POL.allfail_L(_G, _C),
    "disjoint required enums flagged under C and L",
)
check(POL.allfail_value(_G, _O) is False, "overlapping required enums not flagged")
check(
    POL.allfail_value(
        {
            "type": "object",
            "properties": {"n": {"type": "integer", "maximum": 5}},
            "required": ["n"],
        },
        {
            "type": "object",
            "properties": {"n": {"type": "integer", "minimum": 10}},
            "required": ["n"],
        },
    )
    is True,
    "disjoint numeric bounds flagged",
)
check(
    POL.allfail_value(
        _G,
        {
            "type": "object",
            "properties": {"offre": {"$ref": "#/$defs/x"}},
            "required": ["offre"],
            "$defs": {"x": {}},
        },
    )
    is None,
    "a reference makes the value test unknown",
)
_OPT = {
    "type": "object",
    "properties": {"offre": {"type": "string", "enum": ["pack25"]}},
}
check(
    POL.allfail_value(_G, _OPT) is False,
    "a property the current schema does not require is not flagged",
)
# regressions: accepted-fragment pairs with a common call must not be flagged
import json as _json

for _x in _json.load(
    open(
        os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "data",
            "allfail_regressions.json",
        )
    )
):
    check(
        not POL.allfail_C(_x["old"], _x["new"])
        and not POL.allfail_L(_x["old"], _x["new"]),
        f"no false certificate: {_x['name']}",
    )
print(f"{checks} checks, {failed} failed")
sys.exit(1 if failed else 0)
