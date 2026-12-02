# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Independent implementation of DECLARED(s), the key set the closed policy C admits (Definition 6.1), used to
check policy.declared() and to cross-check the all-fail flags without sharing their traversal code.

It deliberately shares nothing with policy.py's walker: references are resolved by the `referencing` library
(the resolver jsonschema itself uses), and the walk tracks visited JSON pointers rather than node identities.
Semantics follow Definition 6.1:
  - the root and, recursively, every allOf / anyOf / oneOf branch contribute their `properties` names and
    `patternProperties` patterns;
  - a node with $ref contributes its resolved target; under 2019-09 / 2020-12 it also contributes its own
    sibling keywords, under Drafts 4 / 6 / 7 it contributes only the target;
  - recursion terminates on revisiting a pointer, with no depth limit.
"""

from jsonschema.validators import validator_for  # usort: skip
from jsonschema import (
    Draft4Validator,
    Draft6Validator,
    Draft7Validator,
    Draft3Validator,
)  # usort: skip
import referencing  # usort: skip
import referencing.jsonschema as RJ  # usort: skip
import policy as POL  # usort: skip

_SPEC = {
    Draft4Validator: RJ.DRAFT4,
    Draft6Validator: RJ.DRAFT6,
    Draft7Validator: RJ.DRAFT7,
    Draft3Validator: RJ.DRAFT3,
}


def declared_indep(schema):
    cls = validator_for(schema, default=POL.DEFAULT_DIALECT[0])
    spec = _SPEC.get(
        cls,
        RJ.DRAFT202012
        if "draft/2020-12" in str(getattr(cls, "META_SCHEMA", {}).get("$id", "2020-12"))
        else RJ.DRAFT201909,
    )
    modern = cls not in (
        Draft3Validator,
        Draft4Validator,
        Draft6Validator,
        Draft7Validator,
    )
    base = "urn:a1:conformance:root"
    reg = referencing.Registry().with_resource(
        base, referencing.Resource(contents=schema, specification=spec)
    )
    resolver = reg.resolver(base_uri=base)
    names, pats, seen = set(), set(), set()

    def node_at(ptr):
        return resolver.lookup("#" + ptr).contents if ptr else schema

    def visit(ptr):
        if ptr in seen:
            return
        seen.add(ptr)
        try:
            node = node_at(ptr)
        except Exception:
            return
        if not isinstance(node, dict):
            return
        ref = node.get("$ref")
        if isinstance(ref, str):
            if ref == "#":
                visit("")
            elif ref.startswith("#/"):
                visit(ref[1:])
            if not modern:
                return
        p = node.get("properties")
        if isinstance(p, dict):
            names.update(k for k in p if isinstance(k, str))
        pp = node.get("patternProperties")
        if isinstance(pp, dict):
            pats.update(k for k in pp if isinstance(k, str))
        for kw in ("allOf", "anyOf", "oneOf"):
            v = node.get(kw)
            if isinstance(v, list):
                for i in range(len(v)):
                    visit(f"{ptr}/{kw}/{i}")

    visit("")
    return names, sorted(pats)


def c_keys_ok_indep(s0, x):
    if not isinstance(x, dict):
        return False
    names, pats = declared_indep(s0)
    return all((k in names) or POL._matches(k, pats) for k in x)
