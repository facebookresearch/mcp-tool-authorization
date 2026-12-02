# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Envelope policies, defined precisely.

L  (literal enforcement)    send x iff the approved schema sigma0 accepts x.
C  (closed-property policy) send x iff sigma0 accepts x AND every top-level key of x is DECLARED by sigma0.
     DECLARED(sigma0) = names in sigma0's root `properties`, plus names in the `properties` of every
     branch of root-level allOf / anyOf / oneOf (recursively, with local "#/..." $ref resolution),
     plus any name matched by a `patternProperties` regex found in the same places.
     Because C is a conjunction with sigma0, A(C) is a subset of A(sigma0).
R  (root closure, the naive reading) validate sigma0 with root additionalProperties forced to false.
     JSON Schema evaluates additionalProperties only against the SAME subschema's properties /
     patternProperties, so names declared only inside allOf branches become forbidden.
P  (projection; the implementation we first used) root properties + root required +
     additionalProperties:false, every other root keyword dropped. NOT a subset of sigma0.

Lower-bound tests for "no call can satisfy both the policy and the new schema sigma1" (all-fail):
  every sigma1-valid object contains each name in REQ(sigma1) = root required + required of root
  allOf branches (recursively). anyOf/oneOf requirements are conditional and ignored (lower bound).
  Two certificates, either suffices:
  NEW-REQUIRED  C: some r in REQ(sigma1) is not DECLARED(sigma0) and matches no declared pattern.
                L: sigma0 root sets additionalProperties:false and some r in REQ(sigma1) is neither in
                   sigma0's root properties nor matched by a root patternProperties regex.
  OLD-REQUIRED  (C and L): every policy-admitted call contains REQ(sigma0); sigma1's root sets
                additionalProperties:false and some r in REQ(sigma0) is neither a root property of sigma1
                nor matched by a root patternProperties regex of sigma1, so sigma1 rejects every such call.
"""

import json  # usort: skip
import os  # usort: skip
import re  # usort: skip
from jsonschema import (
    Draft202012Validator,
    Draft7Validator,
    Draft6Validator,
    Draft4Validator,
    Draft3Validator,
)  # usort: skip
from jsonschema.validators import validator_for  # usort: skip
import referencing  # usort: skip
from referencing.exceptions import NoSuchResource  # usort: skip
from jsonschema_specifications import REGISTRY as SPECIFICATIONS  # usort: skip

# Dialect: a schema's declared $schema is honoured; an undeclared schema is validated as JSON Schema
# 2020-12, the default the MCP specification (2025-11-25, server/tools) prescribes for inputSchema; the
# sensitivity run validates undeclared schemas as Draft 7.  probes.py shares this list.
DEFAULT_DIALECT = [
    Draft7Validator
    if os.environ.get("A1_DEFAULT_DIALECT") == "draft7"
    else Draft202012Validator
]


def _deny(uri):
    raise NoSuchResource(ref=uri)


# Reference resolution: only references inside the schema document (and the bundled meta-schemas) resolve.
# Remote retrieval is refused; a schema that needs a remote document raises a referencing error, which every
# caller treats as a validation error (an enforcing client must refuse the call).
REGISTRY = SPECIFICATIONS.combine(referencing.Registry(retrieve=_deny))


def make_validator(schema, cls=None):
    cls = cls or validator_for(schema, default=DEFAULT_DIALECT[0])
    return cls(schema, registry=REGISTRY)


_PRE2019 = (Draft3Validator, Draft4Validator, Draft6Validator, Draft7Validator)


def dialect(s):
    """'d3' (Draft 3: different `required` semantics), 'pre2019' (Drafts 4/6/7: keywords beside $ref are
    ignored) or 'modern' (2019-09 / 2020-12: keywords beside $ref apply)."""
    if not isinstance(s, dict):
        return "modern"
    cls = validator_for(s, default=DEFAULT_DIALECT[0])
    if cls is Draft3Validator:
        return "d3"
    return "pre2019" if cls in _PRE2019 else "modern"


def _resolve(root, node, depth=0, strict=False):
    """follow local JSON-pointer $refs.  strict=True (pre-2019 dialects, where keywords beside $ref are
    ignored): return None when a $ref cannot be followed, so callers never read the ignored siblings."""
    if not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if ref is None:
        return node
    if depth > 8:
        return None if strict else node
    if isinstance(ref, str) and ref.startswith("#/"):
        cur = root
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None if strict else node
        return _resolve(root, cur, depth + 1, strict)
    return None if strict else node


_MISSING = object()


def _deref(root, ref):
    """the node a same-document reference names: '#' or a JSON pointer '#/...' through objects AND arrays
    (RFC 6901, ~1 and ~0 escapes).  Returns _MISSING if it does not resolve.  One hop only: a target that itself
    carries $ref is returned as is, so the caller sees its sibling keywords."""
    if not isinstance(ref, str):
        return _MISSING
    if ref == "#":
        return root
    if not ref.startswith("#/"):
        return _MISSING
    cur = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return _MISSING
    return cur


def _branches(root, s, depth=0, modern=None, seen=None):
    """s itself and, recursively, every allOf/anyOf/oneOf branch and every $ref target, followed ONE hop at a
    time so that keywords beside an intermediate $ref are not skipped.  Under 2019-09/2020-12 a node with $ref
    contributes itself AND its target (keywords beside $ref apply); under Drafts 4/6/7 it contributes only its
    target (keywords beside $ref are ignored).  Termination by a visited set, not a depth limit, so recursive
    schemas lose no declaration (the former depth limit of 8 and the jump to the terminal
    $ref target both dropped declarations)."""
    if modern is None:
        modern = dialect(root) == "modern"
    if seen is None:
        seen = set()
    if not isinstance(s, dict) or id(s) in seen:
        return []
    seen.add(id(s))
    out = []
    if "$ref" in s:
        t = _deref(root, s["$ref"])
        if modern:
            out.append(s)
        if isinstance(t, dict):
            out.extend(_branches(root, t, depth + 1, modern, seen))
        if not modern:
            return out
    else:
        out.append(s)
    for k in ("allOf", "anyOf", "oneOf"):
        v = s.get(k)
        if isinstance(v, list):
            for b in v:
                out.extend(_branches(root, b, depth + 1, modern, seen))
    return out


def declared(s):
    names, pats = set(), []
    if not isinstance(s, dict):
        return names, pats
    for b in _branches(s, s):
        p = b.get("properties")
        if isinstance(p, dict):
            names |= set(k for k in p if isinstance(k, str))
        pp = b.get("patternProperties")
        if isinstance(pp, dict):
            pats.extend(k for k in pp if isinstance(k, str))
    return names, sorted(set(pats))


def root_declared(s):
    names, pats = set(), []
    if isinstance(s, dict):
        p = s.get("properties")
        if isinstance(p, dict):
            names = set(k for k in p if isinstance(k, str))
        pp = s.get("patternProperties")
        if isinstance(pp, dict):
            pats = sorted(k for k in pp if isinstance(k, str))
    return names, pats


def _matches(name, pats):
    for p in pats:
        try:
            if re.search(p, name):
                return True
        except re.error:
            continue
    return False


_DATA_KEYS = ("default", "examples", "example", "enum", "const")


_KNOWN_DIALECTS = {
    "http://json-schema.org/draft-04/schema",
    "http://json-schema.org/draft-06/schema",
    "http://json-schema.org/draft-07/schema",
    "https://json-schema.org/draft/2019-09/schema",
    "https://json-schema.org/draft/2020-12/schema",
}
_SCOPE_KEYS = (
    "$id",
    "$schema",
    "$anchor",
    "$dynamicAnchor",
    "$recursiveAnchor",
    "$dynamicRef",
    "$recursiveRef",
)


def _dialect_known(s):
    d = s.get("$schema")
    if d is None:
        return True  # undeclared: the MCP default (2020-12) or the sensitivity default
    if not isinstance(d, str):
        return False
    return d.rstrip("#") in _KNOWN_DIALECTS or d.replace("https://", "http://").rstrip(
        "#"
    ) in {x.replace("https://", "http://") for x in _KNOWN_DIALECTS}


def in_fragment(s):
    """The fragment the certificates decide.  Deliberately conservative: the walk is NOT keyword-aware, so a
    key anywhere in the document (in a schema position or a data position alike) counts.  A schema is inside
    the fragment iff
      (1) its $schema is absent or names Draft 4, 6, 7, 2019-09 or 2020-12 (an unknown URI is outside);
      (2) apart from the root's own $schema and $id, no object anywhere in the document has a key $id, $schema,
          $anchor, $dynamicAnchor, $recursiveAnchor, $dynamicRef or $recursiveRef, and (Draft 4) no object other
          than the root has a string-valued key id;
      (3) every $ref anywhere is '#' or a JSON pointer '#/...' that resolves against the document root.
    Under (2) the document is a single schema resource, so a same-document pointer means what _resolve reads.
    Outside the fragment every certificate abstains."""
    if not isinstance(s, dict):
        return True
    if not _dialect_known(s) or dialect(s) == "d3":
        return False
    d4 = validator_for(s, default=DEFAULT_DIALECT[0]) is Draft4Validator

    def resolves(ref):
        if ref == "#":
            return True
        if not ref.startswith("#/"):
            return False
        cur = s
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
            else:
                return False
        return True

    def walk(o, root):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in _SCOPE_KEYS and not (root and k in ("$id", "$schema")):
                    return False
                if d4 and not root and k == "id" and isinstance(v, str):
                    return False
                if k == "$ref" and (not isinstance(v, str) or not resolves(v)):
                    return False
                if not walk(v, False):
                    return False
        elif isinstance(o, list):
            for v in o:
                if not walk(v, False):
                    return False
        return True

    return walk(s, True)


def _patterns_ok(pats):
    for p in pats:
        try:
            re.compile(p)
        except re.error:
            return False
    return True


def required_all(s, depth=0, root=None, strict=None):
    """names every valid object must contain: root required + required of allOf branches (recursive).
    Under pre-2019 dialects a node carrying $ref contributes only its resolved target (its siblings are ignored
    by the validator); under 2019-09/2020-12 it contributes its own keywords and its target's.  A reference that
    cannot be followed contributes nothing.  Draft 3 contributes nothing (its `required` is per property).
    Used by the certificates only inside the fragment (in_fragment), where pointers resolve against the root."""
    if root is None:
        root = s
        d = dialect(s)
        if d == "d3":
            return set()
        strict = d == "pre2019"
    return _required_walk(root, s, strict, set())


def _required_walk(root, s, strict, seen):
    """one-hop $ref following with a visited set, as in _branches.  Sound: a name is
    returned only if every instance valid against s must carry it."""
    if not isinstance(s, dict) or id(s) in seen:
        return set()
    seen = seen | {id(s)}
    out = set()
    if "$ref" in s:
        t = _deref(root, s["$ref"])
        if isinstance(t, dict):
            out |= _required_walk(root, t, strict, seen)
        if strict:  # pre-2019: siblings of $ref are ignored
            return out
    r = s.get("required")
    out |= set(x for x in r if isinstance(x, str)) if isinstance(r, list) else set()
    v = s.get("allOf")
    if isinstance(v, list):
        for b in v:
            out |= _required_walk(root, b, strict, seen)
    return out


def _root_closure_operative(s):
    """True when a root additionalProperties:false of s is evaluated against s's root properties /
    patternProperties: always under 2019-09/2020-12; under Drafts 4/6/7 only if the root has no $ref
    (keywords beside $ref are ignored); never decided for Draft 3."""
    d = dialect(s)
    if d == "d3":
        return False
    if d == "pre2019" and "$ref" in s:
        return False
    return True


def c_keys_ok(s0, x, _cache={}):
    if not isinstance(x, dict):
        return False
    key = id(s0)
    d = _cache.get(key)
    if d is None or d[0] is not s0:
        d = (s0, declared(s0))
        _cache[key] = d
    names, pats = d[1]
    return all((k in names) or _matches(k, pats) for k in x)


def allfail_new_required(s0, s1):
    """closed policy C: the current schema requires a name the grant declares nowhere.
    Sound: every s1-valid object carries each r in required_all(s1) (sound by construction), and C refuses
    every key that DECLARED(s0) does not cover.  Abstains if a declared pattern does not compile."""
    if not (in_fragment(s0) and in_fragment(s1)):
        return False
    names, pats = declared(s0)
    if not _patterns_ok(pats):
        return False
    return any(
        (r not in names) and not _matches(r, pats) for r in sorted(required_all(s1))
    )


def allfail_old_required(s0, s1):
    """symmetric certificate (both policies): every call the grant admits carries the grant's required names, and
    the current schema forbids one of them: its root additionalProperties:false is operative (see
    _root_closure_operative) and neither its root properties nor its root patternProperties cover the name."""
    if (
        not isinstance(s1, dict)
        or s1.get("additionalProperties") is not False
        or not _root_closure_operative(s1)
    ):
        return False
    if not (in_fragment(s0) and in_fragment(s1)):
        return False
    names, pats = root_declared(s1)
    if not _patterns_ok(pats):
        return False
    return any(
        (r not in names) and not _matches(r, pats) for r in sorted(required_all(s0))
    )


_COMPOSE = (
    "$ref",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
    "$dynamicRef",
    "$recursiveRef",
)


def _types(p):
    t = p.get("type")
    if t is None:
        return None
    ts = [t] if isinstance(t, str) else t if isinstance(t, list) else None
    if ts is None or not all(isinstance(x, str) for x in ts):
        return None
    return set(ts)


def _type_ok(v, ts):
    """may value v satisfy a type set?  Conservative: True when unsure."""
    if ts is None:
        return True
    for t in ts:
        if t == "string" and isinstance(v, str):
            return True
        if t == "boolean" and isinstance(v, bool):
            return True
        if t == "null" and v is None:
            return True
        if t == "object" and isinstance(v, dict):
            return True
        if t == "array" and isinstance(v, list):
            return True
        if t == "number" and isinstance(v, (int, float)) and not isinstance(v, bool):
            return True
        if t == "integer" and isinstance(v, (int, float)) and not isinstance(v, bool):
            return True  # floats with integral value can be integers in modern drafts; stay conservative
    return False


def _values(p):
    if "const" in p:
        return [p["const"]]
    e = p.get("enum")
    return e if isinstance(e, list) else None


def _same(a, b):
    """JSON Schema instance equality, recursively: numbers compare by value (1 == 1.0), booleans are not numbers."""
    na = isinstance(a, (int, float)) and not isinstance(a, bool)
    nb = isinstance(b, (int, float)) and not isinstance(b, bool)
    if na or nb:
        return na and nb and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return type(a) is type(b) and a == b


def _num_range(p):
    lo = p.get("minimum")
    hi = p.get("maximum")
    lo = lo if isinstance(lo, (int, float)) and not isinstance(lo, bool) else None
    hi = hi if isinstance(hi, (int, float)) and not isinstance(hi, bool) else None
    return lo, hi


def _len_range(p):
    lo = p.get("minLength")
    hi = p.get("maxLength")
    lo = lo if isinstance(lo, int) and not isinstance(lo, bool) else None
    hi = hi if isinstance(hi, int) and not isinstance(hi, bool) else None
    return lo, hi


def value_disjoint(p0, p1, draft4=False):
    """True if no JSON value satisfies both property schemas, judged from enum/const, type, numeric bounds (minimum/
    maximum) and string length bounds; None (unknown) if either schema uses composition or references."""
    if not (isinstance(p0, dict) and isinstance(p1, dict)):
        return None if not (p0 is False or p1 is False) else True
    if any(k in p0 for k in _COMPOSE) or any(k in p1 for k in _COMPOSE):
        return None
    if draft4 and ("const" in p0 or "const" in p1):
        return None  # Draft 4 has no const: unknown rather than a constraint
    v0, v1, t0, t1 = _values(p0), _values(p1), _types(p0), _types(p1)
    if v0 is not None and v1 is not None:
        return not any(_same(a, b) for a in v0 for b in v1)
    if v0 is not None:
        return not any(_type_ok(a, t1) for a in v0) if t1 is not None else False
    if v1 is not None:
        return not any(_type_ok(b, t0) for b in v1) if t0 is not None else False
    if t0 is not None and t1 is not None:
        n0 = {("number" if x == "integer" else x) for x in t0}
        n1 = {("number" if x == "integer" else x) for x in t1}
        if not (n0 & n1):
            return True
        if t0 <= {"number", "integer"} and t1 <= {"number", "integer"}:
            lo0, hi0 = _num_range(p0)
            lo1, hi1 = _num_range(p1)
            if (hi0 is not None and lo1 is not None and hi0 < lo1) or (
                hi1 is not None and lo0 is not None and hi1 < lo0
            ):
                return True
        if t0 == {"string"} and t1 == {"string"}:
            lo0, hi0 = _len_range(p0)
            lo1, hi1 = _len_range(p1)
            if (hi0 is not None and lo1 is not None and hi0 < lo1) or (
                hi1 is not None and lo0 is not None and hi1 < lo0
            ):
                return True
    return False


def allfail_value(s0, s1):
    """structural test 3: a property that both schemas require at the root (directly or through allOf) has root
    property schemas whose value domains are disjoint (enumerations sharing no value, disjoint types, disjoint numeric
    or length bounds).  Every call either schema accepts must carry that property, so no call satisfies both.
    Returns True, False, or None when some required shared property could only be judged through composition."""
    if not (isinstance(s0, dict) and isinstance(s1, dict)):
        return False
    if not (in_fragment(s0) and in_fragment(s1)):
        return None
    for s_ in (s0, s1):  # Drafts 4/6/7 ignore keywords beside a root $ref: unknown
        if "$ref" in s_ and dialect(s_) != "modern":
            return None
        if dialect(s_) == "d3":
            return None
    d4 = any(
        validator_for(s_, default=DEFAULT_DIALECT[0]) is Draft4Validator
        for s_ in (s0, s1)
    )
    p0 = s0.get("properties") if isinstance(s0.get("properties"), dict) else {}
    p1 = s1.get("properties") if isinstance(s1.get("properties"), dict) else {}
    unknown = False
    for r in sorted(required_all(s0) & required_all(s1)):
        if r in p0 and r in p1:
            d = value_disjoint(p0[r], p1[r], draft4=d4)
            if d:
                return True
            if d is None:
                unknown = True
    return None if unknown else False


def allfail_C(s0, s1):
    return (
        allfail_new_required(s0, s1)
        or allfail_old_required(s0, s1)
        or bool(allfail_value(s0, s1))
    )


def allfail_L(s0, s1, value=True):
    """literal envelope: A(s0) and A(s1) are disjoint.  Old-required certificate, or: the grant's root closure is
    operative and the current schema requires a name the grant's root does not cover."""
    if allfail_old_required(s0, s1) or (value and allfail_value(s0, s1)):
        return True
    if (
        not isinstance(s0, dict)
        or s0.get("additionalProperties") is not False
        or not _root_closure_operative(s0)
    ):
        return False
    if not (in_fragment(s0) and in_fragment(s1)):
        return False
    names, pats = root_declared(s0)
    if not _patterns_ok(pats):
        return False
    return any(
        (r not in names) and not _matches(r, pats) for r in sorted(required_all(s1))
    )


def unsat_C(s):
    """C admits no call the schema accepts: a required name is declared nowhere."""
    return isinstance(s, dict) and allfail_new_required(s, s)


def unsat_R(s):
    """root closure admits no call the schema accepts: a required name is not a root property."""
    if not isinstance(s, dict) or not _root_closure_operative(s) or not in_fragment(s):
        return False
    names, pats = root_declared(s)
    if not _patterns_ok(pats):
        return False
    return any(
        (r not in names) and not _matches(r, pats) for r in sorted(required_all(s))
    )


# ---- the certificates as first implemented (no dialect or pattern checks); kept only to count abstentions
def _required_all_unrestricted(s, depth=0, root=None):
    root = s if root is None else root
    s = _resolve(root, s)
    if not isinstance(s, dict) or depth > 8:
        return set()
    r = s.get("required")
    out = set(x for x in r if isinstance(x, str)) if isinstance(r, list) else set()
    v = s.get("allOf")
    if isinstance(v, list):
        for b in v:
            out |= _required_all_unrestricted(b, depth + 1, root)
    return out


def allfail_C_unrestricted(s0, s1):
    names, pats = declared(s0)
    if any(
        (r not in names) and not _matches(r, pats)
        for r in sorted(_required_all_unrestricted(s1))
    ):
        return True
    if isinstance(s1, dict) and s1.get("additionalProperties") is False:
        n1, p1 = root_declared(s1)
        return any(
            (r not in n1) and not _matches(r, p1)
            for r in sorted(_required_all_unrestricted(s0))
        )
    return False


def allfail_L_unrestricted(s0, s1):
    if isinstance(s1, dict) and s1.get("additionalProperties") is False:
        n1, p1 = root_declared(s1)
        if any(
            (r not in n1) and not _matches(r, p1)
            for r in sorted(_required_all_unrestricted(s0))
        ):
            return True
    if not isinstance(s0, dict) or s0.get("additionalProperties") is not False:
        return False
    names, pats = root_declared(s0)
    return any(
        (r not in names) and not _matches(r, pats)
        for r in sorted(_required_all_unrestricted(s1))
    )


def root_closed(s0):
    if not isinstance(s0, dict):
        return None
    t = dict(s0)
    t["additionalProperties"] = False
    return t


KEEP_P = {
    "type",
    "properties",
    "required",
    "additionalProperties",
    "$schema",
    "definitions",
    "$defs",
    "title",
    "description",
    "default",
    "examples",
    "$id",
    "$comment",
}


def p_drops(s0):
    """root keywords the projection P discards (composition and other constraints)."""
    return sorted(k for k in s0 if k not in KEEP_P) if isinstance(s0, dict) else []
