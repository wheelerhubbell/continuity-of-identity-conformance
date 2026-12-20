"""Minimal JSON Schema (draft 2020-12) validator, standard library only.

Covers exactly the keywords used by schemas/*.json: type, const, enum, required,
properties, additionalProperties:false, items, minItems, minLength, minimum,
pattern, $ref (local #/$defs/...), format:date-time, allOf, if/then/else. Unknown keywords raise, so a
schema change that needs more is noticed instead of silently ignored.
"""
import re
from datetime import datetime

KNOWN = {"$schema", "$id", "title", "description", "type", "const", "enum", "required",
         "properties", "additionalProperties", "items", "minItems", "minLength", "minimum",
         "pattern", "$ref", "format", "$defs", "allOf", "if", "then", "else"}
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}

def _is(t, x):
    if t == "number": return isinstance(x, (int, float)) and not isinstance(x, bool)
    if t == "integer": return isinstance(x, int) and not isinstance(x, bool)
    return isinstance(x, TYPES[t])

def _datetime_ok(s):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})", s): return False
    try: datetime.fromisoformat(s.replace("Z", "+00:00").replace("z", "+00:00")); return True
    except ValueError: return False

def validate(instance, schema, root=None, path="$"):
    """Return a list of error strings (empty list = valid)."""
    root = root or schema
    errs = []
    unknown = set(schema) - KNOWN
    if unknown: raise ValueError("schema_check: unsupported keywords %s at %s" % (sorted(unknown), path))
    if "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/$defs/"), ref
        return validate(instance, root["$defs"][ref[8:]], root, path)
    for i, sub in enumerate(schema.get("allOf", [])):
        errs += validate(instance, sub, root, path)
    if "if" in schema:
        branch = "then" if not validate(instance, schema["if"], root, path) else "else"
        if branch in schema: errs += validate(instance, schema[branch], root, path)
    if "type" in schema:
        ts = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is(t, instance) for t in ts):
            return errs + ["%s: expected type %s" % (path, "|".join(ts))]
    if "const" in schema and instance != schema["const"]:
        errs.append("%s: must equal %r" % (path, schema["const"]))
    if "enum" in schema and instance not in schema["enum"]:
        errs.append("%s: %r not in enum" % (path, instance))
    if isinstance(instance, str):
        if len(instance) < schema.get("minLength", 0): errs.append("%s: shorter than minLength" % path)
        if "pattern" in schema and not re.search(schema["pattern"], instance): errs.append("%s: pattern mismatch" % path)
        if schema.get("format") == "date-time" and not _datetime_ok(instance): errs.append("%s: not RFC 3339 date-time" % path)
    if _is("number", instance) and "minimum" in schema and instance < schema["minimum"]:
        errs.append("%s: below minimum" % path)
    if isinstance(instance, list):
        if len(instance) < schema.get("minItems", 0): errs.append("%s: fewer than minItems" % path)
        if "items" in schema:
            for i, x in enumerate(instance): errs += validate(x, schema["items"], root, "%s[%d]" % (path, i))
    if isinstance(instance, dict):
        for k in schema.get("required", []):
            if k not in instance: errs.append("%s: missing required %r" % (path, k))
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for k in instance:
                if k not in props: errs.append("%s: additional property %r" % (path, k))
        for k, sub in props.items():
            if k in instance: errs += validate(instance[k], sub, root, "%s.%s" % (path, k))
    return errs
