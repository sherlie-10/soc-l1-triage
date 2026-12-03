"""Synthetic, read-only evidence indexed by provider sign-in reference."""
from types import MappingProxyType

SIGN_INS = MappingProxyType({
    "si-001": ("demo", "alex", "blocked"),
    "si-002": ("demo", "alex", "success"),
    "si-003": ("demo", "sam", "blocked"),
    "si-004": ("demo", "lee", "success"),
    "si-005": ("demo", "taylor", "blocked"),
    "si-006": ("demo", "jo", "blocked"),
})
DEVICES = MappingProxyType({
    "si-001": "managed", "si-002": "unmanaged", "si-003": "managed",
    "si-004": "managed", "si-005": "managed",
})
MFA = MappingProxyType({
    "si-001": "passed", "si-002": "denied", "si-003": "passed",
    "si-004": "passed", "si-005": "passed", "si-006": "passed",
})
ROUTES = ("review", "needs_context", "escalate")


class LookupUnavailable(Exception):
    pass


def lookup(source, reference):
    if (source, reference) == ("device", "si-006"):
        raise LookupUnavailable
    return {"sign_in": SIGN_INS, "device": DEVICES, "mfa": MFA}[source].get(reference)


def assess(tenant, subject, reference):
    evidence, missing, rationale, values = [], [], [], {}
    for source in ("sign_in", "device", "mfa"):
        if not reference or (source != "sign_in" and "sign_in" not in values):
            missing.append(source)
            continue
        try:
            value = lookup(source, reference)
        except LookupUnavailable:
            rationale.append(f"{source} lookup unavailable")
            missing.append(source)
            continue
        if value is None:
            rationale.append(f"No {source} record")
            missing.append(source)
            continue
        if source == "sign_in":
            if value[:2] != (tenant, subject):
                rationale.append("Sign-in record belongs to a different identity")
                missing.append(source)
                continue
            value = value[2]
        values[source] = value
        evidence.append({"id": f"{source}:{reference}", "source": source, "value": value})

    if not subject:
        missing.append("subject")
    if not reference:
        missing.append("sign_in_ref")
    if values.get("sign_in") == "success" and (
        values.get("device") == "unmanaged" or values.get("mfa") == "denied"
    ):
        route = "escalate"
        rationale.append("Successful sign-in with an unmanaged device or denied MFA")
    elif missing:
        route = "needs_context"
        rationale.append("Required context incomplete")
    else:
        route = "review"
        rationale.append("Available evidence did not meet the escalation rule")
    return {"route": route, "rationale": rationale, "missing_fields": missing, "evidence": evidence}
