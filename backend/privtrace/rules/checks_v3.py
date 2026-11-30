"""v3 checks for the expanded pack library (RBI, SEBI, IRDAI, AI governance, EU AI Act, OWASP LLM /
Agentic, PCI DSS, HIPAA, CCPA). All deterministic; they read facts from `scanner/extra.py`.

Most are parameterised so packs stay data: `config_findings` flags any fact kind, `mechanism_present`
looks for evidence that a mechanism exists, and `applies_if` decides when a rule is `not_assessable`.
"""

from __future__ import annotations

from collections.abc import Callable

from privtrace.models.enums import RuleStatus
from privtrace.models.results import CheckOutcome, Evidence
from privtrace.rules.checks import STORAGE_SINKS, _cfg_ev, _n_locations, _outcome, _prod_sinks, _sink_ev, is_test_path
from privtrace.rules.registry import register_check
from privtrace.scanner.extra import card_taint, cvv_taint
from privtrace.scanner.facts import CodeFacts, ConfigFact, SinkKind

# Android permissions that read contacts, call logs, SMS, files/media or telephony state.
RESTRICTED_ANDROID = [
    "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS", "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS",
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS", "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE",
    "ANSWER_PHONE_CALLS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "READ_MEDIA_VISUAL_USER_SELECTED",
]
ONE_TIME_ANDROID = ["CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION"]


def _cfg(facts: CodeFacts, *kinds: str) -> list[ConfigFact]:
    return [c for c in facts.config_of(*kinds) if not is_test_path(c.location.file)]


def _route_fns(facts: CodeFacts):
    return [f for f in facts.functions if f.route_method and not is_test_path(f.file)]


APPLIES: dict[str, tuple[Callable[[CodeFacts], bool], str]] = {
    "always": (lambda f: True, ""),
    "llm": (lambda f: bool(_prod_sinks(f, SinkKind.llm)), "No LLM / AI API calls found."),
    "chat_ui": (lambda f: bool(_cfg(f, "chat_ui")) or bool(_prod_sinks(f, SinkKind.llm)), "No chat UI or LLM calls found."),
    "pii_store": (lambda f: bool({s.kind for s in _prod_sinks(f, *STORAGE_SINKS) if s.carries_pii}), "No stores holding personal data found."),
    "analytics": (lambda f: bool(_prod_sinks(f, SinkKind.analytics)) or any(s.carries_pii for s in _prod_sinks(f, SinkKind.http)),
                  "No analytics or third-party data sharing found."),
    "ai_media": (lambda f: bool(_cfg(f, "ai_media_generation")), "No AI image/video/audio generation found."),
    "routes": (lambda f: bool(_route_fns(f)), "No HTTP routes found."),
    "phi": (lambda f: bool(_cfg(f, "phi_marker")) or any(t.category == "health" for s in f.sinks for t in s.taints),
            "No health data markers found."),
    "payments": (lambda f: bool(_cfg(f, "payment_processor")) or any(card_taint(t.name) for s in f.sinks for t in s.taints)
                 or any(d.kind == "card_number" for d in f.detections), "No payment or card data handling found."),
    "android": (lambda f: any(c.kind == "android_permission" for c in f.config) or any(p.endswith("AndroidManifest.xml") for p in f.files),
                "No AndroidManifest.xml found."),
    "infra": (lambda f: bool(_cfg(f, "cloud_region", "datastore_host")), "No cloud region or datastore host configuration found."),
    "mcp": (lambda f: bool(f.config_of("mcp_server")), "No MCP server configuration found."),
    "agent": (lambda f: bool(_cfg(f, "llm_tool_dangerous", "llm_tool_gated", "mcp_server")) or bool(_prod_sinks(f, SinkKind.llm)),
              "No LLM agent, tools or MCP configuration found."),
}


def _applies(facts: CodeFacts, params: dict) -> CheckOutcome | None:
    key = params.get("applies_if", "always")
    pred, msg = APPLIES[key]
    return None if pred(facts) else _outcome(RuleStatus.not_assessable, msg)


# --------------------------------------------------------------------------- generic
@register_check("config_findings")
def config_findings(facts: CodeFacts, params: dict) -> CheckOutcome:
    """Any fact of `kinds` is a finding. params: kinds, status (failed), ok, bad, applies_if."""
    na = _applies(facts, params)
    if na:
        return na
    hits = _cfg(facts, *params["kinds"]) if not params.get("include_tests") else facts.config_of(*params["kinds"])
    if not hits:
        return _outcome(RuleStatus.passed, params.get("ok", "No issues found."))
    return _outcome(RuleStatus(params.get("status", "failed")), params.get("bad", "{n} issue(s) found.").format(n=len(hits)),
                    (_cfg_ev(c) for c in hits))


@register_check("mechanism_present")
def mechanism_present(facts: CodeFacts, params: dict) -> CheckOutcome:
    """Evidence that a mechanism exists. params: kinds, label, applies_if, missing_status (needs_review)."""
    na = _applies(facts, params)
    if na:
        return na
    label = params.get("label", "mechanism")
    hits = _cfg(facts, *params["kinds"])
    if hits:
        return _outcome(RuleStatus.passed, f"Evidence of {label} found in code/config (verify it covers every path).",
                        (_cfg_ev(c) for c in hits))
    return _outcome(RuleStatus(params.get("missing_status", "needs_review")),
                    f"No evidence of {label} found in code or config. It may live outside this repository — confirm.")


# --------------------------------------------------------------------------- localisation
@register_check("data_stored_outside_india")
def data_stored_outside_india(facts: CodeFacts, params: dict) -> CheckOutcome:
    regions = _cfg(facts, "cloud_region")
    hosts = _cfg(facts, "datastore_host")
    if not regions and not hosts:
        return _outcome(RuleStatus.not_assessable, "No cloud region or managed datastore host found in code/config; storage location cannot be read from this repository.")
    abroad = [c for c in regions + hosts if c.detail == "outside_india"]
    unknown = [c for c in hosts if c.detail == "unknown"]
    if abroad:
        return _outcome(RuleStatus(params.get("status", "failed")),
                        f"{len(abroad)} region/host setting(s) point outside India ({', '.join(sorted({c.value or '' for c in abroad}))[:150]}).",
                        (_cfg_ev(c).model_copy(update={"detail": f"{c.value} ({c.detail.replace('_', ' ')})"}) for c in abroad + unknown))
    if unknown:
        return _outcome(RuleStatus.needs_review, f"{len(unknown)} managed datastore host(s) with no region in the hostname: confirm they are hosted in India.",
                        (_cfg_ev(c) for c in unknown))
    return _outcome(RuleStatus.passed, "Every cloud region / datastore host found is in India (" + ", ".join(sorted({c.value or "" for c in regions + hosts}))[:150] + ").",
                    (_cfg_ev(c) for c in regions + hosts))


@register_check("processors_abroad")
def processors_abroad(facts: CodeFacts, params: dict) -> CheckOutcome:
    kinds = tuple(f"{c}_processor" for c in params.get("categories", ["payment"]))
    procs = _cfg(facts, *kinds)
    if not procs:
        return _outcome(RuleStatus.not_assessable, "No third-party payment/AI processor endpoints or SDKs found.")
    abroad = [c for c in procs if c.detail == "abroad"]
    if not abroad:
        return _outcome(RuleStatus.passed, "Processors found operate Indian infrastructure for Indian merchants.", (_cfg_ev(c) for c in procs))
    return _outcome(RuleStatus(params.get("status", "needs_review")),
                    f"{len(abroad)} processor endpoint(s)/SDK(s) operated outside India ({', '.join(sorted({c.value or '' for c in abroad}))}). "
                    "Confirm the data is stored only in India (or deleted abroad and returned within the permitted window).",
                    (_cfg_ev(c) for c in abroad))


# --------------------------------------------------------------------------- Android
@register_check("android_restricted_permissions")
def android_restricted_permissions(facts: CodeFacts, params: dict) -> CheckOutcome:
    na = _applies(facts, {"applies_if": "android"})
    if na:
        return na
    banned = set(params.get("permissions", RESTRICTED_ANDROID))
    perms = [c for c in facts.config_of("android_permission") if c.value in banned]
    if not perms:
        return _outcome(RuleStatus.passed, "The Android manifest requests no access to contacts, call logs, SMS, telephony or broad file/media storage.")
    return _outcome(RuleStatus(params.get("status", "failed")),
                    f"The Android manifest requests {len(perms)} restricted permission(s): {', '.join(sorted({c.value or '' for c in perms}))}.",
                    (_cfg_ev(c) for c in perms))


@register_check("android_one_time_permissions")
def android_one_time_permissions(facts: CodeFacts, params: dict) -> CheckOutcome:
    na = _applies(facts, {"applies_if": "android"})
    if na:
        return na
    perms = [c for c in facts.config_of("android_permission") if c.value in set(params.get("permissions", ONE_TIME_ANDROID))]
    if not perms:
        return _outcome(RuleStatus.passed, "No camera, microphone or location permissions requested.")
    return _outcome(RuleStatus.needs_review,
                    f"Camera/microphone/location permission(s) requested ({', '.join(sorted({c.value or '' for c in perms}))}). "
                    "Confirm access is one-time, for a stated purpose, with the user's explicit consent.",
                    (_cfg_ev(c) for c in perms))


# --------------------------------------------------------------------------- consent
@register_check("consent_withdrawal_parity")
def consent_withdrawal_parity(facts: CodeFacts, params: dict) -> CheckOutcome:
    grant = _cfg(facts, "consent_grant", "consent_logic")
    withdraw = _cfg(facts, "consent_withdrawal")
    if not grant and not withdraw:
        return _outcome(RuleStatus.not_assessable, "No consent capture or withdrawal logic found in code.")
    if grant and not withdraw:
        return _outcome(RuleStatus(params.get("status", "needs_review")),
                        "Consent is captured, but no withdraw/revoke-consent path was found. Withdrawal must be as easy as giving consent.",
                        (_cfg_ev(c) for c in grant))
    return _outcome(RuleStatus.passed, "Both consent capture and a withdraw/revoke path exist (check they take the same effort).",
                    (_cfg_ev(c) for c in grant + withdraw))


# --------------------------------------------------------------------------- data categories
def _cat_sinks(facts: CodeFacts, kinds: tuple[SinkKind, ...], match: Callable[[str, str], bool]):
    return [s for s in _prod_sinks(facts, *kinds) if not s.sanitized and any(match(t.category, t.name) for t in s.taints)]


_KINDS = {k.value: k for k in SinkKind}


@register_check("data_category_to_sink")
def data_category_to_sink(facts: CodeFacts, params: dict) -> CheckOutcome:
    """params: sinks [log, llm, db_write, ...] or 'storage'; categories [health,...] or match: card|cvv; status."""
    sinks = params.get("sinks", ["log"])
    kinds = tuple(STORAGE_SINKS) if sinks == "storage" else tuple(_KINDS[k] for k in sinks)
    label = params.get("label", "personal data")
    m = params.get("match")
    if m == "card":
        fn: Callable[[str, str], bool] = lambda cat, name: card_taint(name)  # noqa: E731
    elif m == "cvv":
        fn = lambda cat, name: cvv_taint(name)  # noqa: E731
    else:
        cats = set(params.get("categories", []))
        fn = lambda cat, name: cat in cats  # noqa: E731
    na = _applies(facts, params)
    if na:
        return na
    bad = _cat_sinks(facts, kinds, fn)
    extra: list[Evidence] = []
    if m == "cvv" and sinks == "storage":
        extra = [_cfg_ev(c) for c in _cfg(facts, "cvv_field") if c.value in ("sqlalchemy", "django", "dataclass")]
    if not bad and not extra:
        return _outcome(RuleStatus.passed, f"No {label} reaches {', '.join(k.value for k in kinds)} without masking/encryption.")
    n = _n_locations(bad) + len(extra)
    return _outcome(RuleStatus(params.get("status", "failed")),
                    f"{n} place(s) send or store {label} ({', '.join(sorted({k.value for k in kinds}))}) without masking, tokenisation or redaction.",
                    [*(_sink_ev(s) for s in bad), *extra])


@register_check("api_endpoints_authenticated")
def api_endpoints_authenticated(facts: CodeFacts, params: dict) -> CheckOutcome:
    public = ("health", "ready", "live", "docs", "openapi", "login", "signup", "register", "token", "webhook", "metrics", "static", "")
    routes = [f for f in _route_fns(facts) if f.route_method in ("POST", "PUT", "PATCH", "DELETE")]
    if not routes:
        return _outcome(RuleStatus.not_assessable, "No state-changing HTTP endpoints found.")
    authed = {(c.location.file, c.detail) for c in facts.config_of("route_has_auth")}
    bad = [f for f in routes if (f.file, f.qualname) not in authed
           and (f.route_path or "").strip("/").split("/")[-1].lower() not in public]
    if not bad:
        return _outcome(RuleStatus.passed, "Every state-changing endpoint declares an authentication dependency.")
    return _outcome(RuleStatus(params.get("status", "needs_review")),
                    f"{len(bad)} state-changing endpoint(s) show no authentication dependency.",
                    (Evidence(file=f.file, line=f.line, detail=f"{f.route_method} {f.route_path or ''} → {f.qualname}()") for f in bad))
