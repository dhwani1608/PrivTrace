"""v3 fact extractors for non-Python files and LLM-specific code patterns.

Everything here produces `ConfigFact`s, so the rule engine and result model are unchanged:
- `text_facts(rel, text)`: per-file, language-agnostic (Android manifests, Terraform/k8s/compose/
  .env/YAML/JSON regions and hosts, MCP configs, frontend AI-disclosure strings, dependency pins,
  keyword signals such as Sec-GPC handling or MFA libraries).
- `python_facts(modules, facts)`: AST analysis of LLM calls (token limits, timeouts, system prompts,
  tool capabilities, vector-store filters, unsafe handling of model output, model downloads) and
  card-data fields.

Heuristic signals are deliberately coarse; rules built on them return `needs_review`, not `failed`,
unless the evidence is unambiguous (e.g. a READ_CONTACTS permission in a manifest).
"""

from __future__ import annotations

import ast
import json
import re

from privtrace.scanner.facts import CodeFacts, ConfigFact, Location, SinkKind
from privtrace.scanner.parsers.base import ParsedModule

_TEST = re.compile(r"(^|/)(tests?|testing|__tests__|fixtures?|examples?)/|(^|/)test_[^/]*$|_test\.\w+$|\.(spec|test)\.\w+$")


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snip(text: str, line: int) -> str:
    lines = text.splitlines()
    return lines[line - 1].strip()[:160] if 0 < line <= len(lines) else ""


def _fact(kind: str, rel: str, text: str, pos: int, detail: str = "", value: str | None = None) -> ConfigFact:
    line = _line_of(text, pos)
    return ConfigFact(kind=kind, location=Location(file=rel, line=line, snippet=_snip(text, line)), detail=detail, value=value)


# =============================================================== Android manifest
_PERM = re.compile(r"<uses-permission(?:-sdk-23)?\b[^>]*?android:name\s*=\s*\"([^\"]+)\"", re.S)


def _android(rel: str, text: str) -> list[ConfigFact]:
    out = []
    for m in _PERM.finditer(text):
        name = m.group(1).rsplit(".", 1)[-1]
        out.append(_fact("android_permission", rel, text, m.start(), detail=m.group(1), value=name))
    return out


# =============================================================== regions and hosts
INDIA_REGIONS = {
    "asia-south1", "asia-south2", "ap-south-1", "ap-south-2", "centralindia", "southindia", "westindia",
    "jioindiawest", "jioindiacentral",
}
_GCP_REGION = r"(?:us|europe|asia|australia|northamerica|southamerica|me|africa)-(?:central|east|west|north|south|northeast|southeast|southwest|northwest)\d{1,2}"
_AWS_REGION = r"(?:us|eu|ap|ca|sa|me|af|il|mx)-(?:east|west|north|south|central|northeast|southeast|northwest|southwest)-\d"
_AZURE_REGION = (r"(?:centralindia|southindia|westindia|jioindiawest|jioindiacentral|eastus2?|westus[23]?|centralus|"
                 r"northcentralus|southcentralus|westeurope|northeurope|uksouth|ukwest|francecentral|germanywestcentral|"
                 r"southeastasia|eastasia|japaneast|japanwest|australiaeast|koreacentral|uaenorth|brazilsouth|canadacentral)")
_REGION = re.compile(rf"(?<![\w-])({_GCP_REGION}|{_AWS_REGION}|{_AZURE_REGION})(?![\w-])")
_REGION_CONTEXT = re.compile(r"(region|location|zone|endpoint|host|url|uri|dsn|amazonaws|googleapis|azure|bucket|"
                             r"cluster|aws_|gcp|gcs|s3|database|redis|vertex|dataset)", re.I)
_DATASTORE_HOST = re.compile(
    r"([\w.-]+\.(?:rds|cache|docdb|dax|es|redshift|elasticache)\.amazonaws\.com|[\w.-]+\.mongodb\.net|"
    r"[\w.-]+\.supabase\.co|[\w.-]+\.neon\.tech|[\w.-]+\.upstash\.io|[\w.-]+\.redis\.cache\.windows\.net|"
    r"[\w.-]+\.(?:postgres|mysql)\.database\.azure\.com|[\w.-]+\.database\.windows\.net|[\w.-]+\.firebaseio\.com|"
    r"[\w.-]+\.planetscale\.com|[\w.-]+\.cockroachlabs\.cloud|[\w.-]+\.aivencloud\.com)", re.I)
# Payment processors / gateways and where their API is operated from. "india" = processor with
# Indian infrastructure for Indian merchants; "abroad" = endpoint operated outside India.
PROCESSORS: dict[str, tuple[str, str]] = {
    "api.stripe.com": ("payment", "abroad"), "api.paypal.com": ("payment", "abroad"),
    "api-m.paypal.com": ("payment", "abroad"), "api.braintreegateway.com": ("payment", "abroad"),
    "checkout-test.adyen.com": ("payment", "abroad"), "checkout-live.adyen.com": ("payment", "abroad"),
    "api.checkout.com": ("payment", "abroad"), "connect.squareup.com": ("payment", "abroad"),
    "api.razorpay.com": ("payment", "india"), "api.cashfree.com": ("payment", "india"),
    "sandbox.cashfree.com": ("payment", "india"), "secure.payu.in": ("payment", "india"),
    "api.juspay.in": ("payment", "india"), "securegw.paytm.in": ("payment", "india"),
    "api.openai.com": ("ai", "abroad"), "api.anthropic.com": ("ai", "abroad"),
    "generativelanguage.googleapis.com": ("ai", "abroad"), "api.cohere.ai": ("ai", "abroad"),
    "api.mistral.ai": ("ai", "abroad"), "api.groq.com": ("ai", "abroad"),
}
_PROCESSOR = re.compile(r"(?<![\w.-])(" + "|".join(re.escape(h) for h in PROCESSORS) + r")(?![\w-])", re.I)
_PROCESSOR_SDK = re.compile(r"^\s*(?:import|from)\s+(stripe|paypalrestsdk|braintree|adyen|squareup|razorpay|cashfree_pg)\b", re.M)
_SDK_PROCESSOR = {"stripe": "abroad", "paypalrestsdk": "abroad", "braintree": "abroad", "adyen": "abroad",
                  "squareup": "abroad", "razorpay": "india", "cashfree_pg": "india"}
_INFRA_FILE = re.compile(r"\.(tf|tfvars|hcl|ya?ml|json|toml|ini|cfg|conf|properties|py|js|ts|env)$|(^|/)(dockerfile|\.env[^/]*)$", re.I)


def _regions(rel: str, text: str) -> list[ConfigFact]:
    out: list[ConfigFact] = []
    lower = rel.lower()
    if lower.endswith(("package-lock.json", "yarn.lock", "poetry.lock", ".md")) or not _INFRA_FILE.search(lower):
        return out
    seen: set[tuple[str, int]] = set()
    for m in _REGION.finditer(text):
        line = _line_of(text, m.start())
        ln = _snip(text, line)
        if not _REGION_CONTEXT.search(ln) or (m.group(1), line) in seen:
            continue
        seen.add((m.group(1), line))
        reg = m.group(1).lower()
        out.append(_fact("cloud_region", rel, text, m.start(), detail="in_india" if reg in INDIA_REGIONS else "outside_india", value=reg))
    for m in _DATASTORE_HOST.finditer(text):
        host = m.group(1).lower()
        reg = _REGION.search(host)
        where = ("in_india" if reg.group(1) in INDIA_REGIONS else "outside_india") if reg else "unknown"
        out.append(_fact("datastore_host", rel, text, m.start(), detail=where, value=host))
    for m in _PROCESSOR.finditer(text):
        host = m.group(1).lower()
        cat, where = PROCESSORS[host]
        out.append(_fact(f"{cat}_processor", rel, text, m.start(), detail=where, value=host))
    if lower.endswith(".py"):
        for m in _PROCESSOR_SDK.finditer(text):
            out.append(_fact("payment_processor", rel, text, m.start(), detail=_SDK_PROCESSOR[m.group(1)], value=m.group(1)))
    return out


# =============================================================== MCP configs
_MCP_NAMES = {"mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp_settings.json"}
_SHELL_SERVER = re.compile(r"(shell|terminal|exec|bash|powershell|cmd\b|desktop-commander|computer-use|run[-_]command|server-everything)", re.I)
_BROAD_PATH = re.compile(r"^(/|~|~/|\$HOME|%USERPROFILE%|[A-Za-z]:\\?|[A-Za-z]:/|/home|/Users|/root|\.\.)$")


def _mcp(rel: str, text: str) -> list[ConfigFact]:
    name = rel.rsplit("/", 1)[-1].lower()
    if not (name in _MCP_NAMES or (name.endswith(".json") and '"mcpServers"' in text)):
        return []
    try:
        data = json.loads(text)
    except ValueError:
        return []
    servers = (data.get("mcpServers") or data.get("servers") or {}) if isinstance(data, dict) else {}
    if not isinstance(servers, dict):
        return []
    out: list[ConfigFact] = []
    for sname, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        pos = max(text.find(f'"{sname}"'), 0)
        cmd = " ".join(str(x) for x in [cfg.get("command", ""), *(cfg.get("args") or [])])
        out.append(_fact("mcp_server", rel, text, pos, detail=sname, value=cmd[:200]))
        reasons = []
        if _SHELL_SERVER.search(sname) or _SHELL_SERVER.search(cmd):
            reasons.append("shell/command execution")
        if "server-filesystem" in cmd or "filesystem" in sname.lower():
            roots = [a for a in (cfg.get("args") or []) if isinstance(a, str) and not a.startswith("-") and "server-filesystem" not in a and a not in ("-y", "npx")]
            if not roots or any(_BROAD_PATH.match(r.rstrip("/\\") or "/") for r in roots):
                reasons.append("filesystem access to a broad root (" + (", ".join(roots) or "unrestricted") + ")")
        if re.search(r"--(allow-all|dangerously|no-sandbox|yolo)", cmd) or '"*"' in json.dumps(cfg.get("allowedTools", [])):
            reasons.append("all tools / sandbox disabled")
        env = cfg.get("env") or {}
        if isinstance(env, dict) and any(isinstance(v, str) and len(v) >= 20 and not v.startswith(("${", "$")) and re.search(r"(key|token|secret|password)", k, re.I) for k, v in env.items()):
            reasons.append("credential hardcoded in env")
        if reasons:
            out.append(_fact("mcp_broad_access", rel, text, pos, detail=f"{sname}: " + "; ".join(reasons), value=sname))
    return out


# =============================================================== frontend AI disclosure
_FRONTEND = re.compile(r"\.(tsx|jsx|vue|svelte|html|astro)$|(^|/)(src|app|components|pages|templates|static|public)/[^/]*\.(ts|js)$", re.I)
_CHAT_UI = re.compile(r"(chat[-_ ]?(box|window|widget|input|panel|messages?)|<chat|chatbot|ask (the )?ai|ai assistant|assistant[-_ ]?message|send message|type (a|your) message)", re.I)
_DISCLOSURE = re.compile(r"(\bAI\b[- ](generated|powered|assistant|responses?|model|chatbot)|powered by (AI|Gemini|GPT|Claude|OpenAI|LLM)|"
                         r"you('re| are) (chatting|talking|speaking) (with|to) (an? )?(AI|bot|virtual|automated)|virtual assistant|automated assistant|"
                         r"generated by (AI|a model|an AI)|may (contain|make) mistakes|answers? (are|is) AI)", re.I)


def _frontend(rel: str, text: str) -> list[ConfigFact]:
    if not _FRONTEND.search(rel):
        return []
    out = []
    m = _CHAT_UI.search(text)
    if m:
        out.append(_fact("chat_ui", rel, text, m.start(), detail=m.group(0)[:60]))
    d = _DISCLOSURE.search(text)
    if d:
        out.append(_fact("ai_disclosure", rel, text, d.start(), detail=d.group(0)[:80]))
    return out


# =============================================================== dependency pinning
_AI_PKGS = re.compile(r"^(google-genai|google-generativeai|google-cloud-aiplatform|vertexai|openai|anthropic|langchain[\w-]*|llama[-_]index[\w-]*|"
                      r"transformers|sentence-transformers|huggingface[-_]hub|cohere|mistralai|litellm|crewai|autogen[\w-]*|"
                      r"@google/genai|@google/generative-ai|@anthropic-ai/sdk|@langchain/[\w-]+|ai|@ai-sdk/[\w-]+)$", re.I)


def _deps(rel: str, text: str) -> list[ConfigFact]:
    name = rel.rsplit("/", 1)[-1].lower()
    out: list[ConfigFact] = []
    if re.match(r"requirements[\w.-]*\.(txt|in)$", name):
        for m in re.finditer(r"^([A-Za-z0-9_.\[\]-]+)\s*([^#\n]*)", text, re.M):
            pkg = re.sub(r"\[.*\]", "", m.group(1))
            if _AI_PKGS.match(pkg):
                pinned = "==" in m.group(2) or "===" in m.group(2)
                out.append(_fact("ai_sdk_pinned" if pinned else "ai_sdk_unpinned", rel, text, m.start(), detail=pkg, value=m.group(2).strip() or "*"))
    elif name == "pyproject.toml":
        for m in re.finditer(r"[\"']([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*([<>=!~][^\"']*)?[\"']", text):
            if _AI_PKGS.match(m.group(1)):
                spec = (m.group(3) or "").strip()
                out.append(_fact("ai_sdk_pinned" if spec.startswith("==") else "ai_sdk_unpinned", rel, text, m.start(), detail=m.group(1), value=spec or "*"))
    elif name == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return out
        for section in ("dependencies", "devDependencies"):
            for pkg, ver in (data.get(section) or {}).items():
                if _AI_PKGS.match(pkg):
                    pinned = isinstance(ver, str) and re.match(r"^\d", ver) is not None
                    out.append(_fact("ai_sdk_pinned" if pinned else "ai_sdk_unpinned", rel, text, max(text.find(f'"{pkg}"'), 0), detail=pkg, value=str(ver)))
    return out


# =============================================================== keyword signals
# kind -> pattern. One fact per (kind, file): the first match. Signals are evidence of a mechanism,
# never proof it is correct, so rules using them pass at most and otherwise ask for review.
SIGNALS: dict[str, re.Pattern[str]] = {
    "gpc_honoured": re.compile(r"(sec-gpc|sec_gpc|globalPrivacyControl)", re.I),
    "do_not_sell": re.compile(r"(do[-_ ]?not[-_ ]?(sell|share)|opt[-_ ]?out[-_ ]?of[-_ ]?(sale|sharing)|dns_opt_out)", re.I),
    "mfa_present": re.compile(r"\b(pyotp|totp|webauthn|fido2|two[-_]?factor|2fa|mfa_(required|enabled|verify)|verify_otp|otp_verify|speakeasy|otplib)\b", re.I),
    "encryption_at_rest": re.compile(r"(cryptography\.fernet|\bFernet\(|AESGCM|ChaCha20Poly1305|google\.cloud\.kms|kms_key|KmsKeyName|kms:|pgcrypto|pgp_sym_encrypt|EncryptedType|StringEncryptedType|encrypt_field|encrypt\(|aws_kms|server_side_encryption|kms_master_key_id)", re.I),
    "tls_to_datastore": re.compile(r"(sslmode=(require|verify-full|verify-ca)|ssl_mode|rediss://|\bssl\s*=\s*True|tls\s*[:=]\s*(true|True)|require_secure_transport)", re.I),
    "human_oversight": re.compile(r"(human[-_ ]?(review|in[-_ ]the[-_ ]loop|approval|agent|handoff|oversight)|escalat(e|ion)_to_human|hand_?off|needs_approval|require_approval|request_approval|manual_review)", re.I),
    "grievance_channel": re.compile(r"(grievance|complaints?[-_ ]?(officer|form|endpoint|email)|/complaints?\b|data[-_ ]protection[-_ ]officer|\bdpo@)", re.I),
    "ai_content_marked": re.compile(r"(c2pa|synthid|ai[-_]?generated[\"']?\s*[:=]|digitalsourcetype|trainedAlgorithmicMedia|add_watermark|watermark\(|x-ai-generated|ai_label)", re.I),
    "ai_media_generation": re.compile(r"(generate_images?|imagen|images\.generate|text[-_]to[-_]image|generate_videos?|\bveo\b|dall-?e|stable[-_ ]?diffusion|synthesize_speech|text_to_speech|elevenlabs)", re.I),
    "rate_limit": re.compile(r"(slowapi|\bLimiter\(|ratelimit|rate_limit|RateLimiter|throttl|express-rate-limit|limits\.strategies)", re.I),
    "audit_logging": re.compile(r"(audit[-_ ]?log|AuditLog|audit_trail|access_log\(|log_access\(|record_access)", re.I),
    "log_integrity": re.compile(r"(hash[-_ ]?chain|\bworm\b|object[-_ ]?lock|bucket_lock|retention_policy\s*\{|locked\s*=\s*true|tamper[-_ ]?(evident|proof)|log_signature|immutable_logs?)", re.I),
    "data_classification": re.compile(r"(data_classification|DataClassification|classification_level|sensitivity_label|data_sensitivity|DataSensitivity)", re.I),
    "consent_manager_integration": re.compile(r"(consent[-_ ]?manager|ConsentManager|consent_artefact|consent_artifact|account[-_ ]aggregator|\bcm_id\b)", re.I),
    "breach_process": re.compile(r"(breach_(notif|report|intimat|response)|notify_(board|data_principals?|affected_users)|incident_response|report_breach|data_breach)", re.I),
    "consent_withdrawal": re.compile(r"(withdraw[-_ ]?consent|revoke[-_ ]?consent|consent[-_ ]?withdraw|consent/withdraw|opt[-_ ]?out\b|unsubscribe)", re.I),
    "consent_grant": re.compile(r"(give[-_ ]?consent|grant[-_ ]?consent|consent[-_ ]?(given|granted|accept)|accept[-_ ]?consent|record_consent|/consent\b)", re.I),
    "privacy_policy_link": re.compile(r"(privacy[-_ ]?(policy|notice))", re.I),
    "time_sync_india": re.compile(r"(samay\d?\.nic\.in|time\.nplindia\.(org|in)|ntp\.nic\.in)", re.I),
    "agent_memory_no_ttl": re.compile(r"(RedisChatMessageHistory\((?![^)]*ttl)[^)]*\)|PostgresChatMessageHistory\(|MongoDBChatMessageHistory\((?![^)]*ttl))", re.S),
    "phi_marker": re.compile(r"\b(patient\w*|diagnos\w*|medical_records?|mrn\b|icd[-_]?10|prescriptions?|lab_results?|health_records?|abha\w*|ehr\b)", re.I),
}
_SIGNAL_FILE = re.compile(r"\.(py|ts|tsx|js|jsx|vue|html|ya?ml|json|tf|toml|ini|cfg|conf|env|properties|sql|sh)$|(^|/)(dockerfile|\.env[^/]*)$", re.I)


def _signals(rel: str, text: str) -> list[ConfigFact]:
    if not _SIGNAL_FILE.search(rel.lower()) or rel.lower().endswith(("package-lock.json", ".lock")):
        return []
    out = []
    for kind, pat in SIGNALS.items():
        m = pat.search(text)
        if m:
            out.append(_fact(kind, rel, text, m.start(), detail=m.group(0)[:80]))
    return out


def text_facts(rel: str, text: str) -> list[ConfigFact]:
    """All per-file text facts. Test/fixture files are skipped except for MCP and manifests."""
    name = rel.rsplit("/", 1)[-1]
    out: list[ConfigFact] = []
    if name.startswith((".privtrace", "privtrace-report", "privtrace-ci")):
        return out  # PrivTrace's own config, baselines and reports quote rule titles
    if name == "AndroidManifest.xml":
        out += _android(rel, text)
    out += _mcp(rel, text)
    if _TEST.search(rel):
        return out
    out += _regions(rel, text)
    out += _frontend(rel, text)
    out += _deps(rel, text)
    out += _signals(rel, text)
    return out


# =============================================================== Python: LLM calls
_TOKEN_LIMIT = re.compile(r"\b(max_output_tokens|max_tokens|max_completion_tokens|maxOutputTokens|max_new_tokens)\b")
_TIMEOUT = re.compile(r"\b(timeout|request_timeout|http_options|HttpOptions)\b")
_CLIENT_WITH_TIMEOUT = re.compile(r"(Client|OpenAI|Anthropic|ChatOpenAI|ChatGoogleGenerativeAI|ChatAnthropic|ChatVertexAI|GenerativeModel)\s*\((?:[^()]|\([^()]*\))*\b(timeout|http_options|request_timeout)\b", re.S)
_SECRETISH = re.compile(r"(password|passwd|api[-_ ]?key|secret|access[-_ ]?token|bearer|sk-[A-Za-z0-9]{8,}|AIza[0-9A-Za-z_-]{20,}|private[-_ ]key|credentials?:)", re.I)
_SYS_NAME = re.compile(r"(system_?prompt|system_?instruction|SYSTEM|INSTRUCTIONS?|PREAMBLE|PERSONA)", re.I)
_DANGEROUS_CALL = re.compile(r"^(subprocess\.\w+|os\.(system|popen|remove|unlink|rmdir|removedirs|exec\w*|spawn\w*)|shutil\.(rmtree|move)|eval|exec|"
                             r"\w+\.execute|\w+\.executemany|requests\.delete|httpx\.delete|\w+\.drop|\w+\.delete_many|\w+\.delete_one|\w+\.unlink)$")
_GATED = re.compile(r"(confirm|approv|allow_?list|ALLOWED_|allowed_|whitelist|human|permission|dry_run|require_)", re.I)
_UNSAFE_OUTPUT = re.compile(r"^(eval|exec|compile|os\.system|os\.popen|subprocess\.\w+|\w+\.execute|\w+\.executemany|text|sqlalchemy\.text|"
                            r"HTMLResponse|Markup|markupsafe\.Markup|render_template_string|mark_safe|\w+\.innerHTML|\w+\.write_text|pickle\.loads|yaml\.load)$")
_VECTOR_QUERY = {"query": ("where", "filter", "filters", "where_document"), "similarity_search": ("filter", "where"),
                 "similarity_search_with_score": ("filter", "where"), "max_marginal_relevance_search": ("filter",),
                 "search": ("query_filter", "filter", "filters"), "query_points": ("query_filter",)}
_VECTOR_OBJ = re.compile(r"(collection|index|vector|retriever|chroma|pinecone|qdrant|weaviate|milvus|faiss|pgvector|\bvs\b|vectordb|vector_db)", re.I)
_VECTOR_FACTORY = re.compile(r"(get_or_create_collection|get_collection|create_collection|\.Index|^Index|from_documents|from_texts|as_retriever|QdrantClient|VectorStore|PGVector|Chroma)$")
_VECTOR_ARGS = {"query_texts", "query_embeddings", "vector", "top_k", "n_results", "query_vector", "k", "limit", "query"}
_PGVECTOR_SQL = re.compile(r"(<->|<=>|<#>|cosine_distance|l2_distance)", re.I)
_TENANT = re.compile(r"\b(where|filter)\b.*\b(user_id|tenant|org_id|owner|account_id|customer_id|workspace)", re.I | re.S)
_CVV = re.compile(r"^(cvv2?|cvc2?|cid|card_?verification(_?(value|code))?|card_?security_?code|security_?code)$", re.I)
_CARD = re.compile(r"(card_?(number|no|num)|cc_?(number|num|no)|credit_?card|debit_?card|\bpan_?number\b|primary_account_number|cardnumber)", re.I)


def _chain(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover
        return ""


def _callee(call: ast.Call) -> str:
    return re.sub(r"\(.*?\)", "", _chain(call.func))


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _enclosing(tree: ast.Module) -> dict[int, ast.AST]:
    """line -> innermost function node (or module)."""
    out: dict[int, ast.AST] = {}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for n in ast.walk(fn):
                ln = getattr(n, "lineno", None)
                if ln is not None:
                    prev = out.get(ln)
                    if prev is None or getattr(prev, "lineno", 0) <= fn.lineno:
                        out[ln] = fn
    return out


def _params(fn: ast.AST) -> set[str]:
    if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return {a.arg for a in [*fn.args.args, *fn.args.kwonlyargs, *fn.args.posonlyargs]} - {"self", "cls"}
    return set()


def _module_strings(tree: ast.Module) -> dict[str, ast.AST]:
    out: dict[str, ast.AST] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            out[node.targets[0].id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            out[node.target.id] = node.value
    return out


def _const_text(node: ast.AST) -> str:
    return " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str))


def _is_dynamic(node: ast.AST, params: set[str]) -> bool:
    """f-string / concat / .format / % that interpolates a function parameter (untrusted input)."""
    for n in ast.walk(node):
        if isinstance(n, (ast.JoinedStr, ast.BinOp)) or (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("format", "join", "replace")):
            if _names(n) & params:
                return True
    return False


def _system_prompt_nodes(call: ast.Call) -> list[ast.AST]:
    out: list[ast.AST] = []
    for kw in call.keywords:
        if kw.arg in ("system_instruction", "system", "instructions", "system_prompt", "preamble"):
            out.append(kw.value)
        if kw.arg in ("config", "generation_config") and isinstance(kw.value, ast.Call):
            out += [k.value for k in kw.value.keywords if k.arg == "system_instruction"]
        if kw.arg == "messages":
            for d in ast.walk(kw.value):
                if isinstance(d, ast.Dict):
                    keys = [k.value if isinstance(k, ast.Constant) else None for k in d.keys]
                    if "role" in keys and "content" in keys:
                        role = d.values[keys.index("role")]
                        if isinstance(role, ast.Constant) and role.value in ("system", "developer"):
                            out.append(d.values[keys.index("content")])
    for a in call.args:  # langchain: llm.invoke([SystemMessage(content=...), ...])
        for c in ast.walk(a):
            if isinstance(c, ast.Call) and _callee(c).endswith("SystemMessage"):
                out += [k.value for k in c.keywords if k.arg == "content"] + list(c.args[:1])
            if isinstance(c, ast.Tuple) and c.elts and isinstance(c.elts[0], ast.Constant) and c.elts[0].value == "system" and len(c.elts) > 1:
                out.append(c.elts[1])
    return out


def _resolve(node: ast.AST, fn: ast.AST, consts: dict[str, ast.AST]) -> ast.AST:
    """Follow a bare name to its assignment in the function or module (one hop)."""
    if isinstance(node, ast.Name):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == node.id for t in n.targets):
                    return n.value
        if node.id in consts:
            return consts[node.id]
    return node


def python_facts(modules: list[ParsedModule], facts: CodeFacts) -> None:
    llm_lines: dict[str, set[int]] = {}
    for s in facts.sinks:
        if s.kind == SinkKind.llm:
            llm_lines.setdefault(s.location.file, set()).add(s.location.line)
    repo_client_timeout = any(_CLIENT_WITH_TIMEOUT.search(m.source) for m in modules)
    all_fns = {n.name: (m, n) for m in modules for n in ast.walk(m.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

    for mod in modules:
        if _TEST.search(mod.path):
            continue
        add = lambda kind, node, detail="", value=None, _m=mod: facts.config.append(  # noqa: E731
            ConfigFact(kind=kind, location=Location(file=_m.path, line=getattr(node, "lineno", 0), snippet=_m.line(getattr(node, "lineno", 0)).strip()[:160]),
                       detail=detail, value=value))
        encl = _enclosing(mod.tree)
        consts = _module_strings(mod.tree)
        lines = llm_lines.get(mod.path, set())

        # system prompts defined as constants that contain secrets
        for name, val in consts.items():
            if _SYS_NAME.search(name) and _SECRETISH.search(_const_text(val)):
                add("system_prompt_secret", val, detail=f"{name} contains credential-like text")

        tool_fn_names: set[str] = set()
        # names bound to vector collections / indexes: col = client.get_or_create_collection(...)
        vector_names = {t.id for a in ast.walk(mod.tree) if isinstance(a, ast.Assign) and isinstance(a.value, ast.Call)
                        and _VECTOR_FACTORY.search(_callee(a.value)) for t in a.targets if isinstance(t, ast.Name)}
        for node in ast.walk(mod.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for d in node.decorator_list:
                    dn = _chain(d.func if isinstance(d, ast.Call) else d)
                    if re.search(r"(^|\.)(tool|function_tool|mcp\.tool|server\.tool|ai_function|kernel_function)$", dn):
                        tool_fn_names.add(node.name)
            if not isinstance(node, ast.Call):
                continue
            callee = _callee(node)
            for kw in node.keywords:  # tools=[fn, ...] / functions=[...]
                if kw.arg in ("tools", "functions", "function_declarations"):
                    tool_fn_names |= {n.id for n in ast.walk(kw.value) if isinstance(n, ast.Name)}
            if callee.endswith(("Tool", "StructuredTool.from_function", "FunctionTool", "Tool.from_function")):
                tool_fn_names |= {k.value.id for k in node.keywords if k.arg in ("func", "fn", "coroutine") and isinstance(k.value, ast.Name)}

            # ---- model downloads / loading
            last = callee.rsplit(".", 1)[-1]
            kwargs = {k.arg for k in node.keywords}
            if last in ("from_pretrained", "hf_hub_download", "snapshot_download", "pipeline") and "revision" not in kwargs and node.args:
                add("model_download_unpinned", node, detail=f"{callee}() without revision=")
            if any(k.arg == "trust_remote_code" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                add("trust_remote_code", node, detail=f"{callee}(trust_remote_code=True)")
            if callee in ("torch.load",) and not any(k.arg == "weights_only" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                add("unsafe_model_load", node, detail="torch.load without weights_only=True")

            # ---- vector store queries without a tenant/user filter
            if last in _VECTOR_QUERY and isinstance(node.func, ast.Attribute) and (
                    _VECTOR_OBJ.search(_chain(node.func.value)) or _chain(node.func.value) in vector_names):
                is_vector_call = last not in ("query", "search") or bool(kwargs & _VECTOR_ARGS)
                if is_vector_call:
                    if kwargs & set(_VECTOR_QUERY[last]):
                        add("vector_query_filtered", node, detail=f"{callee}()")
                    else:
                        add("vector_query_unfiltered", node, detail=f"{callee}() has no {'/'.join(_VECTOR_QUERY[last])}=")
            if isinstance(node.func, ast.Attribute) and last in ("execute", "fetch", "fetchrow", "fetchall") and node.args:
                sql = _const_text(node.args[0])
                if _PGVECTOR_SQL.search(sql):
                    add("vector_query_filtered" if _TENANT.search(sql) else "vector_query_unfiltered", node, detail="pgvector similarity SQL" + ("" if _TENANT.search(sql) else " without a user/tenant WHERE clause"))

            # ---- LLM calls
            if node.lineno not in lines:
                continue
            fn = encl.get(node.lineno, mod.tree)
            fn_src = _chain(fn) if fn is not mod.tree else mod.source
            if not (_TOKEN_LIMIT.search(_chain(node)) or _TOKEN_LIMIT.search(fn_src) or _TOKEN_LIMIT.search(mod.source)):
                add("llm_no_token_limit", node, detail=f"{callee}() sets no max_output_tokens / max_tokens")
            if not (_TIMEOUT.search(_chain(node)) or repo_client_timeout):
                add("llm_no_timeout", node, detail=f"{callee}() has no timeout on the call or the client")
            params = _params(fn)
            for sp in _system_prompt_nodes(node):
                target = _resolve(sp, fn, consts)
                if _is_dynamic(target, params):
                    add("prompt_injection_risk", node, detail="untrusted input interpolated into the system prompt")
                if _SECRETISH.search(_const_text(target)):
                    add("system_prompt_secret", node, detail="system prompt contains credential-like text")
            # model output flowing into code execution / SQL / HTML
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                tainted: set[str] = set()
                for st in ast.walk(fn):
                    if isinstance(st, ast.Assign):
                        val = st.value.value if isinstance(st.value, ast.Await) else st.value
                        if (val is node) or (_names(val) & tainted):
                            tainted |= {t.id for t in st.targets if isinstance(t, ast.Name)}
                for st in ast.walk(fn):
                    if isinstance(st, ast.Call) and st is not node and _UNSAFE_OUTPUT.match(_callee(st)):
                        argnames = set().union(*(_names(a) for a in [*st.args, *[k.value for k in st.keywords]])) if (st.args or st.keywords) else set()
                        if argnames & tainted or any(a is node for a in st.args):
                            add("llm_output_unsafe_sink", st, detail=f"model output passed to {_callee(st)}()")

        # ---- tools exposed to an LLM: what can they do?
        for name in tool_fn_names:
            hit = all_fns.get(name)
            if not hit:
                continue
            tmod, tfn = hit
            dangerous = sorted({_callee(c) for c in ast.walk(tfn) if isinstance(c, ast.Call) and _DANGEROUS_CALL.match(_callee(c))})
            if not dangerous:
                continue
            gated = bool(_GATED.search(_chain(tfn)))
            facts.config.append(ConfigFact(
                kind="llm_tool_gated" if gated else "llm_tool_dangerous",
                location=Location(file=tmod.path, line=tfn.lineno, snippet=tmod.line(tfn.lineno).strip()[:160]),
                detail=f"tool {name}() calls {', '.join(dangerous)[:120]}" + (" behind a confirmation/allowlist" if gated else " with no allowlist or confirmation"),
                value=name))

    # ---- card data fields and AI decision logging (from facts already extracted)
    for m in facts.models:
        if _TEST.search(m.file):
            continue
        for fname in m.all_field_names:
            if _CVV.match(fname):
                facts.config.append(ConfigFact(kind="cvv_field", location=Location(file=m.file, line=m.line),
                                               detail=f"{m.name}.{fname} ({m.model_kind})", value=m.model_kind))
    log_fns = {(s.location.file, s.function) for s in facts.sinks if s.kind == SinkKind.log}
    for s in facts.sinks:
        if s.kind == SinkKind.llm and (s.location.file, s.function) in log_fns:
            facts.config.append(ConfigFact(kind="ai_decision_logged", location=s.location, detail=f"{s.function}() logs around its LLM call"))


def card_taint(name: str) -> bool:
    return bool(_CARD.search(name) or _CVV.match(name.split(".")[-1]))


def cvv_taint(name: str) -> bool:
    return bool(_CVV.match(name.split(".")[-1]))
