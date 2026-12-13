from __future__ import annotations

import re

MAX_PAYLOAD_BYTES = 1_048_576
MAX_LOGICAL_STATEMENT_BYTES = 524_288
MAX_FLOW_NESTING = 64

PROHIBITED_MATERIAL_PATTERNS = (
    re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(rb"\bgh[oprsu]_[A-Za-z0-9]{30,255}\b"),
    re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{20,255}\b"),
    re.compile(rb"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(rb"\bGOCSPX-[0-9A-Za-z_-]{20,}\b"),
    re.compile(rb"\bEAA[0-9A-Za-z]{20,}\b"),
    re.compile(rb"\bsk-(?:ant-|proj-|svcacct-)?[0-9A-Za-z_-]{20,}\b"),
    re.compile(rb"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    re.compile(rb"\bwhsec_[0-9A-Za-z]{16,}\b"),
    re.compile(rb"\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b"),
    re.compile(rb"\bSK[0-9a-fA-F]{32}\b"),
    re.compile(rb"\bBearer[ \t]+[A-Za-z0-9._~+/=-]{20,}\b", re.IGNORECASE),
    re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(
        rb"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
        rb"[^:/@\s]+:[^/@\s]{8,}@",
        re.IGNORECASE,
    ),
)


def _compile_material_scan() -> re.Pattern[bytes]:
    """Check the common word boundary once per position across all token rules."""
    tokens = []
    other = []
    for pattern in PROHIBITED_MATERIAL_PATTERNS:
        source = pattern.pattern
        starts_word = source.startswith(rb"\b")
        source = source.removeprefix(rb"\b")
        if pattern.flags & re.IGNORECASE:
            source = rb"(?i:" + source + rb")"
        (tokens if starts_word else other).append(source)
    if tokens:
        other.append(rb"\b(?:" + b"|".join(tokens) + rb")")
    return re.compile(b"|".join(other))


PROHIBITED_MATERIAL_SCAN = _compile_material_scan()
HAS_ASCII_DIGIT = re.compile(rb"[0-9]")
EMAIL = re.compile(
    rb"(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,254}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\b"
)
CPF = re.compile(
    rb"(?<![0-9])([0-9]{3})[.-]?([0-9]{3})[.-]?([0-9]{3})-?([0-9]{2})(?![0-9])"
)
CNPJ = re.compile(
    rb"(?<![0-9])([0-9]{2})[.]?([0-9]{3})[.]?([0-9]{3})/?([0-9]{4})-?([0-9]{2})(?![0-9])"
)
US_SSN = re.compile(rb"(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])")
BRAZIL_PHONE = re.compile(
    rb"(?<![0-9])(?:\+55[ .-]*(?:\(?[1-9][0-9]\)?[ .-]*)9?[0-9]{4}[ .-]*[0-9]{4}"
    rb"|\([1-9][0-9]\)[ .-]*9?[0-9]{4}[ .-]*[0-9]{4})(?![0-9])"
)
INTERNATIONAL_PHONE = re.compile(
    rb"(?<![0-9])\+[1-9][0-9]{0,2}[ .-]*(?:\(?[0-9]{2,4}\)?[ .-]*)"
    rb"[0-9]{3,4}[ .-]*[0-9]{4}(?![0-9])"
)
PHONE_FIELD = re.compile(
    rb"\b(?:phone|telefone|celular|cel|whatsapp|whats|mobile|msisdn|tel|fone|contato)\b"
    rb"(?:[ \t]+[A-Za-z]{1,15}){0,3}"
    rb"[ \t\"']*[:=][ \t\"']*\+?[0-9][0-9 ()+.\-]{6,}[0-9]",
    re.IGNORECASE,
)
ASSIGNMENT_FIELD = rb"[A-Za-z_][A-Za-z0-9_.-]*"
DOT_SEGMENT = rb"[A-Za-z_][A-Za-z0-9_-]*"
CAMEL_COMPONENT = re.compile(
    r"[A-Z]+(?=[A-Z][a-z]|[0-9]|\Z)|[A-Z]?[a-z]+|[A-Z]+|[0-9]+"
)
SINGLE_SENSITIVE_COMPONENTS = {
    "credential",
    "credentials",
    "passphrase",
    "passphrases",
    "passwd",
    "password",
    "pwd",
    "secret",
    "secrets",
    "token",
    "tokens",
}
SENSITIVE_COMPONENT_SEQUENCES = {
    ("access", "token"),
    ("access", "tokens"),
    ("access", "key"),
    ("access", "keys"),
    ("api", "key"),
    ("api", "keys"),
    ("auth", "token"),
    ("auth", "tokens"),
    ("auth", "header"),
    ("auth", "headers"),
    ("auth", "http", "header"),
    ("auth", "http", "headers"),
    ("authorization", "http", "header"),
    ("authorization", "http", "headers"),
    ("client", "secret"),
    ("client", "secrets"),
    ("developer", "token"),
    ("developer", "tokens"),
    ("consumer", "key"),
    ("consumer", "keys"),
    ("account", "key"),
    ("account", "keys"),
    ("encryption", "key"),
    ("encryption", "keys"),
    ("master", "key"),
    ("master", "keys"),
    ("license", "key"),
    ("license", "keys"),
    ("private", "key"),
    ("private", "keys"),
    ("refresh", "token"),
    ("refresh", "tokens"),
    ("secret", "key"),
    ("secret", "keys"),
    ("signing", "key"),
    ("signing", "keys"),
    ("subscription", "key"),
    ("subscription", "keys"),
}
PROVIDER_IDENTIFIER_COMPONENT_SEQUENCES = {
    ("account", "id"),
    ("account", "ids"),
    ("ad", "account", "id"),
    ("ad", "account", "ids"),
    ("ad", "set", "id"),
    ("ad", "set", "ids"),
    ("adgroup", "id"),
    ("adgroup", "ids"),
    ("advertiser", "id"),
    ("advertiser", "ids"),
    ("business", "id"),
    ("business", "ids"),
    ("campaign", "id"),
    ("campaign", "ids"),
    ("creative", "id"),
    ("creative", "ids"),
    ("customer", "id"),
    ("customer", "ids"),
    ("dataset", "id"),
    ("dataset", "ids"),
    ("form", "id"),
    ("form", "ids"),
    ("page", "id"),
    ("page", "ids"),
    ("pixel", "id"),
    ("pixel", "ids"),
}
RAW_SENSITIVE_COMPONENT_SEQUENCES = {
    ("lead", "email"),
    ("lead", "emails"),
    ("lead", "name"),
    ("lead", "names"),
    ("lead", "phone"),
    ("lead", "phones"),
    ("raw", "lead"),
    ("raw", "leads"),
    ("search", "query"),
    ("search", "queries"),
    ("search", "term"),
    ("search", "terms"),
}
SAFE_REFERENCE_CONTAINER_SEQUENCES = {
    ("config", "map", "name"),
    ("config", "map", "ref"),
    ("config", "map", "key", "ref"),
    ("secret", "name"),
    ("secret", "ref"),
    ("secret", "key", "ref"),
}
SAFE_REFERENCE_CONTAINER_MARKERS = {
    "".join(sequence) for sequence in SAFE_REFERENCE_CONTAINER_SEQUENCES
}
COLLAPSED_SENSITIVE_MARKERS = (
    "accesstoken",
    "accesskey",
    "apikey",
    "authheader",
    "authhttpheader",
    "authtoken",
    "authorizationcode",
    "authorizationcredential",
    "authorizationdata",
    "authorizationheader",
    "authorizationhttpheader",
    "authorizationtoken",
    "authorizationvalue",
    "clientsecret",
    "accountkey",
    "consumerkey",
    "credential",
    "credentials",
    "developertoken",
    "encryptionkey",
    "masterkey",
    "licensekey",
    "passphrase",
    "password",
    "passwd",
    "privatekey",
    "pwdvalue",
    "refreshtoken",
    "secretkey",
    "signingkey",
    "secretvalue",
    "tokenvalue",
    "subscriptionkey",
)
COLLAPSED_BENIGN_MARKERS = ("credentialless", "passwordless")
COLLAPSED_PROVIDER_IDENTIFIER_MARKERS = tuple(
    sorted({"".join(sequence) for sequence in PROVIDER_IDENTIFIER_COMPONENT_SEQUENCES})
)
COLLAPSED_RAW_SENSITIVE_MARKERS = tuple(
    sorted({"".join(sequence) for sequence in RAW_SENSITIVE_COMPONENT_SEQUENCES})
)
COLLAPSED_DATA_PREFIXES = (
    "",
    "bingads",
    "crm",
    "facebook",
    "googleads",
    "linkedin",
    "meta",
    "microsoftads",
    "raw",
    "tiktok",
)
COLLAPSED_DATA_SUFFIXES = (
    "",
    "byaccount",
    "byadgroup",
    "byadset",
    "bybusiness",
    "bycampaign",
    "bycustomer",
    "bymanager",
    "cache",
    "caches",
    "list",
    "lists",
    "map",
    "maps",
    "payload",
    "payloads",
)
ASSIGNMENT_OPERATOR = rb"(?:\?\?=|\|\|=|&&=|\*\*=|<<=|>>=|[+\-*/%&|^]=|:=|=(?!=|>))"
_TYPE_TOKEN = rb"[^=\r\n; \t]++"
_TYPE_SEGMENT = _TYPE_TOKEN + rb"(?:[ \t]++" + _TYPE_TOKEN + rb"){0,15}"
EQUAL_ASSIGNMENT_START = re.compile(
    rb"(?<![A-Za-z0-9_.-])[\"']?("
    + ASSIGNMENT_FIELD
    + rb")[\"']?(?:[?!](?!=)[ \t]*+)?(?::[ \t]*+"
    + _TYPE_SEGMENT
    + rb")?[ \t]*+"
    + ASSIGNMENT_OPERATOR
    + rb"[ \t]*",
    re.IGNORECASE,
)
GO_DECLARATION_START = re.compile(
    rb"(?m)^[+-]?[ \t]*+(?:(?:var|const)[ \t]++)?("
    + ASSIGNMENT_FIELD
    + rb")[ \t]++"
    + _TYPE_SEGMENT
    + rb"[ \t]*+"
    + ASSIGNMENT_OPERATOR
    + rb"[ \t]*",
    re.IGNORECASE,
)
COLON_ASSIGNMENT_START = re.compile(
    rb"(?m)(?:^[+-]?[ \t]*+(?:-[ \t]++)?(?:[({\[]?[ \t]*+)?|[(,{][ \t]*+)[\"']?("
    + ASSIGNMENT_FIELD
    + rb")[\"']?[ \t]*+:[ \t]*",
    re.IGNORECASE,
)
BRACKET_ASSIGNMENT_START = re.compile(
    rb"\[[ \t]*+[\"']?("
    + ASSIGNMENT_FIELD
    + rb")[\"']?[ \t]*+\][ \t]*+"
    + ASSIGNMENT_OPERATOR
    + rb"[ \t]*",
    re.IGNORECASE,
)
CONTAINER_ASSIGNMENT_START = re.compile(
    rb"(?<![A-Za-z0-9_.-])("
    + ASSIGNMENT_FIELD
    + rb")(?:[ \t]*+\[[^\]\r\n]{1,128}\])++"
    rb"(?:[ \t]*+\.[ \t]*+"
    + DOT_SEGMENT
    + rb")*+[ \t]*+"
    + ASSIGNMENT_OPERATOR
    + rb"[ \t]*",
    re.IGNORECASE,
)
BRACKET_COMPONENT_ASSIGNMENT_START = re.compile(
    rb"\[[ \t]*+[\"']?("
    + ASSIGNMENT_FIELD
    + rb")[\"']?[ \t]*+\]"
    rb"(?:[ \t]*+\.[ \t]*+"
    + DOT_SEGMENT
    + rb")++[ \t]*+"
    + ASSIGNMENT_OPERATOR
    + rb"[ \t]*",
    re.IGNORECASE,
)
DOT_COMPONENT_ASSIGNMENT_START = re.compile(
    rb"\.[ \t]*+(" + ASSIGNMENT_FIELD + rb")[ \t]*+" + ASSIGNMENT_OPERATOR + rb"[ \t]*",
    re.IGNORECASE,
)
BRACKET_CHAIN_COMPONENT_ASSIGNMENT_START = re.compile(
    rb"(?=\[[ \t]*+[\"']?("
    + ASSIGNMENT_FIELD
    + rb")[\"']?[ \t]*+\]"
    rb"(?:(?:[ \t]*+\[[^\]\r\n]{1,128}\])|(?:[ \t]*+\.[ \t]*+"
    + DOT_SEGMENT
    + rb"))*+[ \t]*+("
    + ASSIGNMENT_OPERATOR
    + rb")[ \t]*)",
    re.IGNORECASE,
)
FLAG_ASSIGNMENT_START = re.compile(
    rb"(?<![A-Za-z0-9_.-])-{1,2}(" + ASSIGNMENT_FIELD + rb")(?:[ \t]*=[ \t]*|[ \t]+)",
    re.IGNORECASE,
)
FLAG_ARGUMENT_START = re.compile(
    rb"[\"']-{1,2}(" + ASSIGNMENT_FIELD + rb")[\"'][ \t]*,[ \t]*",
    re.IGNORECASE,
)
ENV_DECLARATION_START = re.compile(
    rb"(?im)^[+-]?[ \t]*ENV[ \t]+(" + ASSIGNMENT_FIELD + rb")(?:[ \t]*=[ \t]*|[ \t]+)",
)
ENV_JSON_DECLARATION_START = re.compile(
    rb"(?im)^[+-]?[ \t]*ENV[ \t]+\[[ \t]*[\"']("
    + ASSIGNMENT_FIELD
    + rb")[\"'][ \t]*,[ \t]*[\"']",
)
EQUAL_OPERATOR_ASSIGNMENT_START_PATTERNS = (
    EQUAL_ASSIGNMENT_START,
    GO_DECLARATION_START,
    BRACKET_ASSIGNMENT_START,
    CONTAINER_ASSIGNMENT_START,
    BRACKET_COMPONENT_ASSIGNMENT_START,
    DOT_COMPONENT_ASSIGNMENT_START,
)
NON_EQUAL_ASSIGNMENT_START_PATTERNS = (
    COLON_ASSIGNMENT_START,
    FLAG_ASSIGNMENT_START,
    ENV_DECLARATION_START,
    ENV_JSON_DECLARATION_START,
)
ASSIGNMENT_START_PATTERNS = (
    EQUAL_OPERATOR_ASSIGNMENT_START_PATTERNS + NON_EQUAL_ASSIGNMENT_START_PATTERNS
)
LOOKAHEAD_ASSIGNMENT_START_PATTERNS = (BRACKET_CHAIN_COMPONENT_ASSIGNMENT_START,)
ENV_REFERENCE = re.compile(
    rb"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?"
    rb"|%[A-Za-z0-9_]+%"
    rb"|os\.environ(?:\[[\"'][A-Za-z_][A-Za-z0-9_]*[\"']\]|\.get\([\"'][A-Za-z_][A-Za-z0-9_]*[\"']\))?"
    rb"|os\.getenv\([\"'][A-Za-z_][A-Za-z0-9_]*[\"']\)"
    rb"|process\.env\.[A-Za-z_][A-Za-z0-9_]*"
    rb"|import\.meta\.env\.[A-Za-z_][A-Za-z0-9_]*"
    rb"|Deno\.env\.get\([\"'][A-Za-z_][A-Za-z0-9_]*[\"']\)"
    rb"|System\.getenv\([\"'][A-Za-z_][A-Za-z0-9_]*[\"']\)"
    rb"|os\.Getenv\([\"'][A-Za-z_][A-Za-z0-9_]*[\"']\)"
    rb"|getenv\([\"'][A-Za-z_][A-Za-z0-9_]*[\"']\)"
    rb"|<[A-Z_][A-Z0-9_]*>",
)
WRAPPED_ENV_REFERENCE = re.compile(
    rb"(?:str|String)[ \t]*\([ \t]*(?:" + ENV_REFERENCE.pattern + rb")[ \t]*\)"
)
PLACEHOLDER_MASK = re.compile(rb"\A[Xx*.\-_ ]+\Z")
PROVIDER_IDENTIFIER_PATTERNS = (
    re.compile(rb"\bact_[0-9]{6,}\b", re.IGNORECASE),
    re.compile(rb"(?<![0-9])[0-9]{3}-[0-9]{3}-[0-9]{4}(?![0-9])"),
    re.compile(
        rb"\bcustomers/[0-9]{6,}(?:/[A-Za-z][A-Za-z0-9_-]*/[0-9]+)*\b",
        re.IGNORECASE,
    ),
    re.compile(rb"\burn:li:(?:sponsoredAccount|campaign|creative):[0-9]+\b"),
    re.compile(
        rb"(?<![A-Za-z0-9])(?:account|ad[_-]?account|advertiser|business|campaign|ad[_-]?set|adgroup"
        rb"|creative|customer|dataset|form|page|pixel)[_-]?id\b"
        rb"[ \t\"']*[:=][ \t\"']*(?:act_)?[0-9]{6,}\b",
        re.IGNORECASE,
    ),
)
CLICK_IDENTIFIER = re.compile(
    rb"\b(?:dclid|fbclid|gclid|gbraid|msclkid|ttclid|wbraid)\b"
    rb"[ \t\"']*[:=][ \t\"']*[0-9A-Za-z_-]{8,}",
    re.IGNORECASE,
)
RAW_SENSITIVE_FIELD = re.compile(
    rb"(?<![A-Za-z0-9])(?:lead[_ -]?(?:email|name|phone)|raw[_ -]?lead|search[_ -]?(?:query|term))\b"
    rb"[ \t\"']*[:=][ \t\"']*[^\"'\r\n,}]{3,}",
    re.IGNORECASE,
)
SAFE_EMAIL_DOMAINS = frozenset(
    {
        b"example",
        b"example.com",
        b"example.net",
        b"example.org",
        b"invalid",
        b"localhost",
        b"test",
    }
)
SAFE_EMAIL_SUFFIXES = (
    b".example",
    b".example.com",
    b".example.net",
    b".example.org",
    b".invalid",
    b".localhost",
    b".test",
)
PLACEHOLDER_VALUE = re.compile(
    rb"\A(?:example|placeholder|redacted|synthetic|dummy|changeme|not[-_]?set"
    rb"|unset|none|null|sample|fake|todo|fixme)"
    rb"(?:[-_ ](?:value|secret|token|key|password))?\Z",
    re.IGNORECASE,
)
SENSITIVE_PATH_MARKER = re.compile(
    r"(?:^|[/_.\-])(?:clientes?|customers?|customer[_-]?match|raw[_-]?leads?|leads?"
    r"|lead[_-]?export|provider[_-]?payload|search[_-]?terms?)(?:$|[/_.\-])",
    re.IGNORECASE,
)
SENSITIVE_PATH_IDENTIFIER = re.compile(r"\bact_[0-9]{6,}\b", re.IGNORECASE)
DATA_SUFFIXES = {
    ".avro",
    ".bz2",
    ".csv",
    ".dump",
    ".feather",
    ".gz",
    ".json",
    ".jsonl",
    ".log",
    ".ndjson",
    ".orc",
    ".parquet",
    ".sql",
    ".tsv",
    ".txt",
    ".xlsx",
    ".xml",
    ".zip",
}
KNOWN_SAFE_MATERIAL_EXAMPLES = (b"AKIA" + b"IOSFODNN7EXAMPLE",)
BINARY_PATCH_MARKER = b"GIT " + b"binary patch"
BASE64_ENCODING_MARKER = b"ENCODING=" + b"BASE64"
NON_MATERIAL_AUTHORIZATION_LOADER = re.compile(
    rb"load_customer_membership_diagnostic_authorization\(\)"
)
SAFE_STRUCTURED_REFERENCE_LABELS = {
    "current",
    "default",
    "dev",
    "development",
    "facebook",
    "google",
    "googleads",
    "linkedin",
    "local",
    "meta",
    "metaads",
    "microsoft",
    "next",
    "previous",
    "primary",
    "prod",
    "production",
    "qa",
    "sandbox",
    "secondary",
    "stage",
    "staging",
    "test",
    "tiktok",
    "twitter",
    "value",
    "values",
    "x",
}
SAFE_SENSITIVE_COLLAPSED_SUFFIXES = frozenset(
    {
        "content",
        "contents",
        "data",
        "file",
        "files",
        "header",
        "headers",
        "json",
        "material",
        "materials",
        "pem",
        "s",
        "value",
        "values",
    }
)
SAFE_K8S_REFERENCE_KEYS = frozenset({b"key", b"name", b"namespace", b"optional"})
FOLDED_SCALAR_MARKERS = frozenset({b">", b">-", b">+", b"|", b"|-", b"|+"})
TARGET_EXPRESSION = re.compile(
    rb"(?:\*{0,2}|\.\.\.)?"
    rb"[A-Za-z_][A-Za-z0-9_]*"
    rb"(?:(?:[ \t]*\.[ \t]*[A-Za-z_][A-Za-z0-9_]*)"
    rb"|(?:[ \t]*\[[^\]\r\n]{1,128}\]))*"
    rb"(?:[ \t]+[A-Za-z_][A-Za-z0-9_.*\[\]-]*)?"
)
STRUCTURED_ENV_KEY_PATTERN = re.compile(
    rb"[\"']?([A-Za-z_][A-Za-z0-9_.-]*)[\"']?[ \t]*:"
)
TRAILING_CONTINUATION = (
    b"\\", b"||", b"&&", b"??", b"+", b"-", b"*", b"/", b"%", b"|", b"&", b"^", b" or", b" and",
)
LEADING_CONTINUATION = (
    b"?.", b"||", b"&&", b"??", b".", b"?", b"+", b"-", b"*", b"/", b"%", b"|", b"&", b"^",
    b"or ", b"and ",
)
