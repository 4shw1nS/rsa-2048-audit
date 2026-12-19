"""Filesystem scanner: walks a target directory and runs every static layer.

Layers run on every file -- nothing is skipped by language or extension:
  * source/config/IaC rules (any text file)
  * dependency manifests + lockfiles
  * key/certificate material (PEM anywhere, DER, keystores, SSH keys)
  * binaries and archives (byte signatures; text members of jars/zips are
    re-scanned with the source rules)
Every skipped file is counted and reported, so coverage gaps are explicit.
"""
from __future__ import annotations

import collections
import io
import os
import re
import tarfile
import zipfile
from typing import Dict, List, Optional, Set

from . import artifacts
from .model import (
    Finding, Confidence, RSA, ECC, DH, DSA, PQC, TLS, PK_GENERIC, KEY_EXCHANGE, DEPENDENCY, UNKNOWN, CERTIFICATE,
    OWNER_DEP, OWNER_VENDOR, OWNER_RUNTIME, OWNER_CODE, PLAUSIBLE_KEY_SIZES,
)
from .rules import (
    ALL_RULES, Rule, MANIFEST_FILES, DEPENDENCY_PATTERNS, BINARY_SIGNATURES, ARCHIVE_EXTENSIONS,
    TAR_EXTENSIONS, KEY_MATERIAL_EXTENSIONS, CONTEXT_TEST, CONTEXT_DOCS, CONTEXT_THIRD_PARTY, KEY_SIZE_PATTERNS,
    NON_KEY_SIZE_TOKENS, MENTION_CONTEXT, PROMOTED,
)

SKIP_DIRS = {".git", ".hg", ".svn", ".bzr", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
             ".idea", ".gradle", ".terraform.lock.hcl.d"}
PEM_RULE_IDS = {"RSA-PEM", "ECC-PEM", "PK-PEM", "DSA-SIGN"}
TRUST_BUNDLE_MIN = 8
PEM_PLACEHOLDER_MAX = 40   # v1.10: base64 chars; a shorter unparsed PEM body is a placeholder
DOC_PROSE_FILE = re.compile(r'(?i)\.(?:md|mdx|markdown|rst|adoc|asciidoc|rdoc|pod)$')   # not .txt: JWKS/key fixtures live in .txt files (hydra)   # v1.11: documentation prose files
# v1.11: a PEM BEGIN/END marker as a whole string literal (`cert_start="-----BEGIN CERTIFICATE-----"`, `.startsWith('-----BEGIN ...')`)
PEM_MARKER_ONLY = re.compile(r'^\s*(?:(?:export|local|readonly|const|var|let|final|static|private|public)\s+)*[\w.]+\s*(?::\s*\w+\s*)?[:=]\s*["\'`]-----(?:BEGIN|END) [A-Z0-9 ]+-----["\'`]\s*[;,]?\s*$')   # only a marker assigned to a name
# v1.11: TLS curve-preference plumbing: reset to nil, emptiness checks, iteration for logging
CURVE_PLUMBING = re.compile(r'CurvePreferences\s*=\s*nil\b|len\(\s*[\w.]*CurvePreferences\s*\)|range\s+[\w.]*CurvePreferences\b')


def _next_entries_pq(lines, i: int) -> bool:
    """v1.11: a `CurvePreferences = []tls.CurveID{` literal whose entries (until `}`) are all PQ hybrids (`*MLKEM*`)."""
    entries = []
    for l in lines[i + 1:i + 12]:
        if l.strip().startswith("}"):
            break
        if l.strip() and not l.strip().startswith("//"):
            entries.append(l)
    return bool(entries) and all(PQC_LINE.search(e) for e in entries)
# v1.10: armour built around a runtime value (`${b64}`, `#{...}`, f"{key}", `" + der + "`, append(...)) wraps real material
PEM_INTERPOLATION = re.compile(r'\$\{|#\{|\{[A-Za-z_]|["\'`]\s*\+\s*\w|\w\s*\+\s*["\'`]|\bappend\(|%s|\.format\(')
PQC_LINE = re.compile(r'MLKEM|ML-KEM|mlkem|Kyber|kyber|sntrup761|MLDSA|ML-DSA|mldsa|Dilithium|dilithium')   # v1.8: + ML-DSA
# v1.8: a source file named for a PQ/classical hybrid (`curve_ed25519_mlkem768_mldsa65.go`) implements the hybrid; its
# classical half is already the migration target, so its classical claims are reported at LOW, not as findings.
HYBRID_PQ_NAME = re.compile(r'(?i)mlkem|ml[_-]kem|kyber|mldsa|ml[_-]dsa|dilithium|slh[_-]?dsa|sntrup')
HYBRID_CLASSICAL_NAME = re.compile(r'(?i)x25519|ed25519|x448|ed448|p256|p384|p521|secp|ecdh|ecdsa|rsa')
# v1.8: tokens that contain an algorithm name but are not crypto use
NON_CLAIM_TOKEN = re.compile(r'["\']id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?["\']'           # default key file name / comment
                             r'|["\'][^"\'\s]*?(?:ssh_host_|[-_])(?:rsa|dsa|ecdsa|ed25519)[-_]key(?:[-_.][\w.-]*)?["\']'   # v1.11: key file name/path
                             r'|\bSSH2?_AGENTC?_\w*RSA_IDENTIT\w*')                         # SSH-1 agent protocol message ids
# v1.8: `except ...:` / `catch (...)` / `errors.Is(...)` lines name error types, not usage
ERROR_HANDLING = re.compile(r'^\s*except\b|\bcatch\s*\(|\brescue\s+[\w:]+')
# v1.8: cipher-suite id -> name tables (`0xc02f: "TLS_ECDHE_RSA_WITH_..."`) are display data, not configuration
SUITE_NAME_TABLE = re.compile(r'(?:\b0x[0-9a-fA-F]{4}\s*[:,]\s*|\{\s*0x[0-9a-fA-F]{4}\s*,\s*)["\']TLS_')

# v1.8: declaration-only lines. A type annotation, field, signature or type declaration names a key type but neither
# uses nor chooses an algorithm (round-2..7 audit rubric: "type-only declarations and struct/schema fields").
_PY_KW = r'(?:lambda|else|elif|if|for|while|try|except|finally|with|return|yield|case|match|class|def|async|await|not|and|or|in|is)'
DECL_PY = re.compile(r'^\s*(?:async\s+)?def\s+\w+\s*\('                     # def signature (no call in defaults)
                     r'|^\s*(?!' + _PY_KW + r'\b)[A-Za-z_]\w*\s*:\s*(?![^=\n]*\()[^=\n]+?\s*(?:=\s*(?:None|\.\.\.|attr\.ib\(.*\)|field\(.*\)|(?:attr\.)?Factory\(.*\)|\[\]|\{\}|\(\)))?\s*,?\s*$'
                     r'|^\s*[A-Za-z_]\w*\s*:\s*TypeAlias\b'
                     r'|^\s*self\.\w+\s*:\s*[^=\n(]+?\s*(?:=\s*(?:None|\[\]|\{\}|\(\)))?\s*$'                  # v1.11: attribute annotation
                     r'|^\s*[A-Za-z_]\w*\s*=\s*(?:typing\.)?(?:Union|Optional)\[[^()\n]*\]\s*$'
                     r'|^\s*\)\s*->\s*[^:]+:\s*$')
DECL_TS = re.compile(r'^\s*(?:export\s+)?(?:declare\s+)?(?:interface|type)\s+\w+'
                     r'|^\s*(?:(?:public|private|protected|readonly|static|declare|abstract)\s+)*[\'"]?[\w$-]+[\'"]?\??\s*:\s*[^=;(]*?;\s*$'
                     r'|\bextends\s*\{[^}]*\b(?:kty|alg|name)\s*:')
DECL_GO = re.compile(r'^\s*func\b[^{]*\{\s*$|^\s*type\s+\w+\s+(?:struct|interface)\s*\{')
DECL_RS = re.compile(r'^\s*(?:pub(?:\([\w:]+\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+\w+'
                     r'|^\s*(?:pub(?:\([\w:]+\))?\s+)?(?:struct|enum|trait|type)\s+\w+|^\s*impl\b[^{]*\{\s*$')
# Inside a struct/enum (Rust) or struct/interface (Go) definition block only: fields, and enum tuple-variant payloads
FIELD_GO = re.compile(r'^\s*[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*\s+[\*\[\]]*[A-Za-z_][\w.]*(?:\[[^\]]*\])?\s*(?:`[^`]*`)?\s*(?://.*)?$'
                      r'|^\s*[A-Za-z_]\w*\s*\([^)]*\)')                                      # interface method
FIELD_RS = re.compile(r'^\s*(?:pub(?:\([\w:]+\))?\s+)?[a-z_]\w*\s*:(?!:)\s*[^=]*,?\s*$|^\s*[A-Z]\w*\s*\([^)]*\)\s*,?\s*$')
TYPE_BLOCK_OPEN = {".rs": re.compile(r'^\s*(?:pub(?:\([\w:]+\))?\s+)?(?:struct|enum)\s+\w+[^;{]*\{\s*$'),
                   ".go": re.compile(r'^\s*type\s+\w+\s+(?:struct|interface)\s*\{\s*$|^\s*(?:struct|interface)\s*\{\s*$')}


def type_block_lines(lines: List[str], rel: str) -> Set[int]:
    """v1.8: 0-based indexes of lines inside Rust struct/enum and Go struct/interface definitions."""
    ext = os.path.splitext(rel)[1]
    rx = TYPE_BLOCK_OPEN.get(ext)
    out: Set[int] = set()
    if rx is None:
        return out
    depth = 0
    for i, l in enumerate(lines):
        if depth > 0:
            out.add(i)
            depth += l.count("{") - l.count("}")
            if depth < 0:
                depth = 0
        elif rx.match(l):
            depth = l.count("{") - l.count("}")
    return out


SIG_NAME = re.compile(r'^\s*(?:pub(?:\([\w:]+\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:func\s*(?:\([^)]*\)\s*)?|def\s+|fn\s+)(\w+)\s*(?:<[^>(]*>)?\(')
ALG_IN_NAME = re.compile(r'(?i)rsa|dsa|ecdsa|ecdh|ed25519|ed448|x25519|x448|ecc')   # v1.8: algorithm-specific function name
ALG_IN_SIG_NAME = re.compile(ALG_IN_NAME.pattern + r'|[rpe]s(?:256|384|512)|eddsa', re.I)   # v1.10: multi-line `fn jws_rs256_sign(` only
DEF_CLASS = re.compile(r'^\s*(?:export\s+)?(?:public\s+|private\s+|internal\s+)?(?:abstract\s+)?class\s+\w+')   # v1.11
# v1.11 (tried, disabled): demoting an algorithm-named definition line whose body is claimed lost 10 labelled TPs of
# rounds 1-8 (jwx, certbot, rauthy, privacyidea) and acme challenges.py:406; round 10 labels the same class FP (rule 3)
DEF_LINE_DEMOTION = False


def _in_py_default(line: str, pos: int) -> bool:
    """Is `pos` inside a parameter default value (`alg=jose.RS256`) on a Python def line?"""
    depth, eq = 0, False
    for j, ch in enumerate(line):
        if j == pos:
            return eq
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "=" and depth == 1 and line[j + 1:j + 2] != "=" and line[j - 1:j] not in ("!", "<", ">", "="):
            eq = True
        elif ch == "," and depth == 1:
            eq = False
    return eq


def declaration_only(line: str, rel: str, pos: int = -1, in_type_block: bool = False) -> bool:
    """v1.8: the hit at `pos` is on a type-only declaration. On a func/def/fn line only the parameter and return
    types count: a hit in the function name (`fn private_rsa_key`), a Go receiver, or a default value is kept."""
    if rel.endswith(".mli"):   # v1.9: an OCaml interface file holds only signatures, type declarations and comments
        return True
    if rel.endswith((".py", ".pyi")):
        rx = DECL_PY
    elif rel.endswith((".ts", ".tsx", ".mts", ".cts")):
        rx = DECL_TS
    elif rel.endswith(".go"):
        rx = DECL_GO
    elif rel.endswith(".rs"):
        rx = DECL_RS
    else:
        return False
    if in_type_block and rel.endswith(".go") and FIELD_GO.match(line):
        return True
    if in_type_block and rel.endswith(".rs") and FIELD_RS.match(line):
        if re.match(r'^\s*[A-Z]\w*\s*\(', line):          # enum tuple variant: only its payload types are type-only
            return pos > line.index("(")
        return True
    if not rx.search(line):
        return False
    sig = SIG_NAME.match(line)
    if sig and ALG_IN_NAME.search(sig.group(1)):   # an algorithm-specific function (`ecdsaPrivateKeyEncoder`, `newRSASigner`)
        return False
    if sig and pos >= 0:
        if pos < sig.end():
            return False
        if rel.endswith((".py", ".pyi")) and _in_py_default(line, pos):
            return False
    return True
# v1.9: OCaml (and SML/F#-style) block comments `(* ... *)`, which nest
OCAML_FILE = re.compile(r'\.(?:ml|mli|mll|mly)$', re.I)
# v1.9: cipher-suite names quoted as an example inside documentation text are not configuration
EXAMPLE_TEXT = re.compile(r'(?i)\bexamples?\b|\be\.g\.|\bfor instance\b|\bsuch as\b')
# v1.9: a source file named after one algorithm (`ed25519.ml`, `p256.ml`, `secp256k1.ml`, `rsa.go`, `ecdsa.go`)
# implements that algorithm, so its operations (`let sign ...`, `keypair ()`, `sk_of_bytes (...)`) are that family
# even though no line names it.
FILE_ALG = re.compile(r'(?i)^(rsa|dsa|ecdsa|ecdh|ec|eddsa|ed25519|ed448|x25519|x448|curve25519|curve448|p256|p384|p521'
                      r'|secp256k1|secp256r1|secp384r1|secp521r1|k256|nistp256|nistp384|nistp521)'
                      r'(?:[_-]?(?:keys?|sign(?:er|ing|ature)?|verif(?:y|ier)|utils?|helpers?|impl|gen|keygen|pub(?:lic)?|priv(?:ate)?))?$')
OP_VERB = re.compile(r'(?<![A-Za-z0-9])(?:sign(?:_\w+)?|Sign\w*|verify\w*|Verify\w*|check(?:_\w+)?|keypair|key_pair|KeyPair'
                     r'|generate_?key\w*|GenerateKey\w*|gen_?key\w*|(?:pk|sk|pub|priv|public_key|secret_key|private_key)_(?:of|from|to)_bytes\w*'
                     r'|(?:of|from|to)_bytes\w*|(?:From|To)Bytes|neuterize|derive\w*|Derive\w*|agree\w*|shared_?secret\w*|SharedSecret'
                     r'|exchange|encrypt\w*|Encrypt\w*|decrypt\w*|Decrypt\w*|recover\w*)(?![A-Za-z0-9])')
HASH_CONTEXT = re.compile(r'(?i)(?:blake2\w*|sha\d*|keccak\w*|hmac\w*|digest)\.\s*$|hash')
OP_DEF_BEFORE = re.compile(r'\b(?:let|and|def|func|fn|function|method|sub)\s+(?:rec\s+)?(?:\([^)]*\)\s*)?$|=\s*$')


def file_algorithm(rel: str) -> Optional[str]:
    """v1.9: family of a source file named after one algorithm, else None."""
    base = rel.rsplit("/", 1)[-1]
    if not (CODE_EXT.search(base) or OCAML_FILE.search(base)):
        return None
    m = FILE_ALG.match(base.split(".", 1)[0])
    if not m:
        return None
    a = m.group(1).lower()
    return RSA if a == "rsa" else DSA if a == "dsa" else ECC


def op_claim(line: str, rel: str) -> Optional[re.Match]:
    """v1.9: an operation defined or called on this line (`let sign ...`, `keypair ()`, `sk_of_bytes (`, `= pk_of_bytes`)."""
    ocaml = bool(OCAML_FILE.search(rel))
    lits = [(sp.start(), sp.end()) for sp in STRING_LIT.finditer(line)]
    for m in OP_VERB.finditer(line):
        if any(a <= m.start() < b for a, b in lits):
            continue
        before, after = line[:m.start()], line[m.end():]
        if before.rstrip().endswith((".", "->", "::")) and not re.match(r'\s*\(', after):
            continue                                    # a field / method value, not a call
        if before.endswith(".") and re.match(r'\s*\(\s*\)', after):
            continue                                    # `x.Sign()`: big.Int sign / zero-argument accessor, not signing
        if HASH_CONTEXT.search(before):
            continue                                    # `Blake2B.to_bytes`, `hash_bytes [to_bytes v]`: hashing
        if (re.match(r'\s*\(', after) or OP_DEF_BEFORE.search(before)
                or (ocaml and re.match(r'\s+[a-z_~?(]', after) and not re.search(r'\b(?:type|val|module)\b', before))):
            return m
    return None
BASE64_RUN = re.compile(r'[A-Za-z0-9+/=]{40,}')
TLS_URL = re.compile(r'\b(?:https|wss|ldaps|ftps|imaps|smtps|grpcs|rediss|amqps|mqtts)://[^\s\'"<>()]+')
# Only a URL in a string literal of real code means "this program opens a TLS connection". Doc links in comments,
# manifest homepage fields, .gitignore, YAML config and docs used to make every repository REVIEW (bug 1).
TLS_URL_IN_CODE = re.compile(r'["\'`](?:https|wss|ldaps|ftps|imaps|smtps|grpcs|rediss|amqps|mqtts)://[^\s\'"`<>()]+')
DOC_URL = re.compile(r'://(?:[\w-]+\.)*(?:docs\.rs|readthedocs\.(?:io|org)|wikipedia\.org|ietf\.org|rfc-editor\.org|w3\.org'
                     r'|json-schema\.org|schema\.org|schemas\.\w+|creativecommons\.org|opensource\.org|semver\.org|shields\.io'
                     r'|spdx\.org|stackoverflow\.com)(?:[/:]|$)'
                     r'|://(?:github\.com|gitlab\.com|bitbucket\.org)/[^\s"\'`]*/(?:blob|tree|issues|pull|wiki|-/)'
                     r'|\.(?:md|html?|txt|png|svg|jpe?g|gif|pdf)(?:[#?][^\s"\'`]*)?$', re.I)
CODE_EXT = re.compile(r'\.(?:py|rb|go|java|kt|kts|scala|groovy|js|jsx|mjs|cjs|ts|tsx|c|cc|cpp|cxx|h|hpp|cs|swift|rs|php|dart'
                      r'|ex|exs|erl|clj|lua|pl|pm|sh|bash|ps1)$', re.I)
HASH_COMMENT = re.compile(r'\.(?:py|pyi|rb|sh|bash|zsh|ya?ml|toml|tf|tfvars|hcl|conf|cfg|ini|properties|r|pl|pm|ps1|cmake|mk|nix)$'
                          r'|(?:^|/)(?:Dockerfile[\w.-]*|Containerfile|Makefile|\.env[\w.-]*|nginx[\w.-]*|[\w.-]+\.conf)$', re.I)
SLASH_COMMENT = re.compile(r'\.(?:java|kt|kts|scala|groovy|gradle|go|js|jsx|mjs|cjs|ts|tsx|c|cc|cpp|cxx|h|hh|hpp|cs|swift|rs|php'
                           r'|dart|m|mm|tf|hcl|proto|scss|less|css|sol|zig)$', re.I)
DASH_COMMENT = re.compile(r'\.(?:lua|sql|hs|lhs|elm|ada|adb|ads|vhd|vhdl)$', re.I)   # v1.6: `--` line comments
IMPORT_LINE = re.compile(r'^\s*(?:import\s|from\s+[\w.]+\s+import\s|#include\s|using\s+[\w.]+\s*;|use\s+[\w:{}, ]+;|package\s+[\w.]+;?\s*$)')
CONCAT = re.compile(r'(["\'])\s*\+\s*\1')        # "R" + "SA" -> "RSA" (bug 12)
CLASSICAL_GROUP = re.compile(r'X25519(?!MLKEM)|X448|\bP-?(?:256|384|521)\b|secp\d+r1|prime256v1|CurveP\d+|ffdhe|\bECDHE?\b')
# v1.2: a hit inside a string literal handed to an error/exception/log call is message text, not usage
ERR_CALL = re.compile(r'(?:\bErrorf|\berrors\.New|\bpanic|\braise\s+\w+|\bthrow\s+new\s+\w+|\bnew\s+\w*(?:Exception|Error)'
                      r'|\b\w*(?:Exception|Error)|\b(?:[Ll]og|LOG|[Ll]ogger|LOGGER)\.\w+|\bconsole\.\w+|\bwarnings?\.warn|\bfail\w*)\s*\(')
STRING_LIT = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')
# v1.4: lines where a promoted mention is message text, not usage
MSG_LINE = re.compile(r'(?i)\b(?:Errorf|Error|Exception|Hint|WithHint|Warning|Warn|Usage|usage|help|message|msg|log(?:ger)?|'
                      r'printf?|println|puts|echo|description|_comment|comment|title|label|summary)\b|_WARNING\b|_MESSAGE\b|_comment\s*:'
                      r'|\b(?:info|warn|error|debug|trace|eprintln|format)!\s*\(|^\s*(?:description|summary|help|doc)\s*:')
# v1.7: `key` in a sort/lookup idiom (`max(..., key=lambda kv: ...)`, `sorted(key=itemgetter(1))`, `dict.get(key)`,
# `for key, value in`, `.keys()`, `.items()`) is not key-material context for a promoted mention
NON_CRYPTO_KEY = re.compile(r'\bkey\s*=\s*(?:lambda\b|(?:operator\.)?(?:item|attr)getter\b|len\b|str\.\w+|abs\b|int\b|float\b|\w+\.get\b)'
                            r'|\bfor\s+key\b|\.keys\s*\(\s*\)|\.get\(\s*key\b|\bkey\s*,\s*(?:val(?:ue)?|v)\b')
NO_PROMOTE_FILES = re.compile(r'(?i)\.(?:txt|log|csv|tsv|out|har|t|hbs|handlebars|mustache|html?|erb|jinja2?|j2|tmpl|tpl|liquid|twig|po|pot)$')


def _pem_body_len(body: str, raw_line: str) -> int:
    """v1.10: base64 length of a PEM body. A one-line literal `"-----BEGIN X-----\\nMODIFIED\\n-----END X-----"` is measured
    on the source line, since the block parser can run such a body on into the next block."""
    m = re.search(r'-----BEGIN [A-Z0-9 ]+-----(.*?)-----END ', raw_line)
    if m:
        return len(re.sub(r"[^A-Za-z0-9+/]", "", m.group(1).replace("\\n", "")))
    return len(re.sub(r"[^A-Za-z0-9+/]", "", body))


def _unparsed(res: List[dict]) -> bool:
    """v1.10: every result of a PEM block is the 'could not parse' fallback (no real key or certificate)."""
    return bool(res) and all(r.get("size") is None and "could not parse" in r.get("desc", "") for r in res)


# v1.10: a mention inside PEM armour text or a regex literal (`/-----BEGIN (?:RSA )?PRIVATE KEY-----/`,
# `re.compile(r"...RSA...")`) names a pattern, not a use
REGEX_CALL = re.compile(r'\b(?:re\.(?:compile|sub|subn|match|search|fullmatch|findall|finditer|split)|regexp\.(?:MustCompile|Compile)'
                        r'|Pattern\.compile|new\s+RegExp|Regexp\.new|Regex(?:::new)?|preg_\w+)\s*\(')
SLASH_REGEX = re.compile(r'(?:^|[=(,:!~]|\bwhen|\breturn)\s*(/(?![/*\s])(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n])+/[a-z]*)')


def _in_pattern_text(line: str, pos: int, rel: str) -> bool:
    b = line.find("-----BEGIN")
    if 0 <= b <= pos and "-----" in line[pos:]:
        return True
    if REGEX_CALL.search(line[:pos]) and any(sp.start() <= pos < sp.end() for sp in STRING_LIT.finditer(line)):
        return True
    if rel.endswith((".rb", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".pl", ".pm")):
        return any(mm.start(1) <= pos < mm.end(1) for mm in SLASH_REGEX.finditer(line))
    return False


# v1.10: a file that spells RSA/DSA/ECC out as something else ("Regional Sales Area (RSA)", "Digital Services Act
# (DSA)", "error-correcting code (ECC)") uses the letters as an acronym: its mentions are not promoted
ACRONYM_DEF = {
    "RSA": re.compile(r'\b(?!Rivest)R[a-z]+[\s-]+S[a-z]+[\s-]+A[a-z]+\s*\(\s*RSAs?\s*\)|\bRSA\s*\(\s*(?!Rivest)R[a-z]+[\s-]+S[a-z]+[\s-]+A[a-z]+\s*\)'),
    "DSA": re.compile(r'\b(?!Digital[\s-]+Signature)D[a-z]+[\s-]+S[a-z]+[\s-]+A[a-z]+\s*\(\s*DSA\s*\)'),
    "ECC": re.compile(r'(?i)\b(?!elliptic)e[a-z]+[\s-]+c[a-z]+[\s-]+c[a-z]+\s*\(\s*ECC\s*\)'),
}
# v1.10: display/name helpers (`fn name()`, `algorithm_name`, `KeyTypeToString`, `__str__`) map a key type to a label
DISPLAY_FN = re.compile(r'^(?:name|\w+_name|\w+Name|[Dd]isplay\w*|label|[Dd]escribe\w*|title|\w+ToString|__repr__)$')
DISPLAY_ARM = re.compile(r'(?:=>|->|:|return)\s*(?:format!\(\s*)?(?:"[^"]*"|\'[^\']*\')\s*(?:\.(?:to_string|to_owned|into|into_owned)\(\)|\))?\s*[,;]?\s*$')
RUST_ATTR = re.compile(r'^\s*#!?\[')


def enclosing_functions(lines: List[str], rel: str) -> List[Optional[str]]:
    """v1.10: name of the nearest preceding function definition for each line (Rust, Go, Python, TS/JS, Java-ish)."""
    if not rel.endswith((".rs", ".go", ".py", ".pyi", ".ts", ".tsx", ".js", ".mjs", ".java", ".kt", ".cs", ".swift")):
        return [None] * len(lines)
    rx = re.compile(r'^\s*(?:(?:pub(?:\([\w:]+\))?|public|private|protected|internal|static|override|async|unsafe|export|final|open)\s+)*'
                    r'(?:fn|func|def|function|fun)\s*(?:\([^)]*\)\s*)?(\w+)'
                    r'|^\s*(?:(?:public|private|protected|internal|static|override|final)\s+)+[\w<>\[\],.? ]+\s+(\w+)\s*\(')
    out, cur = [], None
    for l in lines:
        m = rx.match(l)
        if m:
            cur = m.group(1) or m.group(2)
        out.append(cur)
    return out


def signature_param_lines(lines: List[str], rel: str) -> Set[int]:
    """v1.10: Rust/Go function signatures spread over several lines: the `fn name(` line and each parameter line up to
    the closing `)` hold types only."""
    if not rel.endswith((".rs", ".go")):
        return set()
    out: Set[int] = set()
    depth = 0
    alg_start = -1   # an algorithm-named `fn` line, kept unless the signature turns out to be a bodiless declaration
    for i, l in enumerate(lines):
        code = STRING_LIT.sub('""', l)
        if depth > 0:
            out.add(i)
            depth += code.count("(") - code.count(")")
            if depth <= 0:
                depth = 0
                if alg_start >= 0 and code.rstrip().endswith(";"):   # trait method declaration: `) -> Result<..>;`
                    out.add(alg_start)
                alg_start = -1
        elif SIG_NAME.match(l) and code.rstrip().endswith("("):
            if not ALG_IN_SIG_NAME.search(SIG_NAME.match(l).group(1)):   # `fn generate_rsa_jwk(` stays a claim, as in v1.8
                out.add(i)
            else:
                alg_start = i
            depth = code.count("(") - code.count(")")
    return out


def _promotable(line: str, m) -> bool:
    """A generic RSA/EC mention becomes a claim only outside message text and prose strings."""
    if ERR_CALL.search(line) or MSG_LINE.search(line) or ERROR_HANDLING.search(line):
        return False
    if any(t.start() <= m.start() < t.end() for t in NON_CLAIM_TOKEN.finditer(line)):
        return False
    for sp in STRING_LIT.finditer(line):
        if sp.start() <= m.start() < sp.end() and sp.group(0).count(" ") >= 2:
            return False   # token inside a sentence-like string literal
    return True


IMPORT_ALIAS = re.compile(r'\b([A-Za-z_]\w*)\s+as\s+([A-Za-z_]\w*)')
GO_IMPORT_ALIAS = re.compile(r'^\s*(?:import\s+)?([A-Za-z_]\w*)\s+"(?:crypto|golang\.org/x/crypto)/(rsa|ecdsa|ed25519|ecdh|elliptic|dsa|x509|curve25519)"')   # v1.5


EXPECT_CALL = re.compile(r'\.expect\s*\(')   # v1.8: Rust `.expect("message")`


def _in_error_message(line: str, pos: int) -> bool:
    if not (ERR_CALL.search(line) or EXPECT_CALL.search(line)):
        return False
    return any(sp.start() < pos < sp.end() for sp in STRING_LIT.finditer(line))


def import_aliases(lines: List[str], nonclaim: Set[int]) -> Dict[str, str]:
    """alias -> original for `import X as y` / `from m import X as y` / `import { X as y }` (v1.2)."""
    out: Dict[str, str] = {}
    for i in nonclaim:
        l = lines[i]
        if " as " in l and ("import" in l or i - 1 in nonclaim):
            for orig, alias in IMPORT_ALIAS.findall(l):
                if alias != orig and orig not in ("import", "from"):
                    out[alias] = orig
    return out


CLAIMLESS_EXEMPT = {"RSA-PEM", "ECC-PEM", "PK-PEM", "PK-PGP"}   # key material is a finding even inside a comment
FILE_SCOPE_RULES = {   # v1.9: never matched directly; emitted by the file-scope check in scan_text
    fam: Rule(f"{fam}-FILE-SCOPE", f"{fam} operation in a file named for the algorithm", re.compile(r"(?!)"),
              fam, UNKNOWN, OWNER_CODE, Confidence.MEDIUM) for fam in (RSA, ECC, DSA)}


def non_claim_lines(lines: List[str], rel: str) -> Set[int]:
    """0-based indexes of comment, docstring/javadoc and import lines. A rule hit there is reported at LOW
    confidence: it is a mention, not a usage claim, and never drives a verdict (bug 6)."""
    out: Set[int] = set()
    hashc, slash, py, go = bool(HASH_COMMENT.search(rel)), bool(SLASH_COMMENT.search(rel)), rel.endswith((".py", ".pyi")), rel.endswith(".go")
    dash = bool(DASH_COMMENT.search(rel))
    ocaml, ml_depth = bool(OCAML_FILE.search(rel)), 0   # v1.9
    in_block, in_doc, in_go_import, in_paren_import, in_dash_block = False, None, False, False, False
    in_brace_import, depth = False, 0
    for i, l in enumerate(lines):
        st = l.strip()
        if ocaml:                                  # v1.9: `(* ... *)` comments nest and span lines
            started_in = ml_depth > 0
            code = STRING_LIT.sub('""', l)
            ml_depth = max(0, ml_depth + code.count("(*") - code.count("*)"))
            if started_in or st.startswith("(*"):
                out.add(i)
                continue
            if re.match(r'(?:open|include)!?\s+[A-Z][\w.]*\s*$', st):   # `open Hacl.Ed25519`: an import
                out.add(i)
                continue
        if py:
            if in_doc:
                out.add(i)
                if in_doc in st:
                    in_doc = None
                continue
            m = re.match(r'^[rRbBuUfF]{0,2}("""|\'\'\')', st)
            if m:
                out.add(i)
                if st.count(m.group(1)) < 2:
                    in_doc = m.group(1)
                continue
            if not st.startswith("#"):   # v1.6: `__doc__ = """...` opened mid-line must still toggle the string state
                for q in ('"""', "'''"):
                    if st.count(q) % 2 == 1:
                        in_doc = q
                        break
        if slash:
            if in_block:
                out.add(i)
                if "*/" in st:
                    in_block = False
                continue
            if st.startswith("/*"):
                out.add(i)
                if "*/" not in st[2:]:
                    in_block = True
                continue
            if st.startswith("//") or st.startswith("* ") or st == "*":
                out.add(i)
                continue
        if dash:                                   # v1.6: Lua/SQL/Haskell `--` comments and `--[[ ... ]]` blocks
            if in_dash_block:
                out.add(i)
                if "]]" in st:
                    in_dash_block = False
                continue
            if st.startswith("--"):
                out.add(i)
                if re.match(r'--\[=*\[', st) and "]]" not in st[4:]:
                    in_dash_block = True
                continue
        if hashc and st.startswith("#") and not st.startswith(("#!", "#include")):
            out.add(i)
            continue
        if go:
            if re.match(r'import\s*\($', st):
                in_go_import = True
                out.add(i)
                continue
            if in_go_import:
                out.add(i)
                if st.startswith(")"):
                    in_go_import = False
                continue
        if in_paren_import:                    # continuation lines of `from x import (\n a,\n b\n)` / `import (`
            out.add(i)
            if ")" in st:
                in_paren_import = False
            continue
        if in_brace_import:                    # v1.8: Rust `use a::{\n b::{c, d},\n};` / JS `import {\n a,\n} from "x";`
            out.add(i)
            depth += st.count("{") - st.count("}")
            if depth <= 0:
                in_brace_import = False
            continue
        if (re.match(r'(?:pub(?:\([\w:]+\))?\s+)?use\s+[\w:]+::\{', st) and not st.endswith(";")) or \
                (re.match(r'(?:import|export)\s+(?:type\s+)?\{', st) and "}" not in st):
            out.add(i)
            in_brace_import, depth = True, st.count("{") - st.count("}")
            continue
        if IMPORT_LINE.match(l):
            out.add(i)
            if st.endswith("(") or (("(" in st) and (")" not in st) and re.match(r'(?:from\s+\S+\s+)?import\b', st)):
                in_paren_import = True
    return out
def trailing_comment_start(line: str, rel: str) -> int:
    """v1.6: index where a trailing comment starts on a code line (-1 if none). Quote-aware, so `"a # b"` is not one."""
    marks = []
    if HASH_COMMENT.search(rel):
        marks.append("#")
    if SLASH_COMMENT.search(rel):
        marks.append("//")
    if DASH_COMMENT.search(rel):
        marks.append("--")
    if OCAML_FILE.search(rel):   # v1.9
        marks.append("(*")
    if not marks:
        return -1
    q = None
    i = 0
    while i < len(line):
        c = line[i]
        if q:
            if c == "\\":
                i += 2
                continue
            if c == q:
                q = None
        elif c in "\"'`":
            q = c
        else:
            for mk in marks:
                if line.startswith(mk, i) and (i == 0 or line[i - 1] in " \t;,)}]"):
                    return i
        i += 1
    return -1


def _der_whole_file(head: bytes, size: int) -> bool:
    """v1.9: the file is exactly one DER SEQUENCE (a raw key or certificate with no PEM armour)."""
    if len(head) < 2 or head[0] != 0x30:
        return False
    b1 = head[1]
    if b1 < 0x80:
        return 2 + b1 == size
    n = b1 & 0x7F
    if not 1 <= n <= 3 or len(head) < 2 + n:
        return False
    return 2 + n + int.from_bytes(head[2:2 + n], "big") == size


LOCALHOST_URL = re.compile(r'://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|example\.(?:com|org)|\[::1\])', re.I)


class Coverage:
    def __init__(self) -> None:
        self.files_seen = 0
        self.text_scanned = 0
        self.binary_scanned = 0
        self.archive_members_scanned = 0
        self.key_material_files = 0
        self.manifests = 0
        self.skipped_too_large: List[str] = []
        self.skipped_unreadable: List[str] = []
        self.excluded_dirs: Set[str] = set()
        self.unparsed_keystores: List[str] = []
        self.ext_counts: collections.Counter = collections.Counter()
        self.notes: List[str] = []

    def to_dict(self) -> dict:
        return {
            "files_seen": self.files_seen, "text_files_scanned": self.text_scanned,
            "binary_files_scanned": self.binary_scanned, "archive_members_scanned": self.archive_members_scanned,
            "key_material_files": self.key_material_files, "dependency_manifests": self.manifests,
            "skipped_too_large": self.skipped_too_large[:200], "skipped_too_large_count": len(self.skipped_too_large),
            "skipped_unreadable": self.skipped_unreadable[:200], "skipped_unreadable_count": len(self.skipped_unreadable),
            "excluded_dirs": sorted(self.excluded_dirs), "unparsed_keystores": self.unparsed_keystores,
            "top_extensions": self.ext_counts.most_common(25), "notes": self.notes,
        }


def file_context(rel: str) -> str:
    if CONTEXT_THIRD_PARTY.search(rel):
        return "third-party"
    if CONTEXT_TEST.search(rel):
        return "test"
    if CONTEXT_DOCS.search(rel):
        return "docs"
    return "production"


def _snippet(line: str, start: int, end: int) -> str:
    lo, hi = max(0, start - 70), min(len(line), end + 70)
    s = line[lo:hi].strip()
    s = BASE64_RUN.sub("<redacted>", s)
    return (("…" if lo > 0 else "") + s + ("…" if hi < len(line) else ""))[:220]


def extract_key_size(lines: List[str], idx: int) -> Optional[int]:
    """Nearest-line-first: the current line, then following lines (sizes usually
    come after the algorithm: `algorithm: RSA` / `size: 2048`), then preceding."""
    order = [idx] + [i for i in (idx + 1, idx + 2, idx + 3, idx - 1, idx - 2) if 0 <= i < len(lines)]
    bare = KEY_SIZE_PATTERNS[-1]
    for n, li in enumerate(order):
        pats = KEY_SIZE_PATTERNS if n == 0 else KEY_SIZE_PATTERNS[:-1]
        clean = NON_KEY_SIZE_TOKENS.sub(" ", lines[li][:2000])
        for pat in pats:
            sizes = [int(g) for m in pat.finditer(clean)
                     for g in [next((x for x in m.groups() if x), None)] if g and int(g) in PLAUSIBLE_KEY_SIZES]
            if sizes:
                # Explicit patterns: nearest match wins. The bare-number fallback sees every number on the line
                # (digest lengths 256/384/512 included), so it takes the largest: e.g. `RS512(..., 512, 2048)` -> 2048.
                return max(sizes) if pat is bare else sizes[0]
    return None


class Scanner:
    def __init__(self, groups: Set[str], max_text_mb: float = 10, max_binary_mb: float = 256,
                 excludes: Optional[List[str]] = None, follow_archives: bool = True):
        self.rules: List[Rule] = [r for r in ALL_RULES if not r.optional_group or r.optional_group in groups]
        self.specific = [r for r in self.rules if not r.generic]
        self.generic = [r for r in self.rules if r.generic]
        self.max_text = int(max_text_mb * 1024 * 1024)
        self.max_binary = int(max_binary_mb * 1024 * 1024)
        self.excludes = [re.compile(x) for x in (excludes or [])]
        self.follow_archives = follow_archives
        self.pem_hashes: Set[str] = set()

    # ------------------------------------------------------------ public
    def scan_tree(self, root: str) -> (List[Finding], Coverage):
        cov = Coverage()
        findings: List[Finding] = []
        tls_urls: collections.Counter = collections.Counter()
        root = os.path.abspath(root)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            keep = []
            for d in dirnames:
                rel_d = os.path.relpath(os.path.join(dirpath, d), root)
                if d in SKIP_DIRS or any(x.search(rel_d) for x in self.excludes):
                    cov.excluded_dirs.add(rel_d)
                else:
                    keep.append(d)
            dirnames[:] = keep
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, root)
                if any(x.search(rel) for x in self.excludes):
                    continue
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                cov.files_seen += 1
                cov.ext_counts[os.path.splitext(fn)[1].lower() or fn] += 1
                try:
                    findings.extend(self.scan_file(full, rel, cov, tls_urls))
                except (OSError, MemoryError) as e:
                    cov.skipped_unreadable.append(f"{rel}: {e}")
        if tls_urls:
            total = sum(tls_urls.values())
            top = ", ".join(f"{k} ({v})" for k, v in tls_urls.most_common(8))
            findings.append(Finding(
                rule_id="TLS-IMPLICIT", title=f"Relies on platform TLS for {total} outbound TLS endpoint references",
                layer="source", algorithm=TLS, usage=KEY_EXCHANGE, owner=OWNER_RUNTIME, confidence=Confidence.MEDIUM,
                location="(repository-wide)", detail=f"Top files: {top}. Every one of these connections uses RSA/ECDHE "
                "unless the runtime/OpenSSL and the remote server both negotiate X25519MLKEM768. Fix is usually a "
                "runtime/library upgrade, not a code change; verify with --endpoints.",
                context="production").finalize())
        return findings, cov

    def scan_file(self, full: str, rel: str, cov: Coverage, tls_urls: collections.Counter) -> List[Finding]:
        size = os.path.getsize(full)
        ctx = file_context(rel)
        with open(full, "rb") as fh:
            head = fh.read(8192)
        is_binary = b"\x00" in head
        out: List[Finding] = []

        if KEY_MATERIAL_EXTENSIONS.search(rel):
            cov.key_material_files += 1
            if is_binary or rel.lower().endswith((".p12", ".pfx", ".jks", ".jceks", ".keystore", ".truststore", ".bks", "cacerts")):
                res = (artifacts.analyze_keystore(full)
                       if rel.lower().endswith((".p12", ".pfx", ".jks", ".jceks", ".keystore", ".truststore", ".bks", "cacerts"))
                       else artifacts.analyze_der_file(full))
                if res and "inspect manually" in res[0].get("desc", ""):
                    cov.unparsed_keystores.append(rel)
                if not res:
                    res = [dict(family=PK_GENERIC, size=None, usage=UNKNOWN, private=False,
                                desc="binary key/cert file that could not be parsed: inspect manually")]
                    cov.unparsed_keystores.append(rel)
                out.extend(artifacts.findings_from_results(res, rel, None, "artifact", ctx))
                if is_binary and res and "PUBLIC-KEY" not in {r["family"] for r in res}:
                    return out  # parsed precisely; byte signatures would only duplicate it

        if not KEY_MATERIAL_EXTENSIONS.search(rel) and size <= 16384 and _der_whole_file(head, size):   # v1.9
            res = artifacts.analyze_der_file(full)
            if res:
                cov.key_material_files += 1
                for r in res:
                    r["desc"] = f"{r['desc']} [raw DER file]"
                out.extend(artifacts.findings_from_results(res, rel, None, "artifact", ctx))
                return out

        if is_binary:
            if size > self.max_binary:
                cov.skipped_too_large.append(rel)
                return out
            cov.binary_scanned += 1
            with open(full, "rb") as fh:
                data = fh.read()
            out.extend(self.scan_binary_bytes(data, rel, ctx))
            if self.follow_archives and (ARCHIVE_EXTENSIONS.search(rel) or TAR_EXTENSIONS.search(rel)):
                out.extend(self.scan_archive(data, rel, ctx, cov, depth=0))
            return out

        if size > self.max_text:
            cov.skipped_too_large.append(rel)
            return out
        with open(full, "rb") as fh:
            raw = fh.read()
        text = raw.decode("utf-8", "replace")
        cov.text_scanned += 1
        if MANIFEST_FILES.search("/" + rel):
            cov.manifests += 1
            out.extend(self.scan_dependencies(text, rel, ctx))
        out.extend(self.scan_text(text, rel, ctx))
        if ctx not in ("docs", "test") and CODE_EXT.search(rel):
            lines_ = text.split("\n")
            nc = non_claim_lines(lines_, rel)
            for i, line in enumerate(lines_):
                if i in nc or "://" not in line:
                    continue
                for m in TLS_URL_IN_CODE.finditer(line):
                    if not LOCALHOST_URL.search(m.group(0)) and not DOC_URL.search(m.group(0)):
                        tls_urls[rel] += 1
        return out

    # ------------------------------------------------------------ text
    def scan_text(self, text: str, rel: str, ctx: str, layer: str = "source") -> List[Finding]:
        out: List[Finding] = []
        pem_lines: Set[int] = set()
        lines = text.split("\n")
        nonclaim = non_claim_lines(lines, rel)
        if "-----BEGIN" in text:
            blocks = [(label, body, line, artifacts.analyze_pem(label, body)) for label, body, line in artifacts.pem_blocks(text)]
            # v1.10: only certificates that parse make a trust bundle (docstring examples `MIIF...` do not)
            certs = [b for b in blocks if b[0] in ("CERTIFICATE", "TRUSTED CERTIFICATE") and b[3] and not _unparsed(b[3])]
            bundle = len(certs) >= TRUST_BUNDLE_MIN
            bundle_stats: collections.Counter = collections.Counter()
            for label, body, line, res in blocks:
                self.pem_hashes.add(artifacts.block_hash(label, body))
                if not res:
                    continue
                pem_lines.add(line)
                if bundle and label in ("CERTIFICATE", "TRUSTED CERTIFICATE") and not _unparsed(res):
                    for r in res:
                        bundle_stats[f"{r['family']}-{r['size'] or '?'}"] += 1
                    continue
                fs = artifacts.findings_from_results(res, rel, line, "artifact", ctx)
                if _unparsed(res) and (line - 1) in nonclaim:   # v1.10: `:param private_key: e.g. -----BEGIN RSA ...`
                    for f in fs:
                        f.confidence = Confidence.LOW
                        f.detail = (f.detail + " | " if f.detail else "") + (
                            "PEM armour quoted in a comment or docstring with no parsable key: an example, not key material.")
                elif (_unparsed(res) and _pem_body_len(body, lines[line - 1] if 0 < line <= len(lines) else "") < PEM_PLACEHOLDER_MAX
                      and not PEM_INTERPOLATION.search("\n".join(lines[max(0, line - 1):line + 1]))):
                    # v1.10: `-----BEGIN CERTIFICATE-----\nTEST_CERT_V1\n-----END...` (thingsboard test) is a
                    # placeholder: too short to hold any key (raw Ed25519 is 44 base64 chars)
                    for f in fs:
                        f.confidence = Confidence.LOW
                        f.detail = (f.detail + " | " if f.detail else "") + (
                            "PEM armour around a placeholder body too short to be a key or certificate.")
                out.extend(fs)
            if bundle:
                out.append(self._trust_bundle(rel, ctx, bundle_stats))
        if "LS0t" in text or "tLS0" in text or "X509Certificate" in text or '"x5c"' in text or "0x30" in text or "MII" in text or "MF" in text or "MH" in text:   # v1.11: + base64 DER strings
            for label, body, line, how in artifacts.embedded_blocks(text):
                self.pem_hashes.add(artifacts.block_hash(label, body))
                res = artifacts.analyze_pem(label, body)
                for r in res:
                    r["desc"] = f"{r['desc']} [{how}]"
                pem_lines.add(line)
                out.extend(artifacts.findings_from_results(res, rel, line, "artifact", ctx))
        for m in artifacts.SSH_KEY_RE.finditer(text):
            try:
                import base64
                fam, bits, desc = artifacts.parse_ssh_blob(base64.b64decode(m.group(2)))
            except Exception:
                continue
            line = text.count("\n", 0, m.start()) + 1
            pem_lines.add(line)
            out.append(Finding(rule_id=f"ARTIFACT-SSH-{fam}", title=f"SSH public key: {desc}", layer="artifact",
                               algorithm=fam, usage="signature/authentication", owner="KEY/CERT MATERIAL",
                               confidence=Confidence.HIGH, location=rel, line=line, key_size=bits,
                               detail=desc, context=ctx).finalize())

        tblock = type_block_lines(lines, rel)   # v1.8
        sigp = signature_param_lines(lines, rel)                     # v1.10
        fnames = enclosing_functions(lines, rel)                     # v1.10
        acronyms = {fam for fam, rx in ACRONYM_DEF.items() if fam in text and rx.search(text)}   # v1.10
        aliases = import_aliases(lines, nonclaim)
        if rel.endswith(".go"):   # v1.5: Go `asym "crypto/rsa"` -> asym.GenerateKey reads as rsa.GenerateKey
            for l in lines:
                mg = GO_IMPORT_ALIAS.match(l)
                if mg and mg.group(1) not in ("_", mg.group(2)):
                    aliases[mg.group(1)] = mg.group(2)
        alias_rx = re.compile(r'\b(' + "|".join(map(re.escape, sorted(aliases, key=len, reverse=True))) + r')\b') if aliases else None
        seen = set()
        base = rel.rsplit("/", 1)[-1]
        hybrid_file = bool(HYBRID_PQ_NAME.search(base) and HYBRID_CLASSICAL_NAME.search(base))   # v1.8
        file_fam = None if hybrid_file else file_algorithm(rel)                                    # v1.9
        for i, line in enumerate(lines):
            if not line or len(line) > 20000 and "RSA" not in line and "rsa" not in line:
                continue
            matched_specific = False
            n_before = len(out)
            hybrid = bool(PQC_LINE.search(line))  # e.g. "X25519MLKEM768:X25519" is PQ-enabled, not classical-only
            joined = CONCAT.sub("", line) if ("+" in line and ('"' in line or "'" in line)) else line
            if alias_rx is not None and i not in nonclaim and alias_rx.search(joined):
                joined = alias_rx.sub(lambda mm: aliases[mm.group(1)], joined)   # _new_key(_CURVE()) -> generate_private_key(SECP521R1())
            for rule in self.specific:
                if rule.files is not None and not rule.files.search(rel):
                    continue
                m_line = rule.pattern.search(line)
                m = m_line or (rule.pattern.search(joined) if joined is not line else None)
                if not m:
                    continue
                if not declaration_only(line, rel, m.start(), i in tblock) and rule.id != "PK-UNRESOLVED":   # v1.8: a type-only hit leaves the line's
                    matched_specific = True                                    # name mentions free to promote
                    # v1.10: an unresolved-family claim does not stop the line's family mention from resolving it
                    # (`((RSACryptoServiceProvider)_privateKey).SignData(...)` stays RSA)
                if hybrid and rule.algorithm == ECC:
                    continue
                if hybrid and rule.algorithm == TLS and not CLASSICAL_GROUP.search(line):
                    continue   # PQ-only TLS configuration: nothing to change here (D06)
                if rule.id in PEM_RULE_IDS and (i + 1) in pem_lines:
                    continue
                if rule.id in ("RSA-SSH", "ECC-SSH", "DSA-SIGN") and (i + 1) in pem_lines and "ssh-" in m.group(0):
                    continue
                key = (rule.id, i)
                if key in seen:
                    continue
                seen.add(key)
                f = self._mk(rule, rel, i, lines, m, ctx, layer)
                tc = trailing_comment_start(line, rel) if m is m_line else -1
                exempt = rule.id in CLAIMLESS_EXEMPT and not (rule.id == "PK-PGP" and not m.group(0).startswith("-----"))   # v1.9
                if (i in nonclaim or 0 <= tc <= m.start()) and not exempt:
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + "In a comment, docstring or import line: a mention, not a usage claim."
                elif rule.id not in CLAIMLESS_EXEMPT and m is m_line and _in_error_message(line, m.start()):
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + "Inside an error/log message string: a mention, not a usage claim."
                elif rule.id not in CLAIMLESS_EXEMPT and declaration_only(line, rel, m.start(), i in tblock):
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + "Type-only declaration (annotation, field, signature or type): names a key type, no use."
                elif rule.id not in CLAIMLESS_EXEMPT and (i in sigp or RUST_ATTR.match(line)):   # v1.10
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + "Function signature / parameter list or attribute line: names a key type, no use."
                elif rule.id not in CLAIMLESS_EXEMPT and fnames[i] and DISPLAY_FN.match(fnames[i]) and DISPLAY_ARM.search(line):   # v1.10
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + f"Display label inside `{fnames[i]}`: names the algorithm, no use."
                elif rule.id in ("RSA-TLS", "ECC-TLS", "RSA-TLS-STATIC") and SUITE_NAME_TABLE.search(line):
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + "Cipher-suite id/name table entry: display data, not configuration."
                elif rule.id in ("RSA-TLS", "ECC-TLS", "RSA-TLS-STATIC") and m is m_line and any(
                        sp.start() <= m.start() < sp.end() and EXAMPLE_TEXT.search(sp.group(0)) for sp in STRING_LIT.finditer(line)):
                    f.confidence = Confidence.LOW   # v1.9
                    f.detail = (f.detail + " | " if f.detail else "") + "Cipher-suite name quoted as an example in documentation text."
                elif rule.id == "PK-PGP" and m is m_line and not m.group(0).startswith("-----") and any(
                        sp.start() <= m.start() < sp.end() for sp in STRING_LIT.finditer(line)):
                    f.confidence = Confidence.LOW   # v1.9: `"/tmp/python-gnupg"`, user-agent strings
                    f.detail = (f.detail + " | " if f.detail else "") + "OpenPGP library name inside a string: a mention, not a usage claim."
                elif rule.id == "ECC-TLS" and (CURVE_PLUMBING.search(line) or (
                        "CurvePreferences" in line and line.rstrip().endswith("{") and _next_entries_pq(lines, i))):   # v1.11
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + "Curve-preference plumbing (reset, emptiness check, logging) or a PQ-only KEM list."
                elif rule.id in PEM_RULE_IDS and PEM_MARKER_ONLY.search(line):   # v1.11
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + "PEM marker text on its own (a delimiter string), no key material."
                elif hybrid_file and rule.algorithm in (RSA, ECC, DH, DSA, PK_GENERIC):
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + "Classical half of a PQ hybrid implementation (file named for the hybrid): no migration needed here."
                out.append(f)
            if not matched_specific and line.count("\ufffd") < 4:  # skip generic hits inside binary-ish blobs
                for rule in self.generic:
                    m = rule.pattern.search(line)
                    if m:
                        promo = PROMOTED.get(rule.id)
                        tc = trailing_comment_start(line, rel)
                        if (promo is not None and i not in nonclaim and not NO_PROMOTE_FILES.search(rel)
                                and not (0 <= tc <= m.start())
                                and not hybrid and not hybrid_file and not declaration_only(line, rel, m.start(), i in tblock)   # v1.8
                                and _promotable(line, m)
                                and i not in sigp and not RUST_ATTR.match(line)                          # v1.10
                                and not _in_pattern_text(line, m.start(), rel)
                                and not (promo.algorithm == RSA and "RSA" in acronyms) and not (promo.algorithm == ECC and "ECC" in acronyms)
                                and not (fnames[i] and DISPLAY_FN.match(fnames[i]) and DISPLAY_ARM.search(line))
                                and (MENTION_CONTEXT.search(NON_CRYPTO_KEY.sub(" ", line[:m.start()] + " " + line[m.end():]))
                                     or file_fam == promo.algorithm)):   # v1.9: the file is named for this algorithm
                            f = self._mk(promo, rel, i, lines, m, ctx, layer)
                            f.detail = (f.detail + " | " if f.detail else "") + (
                                "Promoted from a mention: the line names the algorithm in code with crypto context. "
                                "Confirm the usage.")
                            out.append(f)
                        else:
                            out.append(self._mk(rule, rel, i, lines, m, ctx, layer))
            # v1.9: an operation in a file named for one algorithm is that algorithm, when nothing else claimed the line
            if (file_fam and i not in nonclaim and not hybrid and line.count("\ufffd") < 4
                    and i not in sigp and not RUST_ATTR.match(line)            # v1.10
                    and not any(f.confidence != Confidence.LOW for f in out[n_before:])):
                mo = op_claim(line, rel)
                tc = trailing_comment_start(line, rel)
                if (mo and not (0 <= tc <= mo.start()) and not declaration_only(line, rel, mo.start(), i in tblock)
                        and not _in_error_message(line, mo.start()) and not ERR_CALL.search(line)):
                    out.append(self._mk(FILE_SCOPE_RULES[file_fam], rel, i, lines, mo, ctx, layer))
        # v1.11: an algorithm-named definition line (`def rsa_sign(...)`, `func VerifyRSASignatureResponse(...)`,
        # `class Signer(...)`) is not a site of its own when the body right below it is claimed: the body is the use.
        claimed = {f.line for f in out if f.layer == "source" and f.confidence != Confidence.LOW and f.line}
        for f in (out if DEF_LINE_DEMOTION else []):   # v1.11: disabled, conflicts with locked round 1-8 TP labels
            if f.layer != "source" or f.confidence == Confidence.LOW or not f.line or f.line > len(lines):
                continue
            dl = lines[f.line - 1]
            if not (SIG_NAME.match(dl) or DEF_CLASS.match(dl)):
                continue
            body = []
            for j in range(f.line, min(len(lines), f.line + 12)):   # 0-based index of the lines after the definition
                if SIG_NAME.match(lines[j]) or DEF_CLASS.match(lines[j]):
                    break
                body.append(j + 1)
            if any(b in claimed for b in body):
                f.confidence = Confidence.LOW
                f.detail = (f.detail + " | " if f.detail else "") + (
                    "Definition line of a function/class whose body is claimed: the body is the site.")
        if DOC_PROSE_FILE.search(rel):   # v1.11: prose/docs files describe crypto; only key material in them is a claim
            for f in out:
                if f.layer == "source" and f.confidence != Confidence.LOW:
                    f.confidence = Confidence.LOW
                    f.detail = (f.detail + " | " if f.detail else "") + (
                        "In a documentation file (prose, examples): a mention, not configuration or usage.")
        return out

    @staticmethod
    def _trust_bundle(rel: str, ctx: str, stats: collections.Counter) -> Finding:
        rsa_sizes = [int(k.split("-")[1]) for k in stats if k.startswith("RSA-") and k.split("-")[1].isdigit()]
        weakest = min(rsa_sizes) if rsa_sizes else None
        fam = RSA if rsa_sizes else (ECC if any(k.startswith("ECC") for k in stats) else PK_GENERIC)
        breakdown = ", ".join(f"{k}: {v}" for k, v in stats.most_common())
        return Finding(
            rule_id="ARTIFACT-TRUST-BUNDLE", title=f"CA trust bundle with {sum(stats.values())} certificates",
            layer="artifact", algorithm=fam, usage=CERTIFICATE, owner=OWNER_DEP, confidence=Confidence.MEDIUM,
            location=rel, key_size=weakest, context=ctx,
            detail=f"{breakdown}. Vendored trust store: anything signed by an RSA-2048 root here can be forged. "
                   "Stop vendoring it (use the OS store / certifi) and prune RSA-2048 roots when PQ roots are "
                   "available.").finalize()

    def _mk(self, rule: Rule, rel: str, i: int, lines: List[str], m, ctx: str, layer: str) -> Finding:
        size = extract_key_size(lines, i) if rule.algorithm == RSA else None
        return Finding(rule_id=rule.id, title=rule.title, layer=layer, algorithm=rule.algorithm, usage=rule.usage,
                       owner=rule.owner, confidence=rule.confidence, location=rel, line=i + 1, key_size=size,
                       snippet=_snippet(lines[i], m.start(), m.end()), context=ctx).finalize()

    # ------------------------------------------------------------ dependencies
    def scan_dependencies(self, text: str, rel: str, ctx: str) -> List[Finding]:
        out = []
        lines = text.split("\n")
        for rx, fam, desc in DEPENDENCY_PATTERNS:
            for i, line in enumerate(lines):
                m = rx.search(line)
                if m:
                    out.append(Finding(
                        rule_id="DEP-PQC" if fam == PQC else "DEP-CRYPTO-LIB",
                        title=f"Dependency: {desc} ({m.group(0).strip()})", layer="dependency", algorithm=fam,
                        usage=DEPENDENCY, owner=OWNER_DEP,
                        confidence=Confidence.MEDIUM if fam == PQC else Confidence.LOW,
                        location=rel, line=i + 1, snippet=_snippet(line, m.start(), m.end()), context=ctx,
                        detail="Library present; confirm which algorithms it is used with (see source findings). "
                               "Check whether the pinned version supports ML-KEM/ML-DSA and upgrade.").finalize())
                    break  # one finding per library family per manifest
        return out

    # ------------------------------------------------------------ binaries
    def scan_binary_bytes(self, data: bytes, rel: str, ctx: str) -> List[Finding]:
        hits: Dict[str, List[str]] = collections.defaultdict(list)
        for sig, fam, desc in BINARY_SIGNATURES:
            if data.find(sig) != -1:
                hits[fam].append(desc)
        out = []
        for fam, descs in hits.items():
            embedded = any(("DER" in d or "Embedded" in d) for d in descs)
            out.append(Finding(
                rule_id=f"BIN-{fam}", title=f"Binary references {fam} crypto", layer="binary", algorithm=fam,
                usage=UNKNOWN, owner=OWNER_VENDOR,
                confidence=Confidence.MEDIUM if embedded else Confidence.LOW, location=rel,
                detail="; ".join(sorted(set(descs))) + " | Binary/vendor component: confirm with the vendor or "
                       "rebuild from source; you cannot patch this in your own code.", context=ctx).finalize())
        return out

    def scan_archive(self, data: bytes, rel: str, ctx: str, cov: Coverage, depth: int) -> List[Finding]:
        out: List[Finding] = []
        if depth > 2:
            return out
        members = []
        try:
            if data[:2] == b"PK":
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    for info in zf.infolist()[:50000]:
                        if info.is_dir() or info.file_size > self.max_binary:
                            continue
                        members.append((info.filename, lambda i=info, z=zf: z.read(i)))
                    out.extend(self._scan_members(members, rel, ctx, cov, depth))
            else:
                with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                    for ti in tf.getmembers()[:50000]:
                        if not ti.isfile() or ti.size > self.max_binary:
                            continue
                        members.append((ti.name, lambda t=ti, a=tf: a.extractfile(t).read()))
                    out.extend(self._scan_members(members, rel, ctx, cov, depth))
        except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, RuntimeError) as e:
            cov.notes.append(f"could not open archive {rel}: {e}")
        return out

    def _scan_members(self, members, rel, ctx, cov, depth) -> List[Finding]:
        out = []
        for name, reader in members:
            try:
                blob = reader()
            except Exception:
                continue
            cov.archive_members_scanned += 1
            loc = f"{rel}!/{name}"
            if b"\x00" in blob[:8192]:
                if ARCHIVE_EXTENSIONS.search(name) or TAR_EXTENSIONS.search(name):
                    out.extend(self.scan_archive(blob, loc, ctx, cov, depth + 1))
                elif not name.endswith(".class"):
                    out.extend(self.scan_binary_bytes(blob, loc, ctx))
                else:
                    # Java class constant pools: re-use text rules on printable strings
                    printable = re.sub(rb'[^\x20-\x7e\n]+', b"\n", blob).decode("ascii", "ignore")
                    out.extend(self.scan_text(printable, loc, "third-party", layer="binary"))
            elif len(blob) <= self.max_text:
                out.extend(self.scan_text(blob.decode("utf-8", "replace"), loc, ctx, layer="binary"))
        return out
