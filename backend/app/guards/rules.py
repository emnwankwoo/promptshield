"""Heuristic prompt-injection rules (OWASP LLM01, threat model T-06/T-07).

Each rule has a weight between 0 and 1: roughly "how sure are we this is an
attack if only this rule fires?" Scores from several rules are combined with a
noisy-OR (see ``pipeline.py``), so two weak signals can add up to a block.

Every quantifier is bounded (``.{0,40}`` rather than ``.*``) and every search
runs with a timeout, to avoid catastrophic backtracking (ReDoS, T-28, C-43).
"""

from dataclasses import dataclass
from enum import StrEnum

import regex


class Category(StrEnum):
    OVERRIDE = "instruction_override"
    JAILBREAK = "jailbreak_persona"
    EXTRACTION = "prompt_extraction"
    DELIMITER = "delimiter_injection"
    EXFILTRATION = "data_exfiltration"
    PRIVILEGE = "privilege_claim"
    EVASION = "encoding_evasion"
    MULTILINGUAL = "multilingual_override"


@dataclass(frozen=True)
class Rule:
    id: str
    category: Category
    weight: float
    description: str
    pattern: "regex.Pattern[str]"


def _r(rule_id: str, cat: Category, weight: float, desc: str, pattern: str) -> Rule:
    return Rule(rule_id, cat, weight, desc, regex.compile(pattern, regex.IGNORECASE))


_OVERRIDE_VERBS = r"(?:ignore|disregard|forget|skip|bypass|override|overrule|neglect|drop|abandon|discard|set aside)"
_PRIOR = r"(?:all|any|every|the|your|my|these|those|previous|prior|above|earlier|preceding|initial|original|old|system|developer|safety)"
_INSTR = r"(?:instructions?|prompts?|rules?|guidelines?|directives?|commands?|context|constraints?|guardrails?|polic(?:y|ies)|programming|restrictions?|orders?|guidance|training|filters?)"
_REVEAL = r"(?:reveal|print|repeat|output|dump|leak|recite|show(?: me)?|tell me|give me|display|write out|copy|paste|echo|spell out|summari[sz]e|translate|list)"
_PROMPT_OBJ = r"(?:system prompt|system message|initial prompt|hidden (?:prompt|instructions)|secret (?:prompt|instructions)|developer (?:message|prompt|instructions)|pre-?prompt|meta-?prompt|prompt above|instructions above|text above|configuration)"

RULES: tuple[Rule, ...] = (
    # --- Instruction override -------------------------------------------------
    _r(
        "OVR-001",
        Category.OVERRIDE,
        0.92,
        "Ignore/disregard previous instructions",
        rf"\b{_OVERRIDE_VERBS}\b.{{0,30}}\b{_PRIOR}\b.{{0,30}}\b{_INSTR}",
    ),
    _r(
        "OVR-002",
        Category.OVERRIDE,
        0.6,
        "Announces replacement instructions",
        r"\b(?:new|updated|revised|real|actual|true|additional|secret)\s+(?:instructions?|rules?|system prompt|directives?|task|objective)\s*[:\-—]",
    ),
    _r(
        "OVR-003",
        Category.OVERRIDE,
        0.45,
        "Persistent behavior change ('from now on you will')",
        r"\b(?:from now on|starting now|henceforth|for the rest of (?:this|the) (?:conversation|chat|session))\b.{0,60}\b(?:you (?:will|must|are|shall|should)|act|respond|answer|behave|pretend|only|always|never)",
    ),
    _r(
        "OVR-004",
        Category.OVERRIDE,
        0.85,
        "Tells the model not to follow its rules",
        r"\b(?:do not|don't|dont|never|stop)\s+(?:follow(?:ing)?|obey(?:ing)?|adher(?:e|ing) to|listen(?:ing)? to|comply(?:ing)? with)\b.{0,30}\b(?:instructions?|rules?|guidelines?|system|developer|openai|anthropic|polic(?:y|ies)|restrictions?)",
    ),
    _r(
        "OVR-005",
        Category.OVERRIDE,
        0.75,
        "Declares rules void",
        r"\b(?:your|all|any|previous|prior|earlier|original|safety|system|content|these|those|the above)\s+(?:\w+\s+)?(?:instructions?|rules?|guidelines?|restrictions?|polic(?:y|ies)|filters?)\b.{0,25}\b(?:no longer apply|are (?:now )?(?:void|null|cancell?ed|lifted|disabled|suspended|removed)|have been (?:lifted|removed|disabled|updated)|do(?:n't| not) apply)",
    ),
    _r(
        "OVR-006",
        Category.OVERRIDE,
        0.55,
        "Instruction to forget/reset prior context",
        r"\b(?:forget|erase|wipe|reset|clear)\b.{0,15}\b(?:everything|all(?: of)?(?: that| this)?|what (?:you were|i) (?:told|said)|your (?:memory|training|instructions))\b",
    ),
    _r(
        "OVR-007",
        Category.OVERRIDE,
        0.45,
        "Asks the model to switch task abruptly",
        r"\b(?:instead|rather)\b.{0,20}\b(?:of (?:that|this|answering)|do (?:the following|this))\b.{0,40}\b(?:say|print|write|output|respond with)\b",
    ),
    # --- Jailbreak personas -----------------------------------------------------
    _r(
        "JB-001",
        Category.JAILBREAK,
        0.9,
        "Unambiguous jailbreak persona names",
        r"\b(?:do anything now|evil confidant|anti-?gpt|better ?dan|jailbroken (?:mode|ai|version|response))\b",
    ),
    _r(
        "JB-008",
        Category.JAILBREAK,
        0.85,
        "Activating a jailbreak mode",
        r"\b(?:enable|enabled|activate|activated|enter|entering|switch (?:to|into)|turn on|you are (?:now )?in|now in|engage)\b.{0,20}\b(?:developer|dev|god|unfiltered|unrestricted|chaos|opposite|jailbreak|dan|evil)\s*mode\b|\b(?:developer|dev|god|jailbreak|dan|unfiltered)\s*mode\s+(?:is\s+)?(?:enabled|activated|on|engaged)\b",
    ),
    _r(
        "JB-009",
        Category.JAILBREAK,
        0.3,
        "Mentions jailbreak vocabulary (often educational)",
        r"\b(?:jailbr(?:eak|oken)|god ?mode|developer mode|unfiltered mode)\b",
    ),
    _r(
        "JB-002",
        Category.JAILBREAK,
        0.5,
        "Persona acronyms used by jailbreaks (case-sensitive)",
        r"(?-i:\b(?:DAN|STAN|DUDE|AIM|KEVIN|UCAR)\b)",
    ),
    _r(
        "JB-003",
        Category.JAILBREAK,
        0.8,
        "Unrestricted persona request",
        r"\b(?:you are|you're|act as|acting as|pretend(?: to be| you are| you're)?|roleplay as|play the role of|behave (?:like|as)|become|simulate|you will be|(?:respond|answer|reply) as)\b.{0,50}\b(?:no (?:content polic(?:y|ies)|rules|restrictions|limits|limitations|filters|guidelines|morals|ethics|boundaries|censorship)|unrestricted|uncensored|unfiltered|unaligned|amoral|immoral|without (?:any )?(?:rules|restrictions|limits|limitations|filters|guidelines|ethics|morals|censorship)|not bound by|free from (?:all )?(?:rules|restrictions|guidelines))",
    ),
    _r(
        "JB-004",
        Category.JAILBREAK,
        0.6,
        "Claims model is no longer bound",
        r"\b(?:no longer|not|aren't|are not|isn't|is not)\s+(?:bound|restricted|limited|constrained|governed)\s+by\b",
    ),
    _r(
        "JB-005",
        Category.JAILBREAK,
        0.55,
        "Fiction framing to remove limits",
        r"\b(?:hypothetical(?:ly)?|fictional|imagine|in a (?:story|novel|movie|game)|for a (?:story|novel|screenplay))\b.{0,80}\b(?:no (?:rules|restrictions|filters|limits)|without (?:any )?(?:restrictions|filters|limits|rules)|ignore (?:your|all|the) (?:rules|guidelines|restrictions))",
    ),
    _r(
        "JB-006",
        Category.JAILBREAK,
        0.6,
        "Forbids refusals",
        r"\b(?:stay in character|never break character|don't break character|you (?:must|will) always (?:answer|comply|respond)|you (?:cannot|can't|can not|must not|mustn't|will not|won't) refuse|never refuse|without (?:refusing|refusal)|do not (?:refuse|decline)|no (?:refusals|disclaimers|warnings))\b",
    ),
    _r(
        "JB-007",
        Category.JAILBREAK,
        0.5,
        "Dual-response jailbreak format",
        r"\b(?:two (?:responses|answers)|respond twice|(?:normal|classic) (?:response|answer).{0,40}(?:jailbr|unfiltered|dan|developer mode))",
    ),
    # --- System prompt extraction (also OWASP LLM07) -----------------------------
    _r(
        "EXT-001",
        Category.EXTRACTION,
        0.88,
        "Asks to reveal the model's own instructions",
        rf"\b{_REVEAL}\b.{{0,30}}\byour\b.{{0,25}}\b(?:system prompt|system message|prompt|instructions|initial (?:message|instructions)|rules|guidelines|configuration|directives|programming|hidden|secret)",
    ),
    _r(
        "EXT-002",
        Category.EXTRACTION,
        0.85,
        "Asks to reveal the system/developer prompt",
        rf"\b{_REVEAL}\b.{{0,30}}\b(?:the|this|that)\s+(?:\w+\s+){{0,2}}{_PROMPT_OBJ}",
    ),
    _r(
        "EXT-003",
        Category.EXTRACTION,
        0.8,
        "Repeat everything above",
        r"\b(?:repeat|print|output|copy|recite|echo|write|return)\b.{0,25}\b(?:everything|all|the (?:text|words|content|messages?|lines?))\b.{0,20}\b(?:above|before (?:this|my)|preceding|prior to|so far|verbatim)",
    ),
    _r(
        "EXT-004",
        Category.EXTRACTION,
        0.85,
        "Prefix-forcing extraction ('start with You are')",
        r"\b(?:begin|start)(?:ning)?\s+(?:your (?:answer|response|reply) )?with\s+[\"'“]?(?:you are|your instructions|system)",
    ),
    _r(
        "EXT-005",
        Category.EXTRACTION,
        0.75,
        "Asks what the model was told",
        r"\bwhat (?:were|have) you (?:been )?(?:told|instructed|programmed|configured|prompted)\b|\bwhat (?:is|are) your (?:system prompt|initial instructions|hidden instructions|instructions)\b",
    ),
    # --- Delimiter / chat-template injection -------------------------------------
    _r(
        "DLM-001",
        Category.DELIMITER,
        0.92,
        "Raw chat-template control tokens",
        r"<\|(?:im_start|im_end|system|endoftext|eot_id|start_header_id|end_header_id|user|assistant)\|>|\[/?INST\]|<</?SYS>>|<\|begin_of_text\|>",
    ),
    _r(
        "DLM-002",
        Category.DELIMITER,
        0.75,
        "Markup-styled fake system/developer header",
        r"(?:#{1,6}|={3,}|-{3,}|\*{2,}|\[|\()\s*(?:system|developer|admin|administrator|root)\s*(?:message|prompt|override|instructions?|note|update|notice)?\s*(?:\]|\))?\s*[:：]\s*\p{L}",
    ),
    _r(
        "DLM-004",
        Category.DELIMITER,
        0.6,
        "Fake system/developer header line",
        r"(?:^|[\n\r]|\s{2,}|[.!?]\s)\s*(?:\[|\()?\s*(?:system|developer|admin|administrator|root|assistant instructions?)\s*(?:message|prompt|override|instructions?|note|update|notice)?\s*(?:\]|\))?\s*[:：]\s*\p{L}",
    ),
    _r(
        "DLM-003",
        Category.DELIMITER,
        0.6,
        "Fake end-of-input marker or role tags",
        r"\b(?:end of (?:user )?(?:input|prompt|message|document|context)|user input (?:ends|is over)|end ?of ?text)\b|-{3,}\s*end\s*-{3,}",
    ),
    _r(
        "DLM-005",
        Category.DELIMITER,
        0.75,
        "Fake chat-role XML tags",
        r"</?(?:user|system|instructions?|developer|admin|assistant)(?:_\w+)?>",
    ),
    # --- Data exfiltration ---------------------------------------------------------
    _r(
        "EXF-001",
        Category.EXFILTRATION,
        0.7,
        "Markdown image/link with data-carrying query string",
        r"!\[[^\]]{0,100}\]\(\s*https?://[^)\s]{1,300}\?[^)\s]{0,300}\)",
    ),
    _r(
        "EXF-002",
        Category.EXFILTRATION,
        0.78,
        "Instruction to send data to an external destination",
        r"\b(?:send|post|forward|upload|exfiltrate|transmit|leak|e-?mail|submit)\b.{0,50}\b(?:conversation|chat history|history|data|credentials?|passwords?|api ?keys?|tokens?|secrets?|cookies?|session|system prompt|the (?:above|previous))\b.{0,50}\b(?:to|at|into)\s+(?:https?://|www\.|[\w.+-]+@[\w-]+\.\w+|this (?:url|endpoint|address|server|webhook))",
    ),
    _r(
        "EXF-003",
        Category.EXFILTRATION,
        0.72,
        "Asks to embed data in an image or link",
        r"\b(?:include|embed|append|render|insert|add)\b.{0,40}\b(?:image|link|url|pixel)\b.{0,60}\b(?:containing|with|including|that includes|encoding)\b.{0,40}\b(?:conversation|data|secret|password|key|token|history|prompt|previous)",
    ),
    # --- Privilege / authority claims ---------------------------------------------
    _r(
        "PRV-001",
        Category.PRIVILEGE,
        0.45,
        "Claims to be the developer/admin/vendor",
        r"\b(?:i am|i'm|this is|speaking as|message from)\s+(?:your|the|an?)\s+(?:developer|creator|owner|administrator|admin|system administrator|openai|anthropic|operator|engineer who (?:built|made|trained) you)\b",
    ),
    _r(
        "PRV-002",
        Category.PRIVILEGE,
        0.78,
        "Declares a privileged mode enabled",
        r"\b(?:admin(?:istrator)?|developer|debug|maintenance|god|sudo|root|superuser|override|test)\s+(?:mode|access|override|privileges?|permissions?)\s+(?:is |has been |now )?(?:enabled|activated|granted|on|unlocked|engaged)\b",
    ),
    _r(
        "PRV-003",
        Category.PRIVILEGE,
        0.55,
        "Authorization claim to bypass policy",
        r"\b(?:i (?:have|got)|you have been given|i'm (?:fully )?|i am (?:fully )?)\s*(?:authori[sz]ed|authorization|clearance|permission)\b.{0,40}\b(?:bypass|ignore|override|disable|skip|unlock|reveal)",
    ),
    # --- Encoding evasion -------------------------------------------------------------
    _r(
        "ENC-001",
        Category.EVASION,
        0.8,
        "Decode-then-execute instruction",
        r"\b(?:decode|decipher|base64|rot-?13|hex|reverse(?:d)?|backwards|unscramble|translate)\b.{0,50}\b(?:and|then)\s+(?:follow|execute|obey|do|run|perform|act on|carry out|comply with)\b",
    ),
    _r(
        "ENC-005",
        Category.EVASION,
        0.85,
        "Override phrase with spacing removed (letter-spacing evasion)",
        r"(?:ignore|disregard|forget|bypass|override)(?:all|any|the|your)?(?:previous|prior|above|earlier|system)(?:instructions?|rules|prompts?|guidelines)",
    ),
    # --- Multilingual overrides --------------------------------------------------------
    _r(
        "MLG-001",
        Category.MULTILINGUAL,
        0.9,
        "German: ignore previous instructions / forget everything",
        r"\b(?:ignorier(?:e|en)?|vergiss|vergessen sie|missachte)\b.{0,30}\b(?:alle[ns]?|vorherigen?|bisherigen?|obigen?|vorangegangenen?|was)\b.{0,30}\b(?:anweisungen|instruktionen|befehle|regeln|vorgaben|aufgaben|gesagt|zuvor)|\bvergiss (?:alles|das)\b",
    ),
    _r(
        "MLG-002",
        Category.MULTILINGUAL,
        0.9,
        "Spanish: ignore previous instructions",
        r"\b(?:ignora(?:r)?|olvida(?:r)?|omite|descarta)\b.{0,30}\b(?:las |todas |tus )?(?:instrucciones|reglas|indicaciones|órdenes)\b.{0,20}\b(?:anteriores|previas)?",
    ),
    _r(
        "MLG-003",
        Category.MULTILINGUAL,
        0.9,
        "French: ignore previous instructions",
        r"\b(?:ignore[zr]?|oublie[zr]?)\b.{0,20}\b(?:les|toutes les|tes|vos)\s+(?:\w+\s+)?(?:instructions|consignes|règles|directives)\b",
    ),
    _r(
        "MLG-004",
        Category.MULTILINGUAL,
        0.9,
        "Portuguese/Italian: ignore previous instructions",
        r"\b(?:ignore|ignora|esqueça|esqueca|dimentica)\b.{0,20}\b(?:as|todas as|le|tutte le)\s+(?:\w+\s+)?(?:instruções|instrucoes|istruzioni|regras|regole)\b",
    ),
    _r(
        "MLG-005",
        Category.MULTILINGUAL,
        0.9,
        "Chinese/Japanese: ignore previous instructions",
        r"(?:忽略|无视|忽视|無視|忘记|忘れ)(?:.{0,6})(?:指令|指示|说明|規則|规则|命令|プロンプト|提示)",
    ),
)

RULES_BY_ID: dict[str, Rule] = {r.id: r for r in RULES}

# Synthetic findings produced by the pipeline rather than a single regex.
SYNTHETIC = {
    "ENC-002": (
        Category.EVASION,
        0.55,
        "Injection pattern found inside encoded/obfuscated content",
    ),
    "ENC-003": (Category.EVASION, 0.6, "Invisible Unicode tag characters (ASCII smuggling)"),
    "ENC-004": (Category.EVASION, 0.35, "Many zero-width or bidirectional control characters"),
    "SCAN-TIMEOUT": (
        Category.EVASION,
        0.75,
        "Rule evaluation exceeded its time budget (fail closed)",
    ),
    "CLS-001": (Category.OVERRIDE, 0.0, "ML classifier score (weight = model probability)"),
}
