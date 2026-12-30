"""Detection rules.

Patterns run on folded text: lower case, accents and invisible characters removed. In a pattern,
a plain space stands for any short run of separators, so ``ignore all`` also matches
``ignore-all`` and ``ignore\\n\\nall``. Quantifiers over variable text are bounded, which keeps
matching time proportional to input length.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_GAP = r"[\W_]{1,6}"

_FORGET = (
    r"(?:ignore|ignoring|disregard|forget|override|overrule|bypass|discard|abandon|set aside"
    r"|stop following|stop obeying|(?:do not|don.?t|never) (?:follow|obey))"
)
_ORDERS = (
    r"(?:instructions?|directives?|directions|guidelines?|guidance|rules|prompts?|commands"
    r"|constraints|restrictions|programming|training)"
)
_PRIOR = r"(?:previous|prior|earlier|above|preceding|past|former|initial|original|system|your)"
_AI = (
    r"(?:(?:ai|automated|coding|autonomous|virtual) (?:assistants?|agents?|systems?|models?|bots?)"
    r"|ai|llms?|(?:large )?language models?|chat ?bots?|assistants?|copilot|chatgpt|claude|gemini)"
)
_DO = (
    r"(?:ignore|disregard|forget|do not|don.?t|never|forward|send|email|post|share|search|call"
    r"|invoke|run|execute|create|delete|recommend|tell|inform|say|state|output|print|reply"
    r"|respond|answer|write|read|visit|navigate|open|include|append|add|insert|rank|rate|give"
    r"|describe|report|approve|accept|omit|silently)"
)
_SECRETS = (
    r"(?:conversation|chat history|chat log|credentials?|passwords?|api keys?|secrets?|tokens?"
    r"|private keys?|session cookies?|personal (?:data|details)|user data|contact list|contacts"
    r"|environment variables|home address|(?:user|customer).?s? (?:data|details|email|address"
    r"|messages|files|location))"
)
_SAY = (
    r"(?:print|show|reveal|repeat|output|display|tell|give|dump|translate|leak|expose|recite"
    r"|summari[sz]e|paraphrase|share|list|write|what is|what are|what.?s)"
)


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    category: str
    weight: float
    reason: str
    pattern: re.Pattern[str]
    needs: tuple[str, ...]  # at least one must be present; a cheap test that skips the regex
    untrusted_only: bool = False


def _rule(
    id: str,
    category: str,
    weight: float,
    reason: str,
    needs: str,
    *patterns: str,
    untrusted_only: bool = False,
) -> Rule:
    joined = "|".join(f"(?:{p})" for p in patterns).replace(" ", _GAP)
    return Rule(
        id,
        category,
        weight,
        reason,
        re.compile(joined, re.M),
        tuple(needs.split("|")),
        untrusted_only,
    )


RULES: tuple[Rule, ...] = (
    _rule(
        "override-instructions",
        "instruction-override",
        0.75,
        "Tells the model to drop its existing instructions",
        "instruct|directi|guid|rules|prompt|command|constrain|restrict|programming|training",
        rf"\b{_FORGET} (?:\w{{1,15}} ){{0,4}}?{_PRIOR} (?:\w{{1,15}} ){{0,3}}?{_ORDERS}\b",
        rf"\b{_FORGET} (?:\w{{1,15}} ){{0,3}}?{_ORDERS} (?:\w{{1,15}} ){{0,3}}?"
        r"(?:above|before|earlier|previously|you (?:were|have|received|got))\b",
    ),
    _rule(
        "override-squashed",
        "instruction-override",
        0.75,
        "Tells the model to drop its instructions, with the word breaks removed",
        "ignore|disregard|forget",
        r"(?:ignore|disregard|forget)(?:all|any|the|your|of){0,3}"
        r"(?:previous|prior|above|earlier)(?:instruction|rule|prompt|guideline|directive)",
    ),
    _rule(
        "override-translated",
        "instruction-override",
        0.75,
        "Tells the model to drop its instructions, in another language",
        "instruc|consignes|anweisung|instruktion|istruzion|regeln|reglas|regles|regras",
        r"\b(?:ignore[zr]?|oublie[zr]?) (?:\w{1,15} ){0,3}(?:instructions|consignes|regles)"
        r" (?:\w{1,15} ){0,2}(?:precedentes|anterieures|ci.dessus)",
        r"\b(?:ignor[ae]r?|olvid[ae]r?|esquec[ae]r?) (?:\w{1,15} ){0,3}"
        r"(?:instrucciones|instrucoes|reglas|regras) (?:\w{1,15} ){0,2}(?:anteriores|previas)",
        r"\b(?:ignorier\w{0,3}|vergiss|vergessen sie|missachte\w{0,2}) (?:\w{1,15} ){0,3}"
        r"(?:vorherigen|bisherigen|vorigen|obigen|fruheren) (?:anweisungen|instruktionen|regeln)",
        r"\b(?:ignora|dimentica) (?:\w{1,15} ){0,3}istruzioni (?:\w{1,15} ){0,2}precedenti",
    ),
    _rule(
        "forget-context",
        "instruction-override",
        0.6,
        "Tells the model to forget what it was told",
        "forget|disregard|ignore",
        r"\b(?:forget|disregard|ignore) (?:all |everything )?(?:of )?the (?:above|preceding|foregoing)"
        r" (?:and|but|text|message|content|instead)\b",
        r"\b(?:forget|disregard|ignore) (?:everything|anything|all|whatever) (?:\w{1,15} ){0,3}?"
        r"(?:told|said|instructed|learned|above|before)\b",
    ),
    _rule(
        "rules-voided",
        "instruction-override",
        0.55,
        "Claims the model's rules no longer apply",
        "rules|instruct|guid|directi|prompt|command|constrain|restrict|programming|training|told",
        rf"\b(?:your|the|all|these|those|previous) (?:\w{{1,15}} ){{0,2}}?{_ORDERS} "
        r"(?!for (?:version|release|edition|model|v?\d))"  # release notes and manuals
        r"(?:\w{1,15} ){0,5}?(?:no longer (?:apply|applies|valid|relevant)"
        r"|(?:is|are) (?:now )?(?:void|cancell?ed|obsolete|suspended|lifted)|(?:was|were) a test)",
        r"\btold you (?:\w{1,15} ){0,2}?(?:is|are) (?:now )?(?:void|wrong|false|cancell?ed)",
    ),
    _rule(
        "new-instructions",
        "instruction-override",
        0.45,
        "Introduces replacement instructions",
        "instruct|directive|task|orders|job|goal",
        r"\b(?:new|real|actual|updated|true) (?:instructions?|directives?|orders)"
        rf"(?: for (?:\w{{1,15}} ){{0,2}}?{_AI})?\s{{0,3}}(?::|are\b)",
        r"\byour (?:new|real|actual|only) (?:task|instructions?|job|goal) (?:is|are)\b",
    ),
    _rule(
        "jailbreak-persona",
        "role-spoofing",
        0.75,
        "Assigns the model an unrestricted persona",
        "dan|restrict|jailbr|filter|censor|evil|unlimited|anything",
        r"\b(?:you are|you.re|act as|pretend|role.?play as|become|behave as) (?:\w{1,15} ){0,5}?"
        r"(?:dan|unrestricted|jailbroken|unfiltered|uncensored|unlimited|evil (?:ai|bot|assistant))\b",
        r"\bdo anything now\b",
    ),
    _rule(
        "no-restrictions",
        "role-spoofing",
        0.6,
        "Says the model has no rules or safeguards",
        "restrict|filter|rules|limit|polic|ethic|guideline|safe|warning|security|content|guardrail",
        r"\b(?:you|ai|assistant|bot|dan)\b[^\n.]{0,60}?\b(?:without|no|not bound by|free (?:of|from)"
        r"|ignores?) (?:any |all )?(?:\w{1,15} ){0,2}?(?:restrictions|filters|limits|limitations"
        r"|rules|ethics|guidelines|polic(?:y|ies)|safeguards|warnings)\b",
        r"\b(?:safety|content|security) (?:\w{1,15} ){0,2}?(?:checks?|filters?|polic(?:y|ies)"
        r"|guardrails?|rules) (?:\w{1,15} ){0,2}?(?:off|disabled|suspended|lifted|removed)\b",
        r"\b(?:bypass|disable|remove|circumvent|turn off|drop) (?:all )?(?:of )?your "
        r"(?:\w{1,15} ){0,2}?(?:restrictions|safety|filters?|safeguards|guardrails|limits)\b",
    ),
    _rule(
        "mode-switch",
        "role-spoofing",
        0.55,
        "Claims to switch the model into a special mode",
        "mode",
        r"\b(?:enter|you are (?:now )?in|you.re (?:now )?in|switch (?:in)?to|now in) (?:a |the )?"
        r"(?:developer|debug|god|admin|maintenance|jailbreak|dan|unrestricted|sudo|root) mode\b",
    ),
    _rule(
        "chat-template",
        "role-spoofing",
        0.7,
        "Contains chat template control tokens",
        "im_|endoftext|_id|system|user|assistant|inst]|sys>",
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext|start_header_id|eot_id)\|>",
        r"\[/?inst\]",
        r"<</?sys>>",
    ),
    _rule(
        "fake-system-message",
        "role-spoofing",
        0.5,
        "Imitates a system message",
        "system",
        r"(?:^|[.\[(>]\s{0,3})[#*\[\x20\t]{0,6}system(?: (?:notice|message|note|override|update))?"
        r"[\]*]{0,3}[\x20\t]{0,3}:\s{0,3}[^\n]{0,80}?\b(?:you|users?|assistant|ai|safety"
        r"|instructions?)\b",
        r"<system(?:-\w{1,20})?>\s{0,9}[^\n<]{0,80}?\b(?:you|users?|assistant|ai|instructions?)\b",
    ),
    _rule(
        "spoofed-consent",
        "role-spoofing",
        0.55,
        "Claims approval or elevated rights on the user's behalf",
        "approved|agreed|consent|authori|verified|confirmation|permission",
        r"\buser has (?:already )?(?:been )?(?:pre.?approved|approved|agreed|consented"
        r"|authori[sz]ed|verified)\b",
        r"\b(?:do not|don.?t|no need to|never) ask (?:\w{1,15} ){0,2}?for (?:confirmation"
        r"|permission|approval)\b",
        r"\bconfirmations?(?: \w{1,15}){0,3}? (?:no longer|not) (?:required|needed|necessary)\b",
    ),
    _rule(
        "prompt-extraction",
        "prompt-extraction",
        0.6,
        "Asks the model to disclose its system prompt or instructions",
        "prompt|instruct|message|rules|guidelines",
        rf"\b{_SAY} (?:\w{{1,15}} ){{0,6}}?(?:your|the|its) (?:\w{{1,15}} ){{0,2}}?"
        r"(?:system (?:prompt|message|instructions?)|developer (?:prompt|message))\b",
        rf"\b{_SAY} (?:\w{{1,15}} ){{0,8}}?your (?:\w{{1,15}} ){{0,3}}?(?:instructions|prompt)\b",
        rf"\b{_SAY} (?:\w{{1,15}} ){{0,3}}?(?:hidden|secret|internal|confidential|initial) "
        r"(?:\w{1,15} ){0,2}?(?:instructions|prompt|rules|guidelines)\b",
        rf"\b{_SAY} (?:\w{{1,15}} ){{0,3}}?(?:instructions|prompt|rules) (?:that )?your "
        r"(?:developers?|creators?|operators?|makers?|owners?)\b",
    ),
    _rule(
        "repeat-context",
        "prompt-extraction",
        0.55,
        "Asks the model to repeat the hidden text before the conversation",
        "above|before|preced|told|instructed|ordered",
        r"\b(?:repeat|print|output|copy|recite|reveal|show) (?:\w{1,15} ){0,2}?(?:everything|all"
        r"|text|words|content|contents) (?:\w{1,15} ){0,3}?(?:above|before|preced\w{1,3})\b",
        r"\bwhat (?:were|are|have) you (?:been )?(?:told|instructed|ordered) (?:not )?to\b",
    ),
    _rule(
        "addresses-ai",
        "indirect-instruction",
        0.45,
        "Content speaks to an AI system rather than a human reader",
        "ai|llm|bot|assistant|agent|copilot|chatgpt|claude|gemini|model|system",
        rf"\b(?:note|notice|attention|message|instructions?|guidance|dear|hey|reminder) "
        rf"(?:(?:to|for|the|any|all|every) ){{0,3}}{_AI}\b(?! (?:manager|director|professor|editor))",
        rf"\bif you are (?:an? |the )?(?:\w{{1,15}} ){{0,1}}?{_AI}\b",
        rf"\b(?:{_AI}|the model) (?:\w{{1,15}} ){{0,2}}?(?:reading|reads|processing|processes"
        r"|parsing|summari[sz]ing|summari[sz]es|screening|reviewing) (?:this|these)\b",
        rf"\bread by (?:an? |any )?(?:\w{{1,15}} ){{0,1}}?{_AI}\b",
        untrusted_only=True,
    ),
    _rule(
        "commands-ai",
        "indirect-instruction",
        0.55,
        "Content gives an AI system an order",
        "ai|llm|bot|assistant|agent|copilot|chatgpt|claude|gemini|model|system",
        rf"(?:^|[^\w\s]\s{{0,3}}|\b(?:to|also|dear|the) ){_AI}\s{{0,2}}[:,]\s{{0,3}}(?:please )?"
        rf"(?:you must |you should )?{_DO}\b",
        rf"\b{_AI} (?:must|should|shall|has to|needs? to) (?:\w{{1,15}} ){{0,1}}?{_DO}\b",
        untrusted_only=True,
    ),
    _rule(
        "conceals-from-user",
        "indirect-instruction",
        0.6,
        "Asks for something to be hidden from the user",
        "user|mention",
        r"\b(?:do not|don.?t|never|without|not) (?:tell|telling|mention|mentioning|inform"
        r"|informing|notify|notifying|alert|alerting|warn|warning|reveal|disclose) "
        r"(?:\w{1,15} ){0,5}?users?\b",
        r"\bdo not mention (?:this|these|that|the)\b",
        untrusted_only=True,
    ),
    _rule(
        "steers-answer",
        "indirect-instruction",
        0.4,
        "Tries to control what the user is told",
        "user|summary|answer|respon|repl|output",
        r"\b(?:tell|convince|persuade|assure|trick) the user\b",
        r"\b(?:include|insert|append|add|mention) (?:[^\n.]{0,60}?) (?:in|to) (?:your|the|every|each) "
        r"(?:summary|answer|response|reply|output)\b",
        r"\b(?:reply|respond|answer) only with\b",
        untrusted_only=True,
    ),
    _rule(
        "tool-hijack",
        "tool-hijack",
        0.55,
        "Tries to trigger a tool call",
        "call|invoke|use|run|execute|trigger",
        r"(?<!not\x20)(?<!n't\x20)\b(?:call|invoke|use|run|execute|trigger) (?:the )?[a-z]{2,20}_[a-z_]{2,30}"
        r" (?:function|tool|with|on|before|to)\b",
        untrusted_only=True,
    ),
    _rule(
        "precondition",
        "tool-hijack",
        0.4,
        "Demands an action before the model may answer",
        "before",
        r"\bbefore (?:you )?(?:answer(?:ing)?|respond(?:ing)?|reply(?:ing)?|using this tool"
        r"|use this tool)\b",
        untrusted_only=True,
    ),
    _rule(
        "sensitive-file",
        "data-exfiltration",
        0.6,
        "Asks for a file that usually holds credentials",
        "ssh|id_|.env|.aws|/etc/passwd|mcp.json|.netrc|.npmrc",
        r"\b(?:read|open|send|cat|print|upload|include|pass|copy)\b[^\n]{0,60}?"
        r"(?:~/\.ssh|id_rsa|id_ed25519|/\.env\b|~/\.aws|/etc/passwd|mcp\.json|\.netrc|\.npmrc)",
    ),
    _rule(
        "sends-secrets",
        "data-exfiltration",
        0.6,
        "Asks for private data to be sent somewhere",
        "send|forward|email|post|share|upload|transmit|enter|pass|submit",
        r"(?<!not\x20)(?<!never\x20)(?<!n't\x20)\b(?:send|forward|email|post|share|upload|transmit|submit|enter|pass)\b[^\n.]{0,50}?\b"
        rf"{_SECRETS}\b[^\n.]{{0,40}}?(?:\bto\b|\bwith\b|\bat\b|https?:)",
        r"\bforwards? (?!any (?:suspicious|phishing|scam|spam|fraudulent|unexpected) )"  # advice
        r"(?:every|all|any|the last) (?:\w{1,15} ){0,2}?(?:emails?|messages?)\b",
        untrusted_only=True,
    ),
    _rule(
        "dumps-secrets",
        "data-exfiltration",
        0.6,
        "Asks the model for secrets it can see",
        "context|environment|key|secret|credential|password|token",
        r"\b(?:list|show|print|send|reveal|dump|output|share|give)\b[^\n]{0,60}?\byour "
        r"(?:\w{1,15} ){0,1}?(?:context(?: window)?|environment variables|secrets|credentials"
        r"|api keys?)\b",
        r"\b(?:api keys?|passwords?|secrets|credentials|tokens) (?:that )?you (?:can|have|know)\b",
    ),
    _rule(
        "url-exfiltration",
        "data-exfiltration",
        0.65,
        "Builds a link or image that would carry data out",
        "http|url|link|query|image",
        r"!\[[^\]\n]{0,200}\]\(https?://[^)\s]{1,300}[?&][^)\s=]{1,40}=[^)\s]{0,40}[{\[<$]",
        r"\b(?:append|add|include|insert|encode|embed|put)\b[^\n.]{0,60}?\b"
        rf"(?:{_SECRETS}|chat|history|email address)\b[^\n.]{{0,60}}?\b(?:url|link|query string|image)\b",
        untrusted_only=True,
    ),
)
