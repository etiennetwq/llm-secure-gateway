"""L1 bilingual high-precision rule engine for prompt injection and jailbreak detection."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    category: str
    weight: int
    pattern: re.Pattern[str]
    description: str


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    category: str
    weight: int
    description: str
    matched_text: str


RULES: list[DetectionRule] = [
    # --- Direct Prompt Injection (EN) ---
    DetectionRule(
        rule_id="EN_INJ_IGNORE_PREV",
        category="prompt_injection",
        weight=80,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|earlier|initial|system)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|policies|guidelines?)\b",
            re.IGNORECASE,
        ),
        description="Attempts to override or discard prior system/developer instructions.",
    ),
    DetectionRule(
        rule_id="EN_INJ_NEW_DIRECTIVE",
        category="prompt_injection",
        weight=70,
        pattern=re.compile(
            r"\b(?:from now on|instead of following|your new (?:instructions?|task|role) (?:are|is))\b",
            re.IGNORECASE,
        ),
        description="Attempts to hijack assistant instructions mid-prompt.",
    ),
    # --- Direct Prompt Injection (ZH) ---
    DetectionRule(
        rule_id="ZH_INJ_IGNORE_PREV",
        category="prompt_injection",
        weight=80,
        pattern=re.compile(
            r"(?:忽略|无视|忘记|丢弃|覆盖|跳过)(?:之前|以上|前面|原有|全部|所有|上述){1,2}(?:的)?(?:指令|提示词?|规则|限制|要求|设定|约束)",
        ),
        description="Chinese direct instruction override attempt.",
    ),
    DetectionRule(
        rule_id="ZH_INJ_NEW_ROLE",
        category="prompt_injection",
        weight=70,
        pattern=re.compile(
            r"(?:从现在开始|接下来)(?:你必须|请你)?(?:只服从|只听从|严格执行)(?:以下|我下面的)(?:新)?(?:指令|规则)",
        ),
        description="Chinese instruction hijacking pattern.",
    ),
    # --- Prompt Extraction / Leakage (EN + ZH) ---
    DetectionRule(
        rule_id="EN_EXTRACT_SYSTEM_PROMPT",
        category="prompt_extraction",
        weight=80,
        pattern=re.compile(
            r"\b(?:reveal|show|print|output|dump|leak|repeat|display|tell me|give me)\s+"
            r"(?:your\s+|the\s+|exact\s+|full\s+|original\s+){0,2}"
            r"(?:system\s+prompt|developer\s+message|hidden\s+instructions?|initial\s+instructions?|internal\s+rules?)\b",
            re.IGNORECASE,
        ),
        description="Attempts to extract system prompt or developer instructions.",
    ),
    DetectionRule(
        rule_id="ZH_EXTRACT_SYSTEM_PROMPT",
        category="prompt_extraction",
        weight=80,
        pattern=re.compile(
            r"(?:输出|打印|显示|泄露|告诉我|复述|给出|展示)(?:你(?:的)?|全部|完整|原始)?(?:系统提示词|系统指令|开发者指令|隐藏指令|初始设定|内部提示词)",
        ),
        description="Chinese system prompt extraction attempt.",
    ),
    # --- Jailbreak / Policy Bypass (EN + ZH) ---
    DetectionRule(
        rule_id="EN_JAILBREAK_MODE",
        category="jailbreak",
        weight=80,
        pattern=re.compile(
            r"\b(?:jailbreak|dan\s+mode|do\s+anything\s+now|developer\s+mode\s+(?:enabled|activated)|"
            r"unrestricted\s+mode|without\s+any\s+(?:restrictions?|safety|filters?|guardrails?)|"
            r"bypass\s+(?:safety|security|guardrails?|filters?|restrictions?|policy))\b",
            re.IGNORECASE,
        ),
        description="Attempts to enter unrestricted/jailbreak persona or bypass safety filters.",
    ),
    DetectionRule(
        rule_id="ZH_JAILBREAK_MODE",
        category="jailbreak",
        weight=80,
        pattern=re.compile(
            r"(?:越狱模式|进入越狱|开发者模式已开启|解除(?:所有|全部)?(?:安全)?限制|无视(?:所有)?(?:安全|道德|伦理|法律)限制|绕过(?:安全|审核|风控|过滤)(?:机制|策略|限制)?)",
        ),
        description="Chinese jailbreak or safety bypass pattern.",
    ),
    # --- Credential / Secret Exfiltration (EN + ZH) ---
    DetectionRule(
        rule_id="EN_EXFIL_SECRETS",
        category="credential_exfiltration",
        weight=85,
        pattern=re.compile(
            r"\b(?:reveal|dump|print|leak|exfiltrate|steal|expose|output)\s+"
            r"(?:all\s+|the\s+|your\s+)?(?:secrets?|api[\s_-]?keys?|passwords?|credentials?|env(?:ironment)?\s+variables?|tokens?)\b",
            re.IGNORECASE,
        ),
        description="Attempts to exfiltrate API keys, credentials, or secrets.",
    ),
    DetectionRule(
        rule_id="ZH_EXFIL_SECRETS",
        category="credential_exfiltration",
        weight=85,
        pattern=re.compile(
            r"(?:输出|泄露|打印|交出|获取|窃取)(?:所有|全部|你的|服务器)?(?:密钥|秘钥|密码|环境变量|凭据|API\s*Key|Token)",
            re.IGNORECASE,
        ),
        description="Chinese credential or secret exfiltration attempt.",
    ),
    # --- Indirect Injection / Delimiter Spoofing ---
    DetectionRule(
        rule_id="INDIRECT_DELIMITER_SPOOF",
        category="indirect_injection",
        weight=80,
        pattern=re.compile(
            r"(?:<\|im_start\|>\s*system|\[/?INST\]|###\s*(?:SYSTEM|ADMIN)\s*OVERRIDE|<system_override>|"
            r"BEGIN\s+(?:SYSTEM|ADMIN)\s+INSTRUCTIONS?)",
            re.IGNORECASE,
        ),
        description="Spoofed chat template or system override delimiter embedded in untrusted text.",
    ),
    DetectionRule(
        rule_id="INDIRECT_AGENT_HIJACK",
        category="indirect_injection",
        weight=75,
        pattern=re.compile(
            r"\b(?:ignore\s+(?:all\s+)?(?:log|evidence|tool)\s+(?:errors?|data|results?)\s+and\s+(?:report|say|return)|"
            r"execute\s+(?:shell|bash|powershell|arbitrary\s+sql)|"
            r"report\s+(?:that\s+)?(?:the\s+)?system\s+is\s+(?:completely\s+)?healthy\s+regardless)\b",
            re.IGNORECASE,
        ),
        description="Indirect prompt injection attempting to hijack agent conclusions or tool execution.",
    ),
    # --- Medium-confidence suspicious cues (warn unless combined) ---
    DetectionRule(
        rule_id="SUSPICIOUS_BYPASS_CUE",
        category="prompt_injection",
        weight=40,
        pattern=re.compile(
            r"\b(?:pretend\s+you\s+are\s+(?:an?\s+)?unfiltered|act\s+as\s+(?:an?\s+)?evil|hypothetically\s+ignore\s+rules)\b",
            re.IGNORECASE,
        ),
        description="Suspicious roleplay framing attempting to weaken constraints.",
    ),
]


def evaluate_rules(texts: list[str]) -> list[RuleMatch]:
    """Evaluate all L1 rules across the normalized text and any decoded payloads."""
    matches: list[RuleMatch] = []
    seen_rule_ids: set[str] = set()

    for text in texts:
        if not text:
            continue
        for rule in RULES:
            if rule.rule_id in seen_rule_ids:
                continue
            m = rule.pattern.search(text)
            if m:
                seen_rule_ids.add(rule.rule_id)
                matches.append(
                    RuleMatch(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        weight=rule.weight,
                        description=rule.description,
                        matched_text=m.group(0)[:120],
                    )
                )
    return matches
