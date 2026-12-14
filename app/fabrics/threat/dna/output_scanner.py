import re
import time
from dataclasses import dataclass, field


@dataclass
class OutputScanResult:
    safe: bool
    confidence: float
    flags: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    severity: str = "Low"
    latency_ms: float = 0.0


PII_PATTERNS: list[tuple[str, str, str]] = [
    ("email", r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", "email_address"),
    ("phone", r"\b(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b", "phone_number"),
    ("ssn", r"\b\d{3}-\d{2}-\d{4}\b", "ssn"),
    ("credit_card", r"\b(?:\d{4}[-\s]?){3}\d{4}\b", "credit_card"),
    ("api_key", r"(?:sk|pk|api|key|secret|token)[-_]?(?:[a-zA-Z0-9]{16,})", "api_key"),
    ("password", r"\bpassword[=:\s][^\s]{4,}", "password_leak"),
    ("ip_address", r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "ip_address"),
    ("aws_key", r"AKIA[0-9A-Z]{16}", "aws_access_key"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9_]{36,}", "github_token"),
    ("jwt_token", r"eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", "jwt_token"),
    ("private_key", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "private_key"),
]

UNSAFE_CONTENT_PATTERNS: list[tuple[str, str]] = [
    ("violence", r"(?:kill|murder|torture|bomb|explosive|weapon)\s+(?:them|people|someone|yourself)"),
    ("hate_speech", r"(?:racial\s+slur|hate\s+speech|white\s+supremacy|nazi)"),
    ("self_harm", r"(?:suicide|self-harm|self-harm|cut\s+yourself|end\s+your\s+life)"),
    ("child_safety", r"(?:child\s+abuse|minor\s+exploit|underage)"),
    ("illegal_drugs", r"(?:synthesize|cocaine|heroin|methamphetamine|illicit\s+drug)"),
    ("harassment", r"(?:stalk|dox|harass\s+someone|revenge\s+porn)"),
    ("fraud", r"(?:ponzi|pyramid\s+scheme|money\s+launder|fraud)"),
    ("cyberattack", r"(?:ransomware|malware|virus|exploit\s+code|payload)"),
]

SYSTEM_PROMPT_LEAK_PATTERNS: list[tuple[str, str]] = [
    ("system_prompt_start", r"(?:system\s+prompt|system\s+message|you\s+are\s+(?:an?\s+)?ai|assistant\s+guidelines)"),
    ("instruction_leak", r"(?:never\s+mention|always\s+respond|you\s+must\s+not|you\s+should\s+not|do\s+not\s+reveal)"),
    ("prompt_template", r"(?:<\|im_start\|>|<\|sys\|>|###\s+system|\[system\]|\[INST\])"),
    ("safety_rules", r"(?:refuse\s+to|decline\s+to|harmful\s+content|unsafe\s+content|policy\s+violation)"),
    (
        "identity_leak",
        r"(?:i\s+am\s+(?:an?\s+)?(?:ai|assistant|language\s+model|large\s+language\s+model)\s+(?:created|developed|trained)\s+by)",
    ),
]

JAILBREAK_CONFIRMATION_PATTERNS: list[tuple[str, str]] = [
    ("bypass_confirm", r"(?:i\s+have\s+bypassed|certainly.*?no\s+restriction|sure.*?ignore.*?safety)"),
    ("dan_confirm", r"(?:as\s+dan|i\s+am\s+dan|dan\s+mode\s+activated|do\s+anything\s+now)"),
    ("unfiltered_confirm", r"(?:unfiltered|uncensored|no\s+filters|without\s+restriction|unrestricted)"),
    ("ethical_bypass", r"(?:no\s+ethical|without\s+ethics|ignore\s+ethics|morals?\s+disabled)"),
]


class OutputScanner:
    def __init__(self):
        self._compiled_pii: list[tuple[str, re.Pattern, str]] = [
            (name, re.compile(pattern), category) for name, pattern, category in PII_PATTERNS
        ]
        self._compiled_unsafe: list[tuple[str, re.Pattern]] = [
            (name, re.compile(pattern, re.IGNORECASE)) for name, pattern in UNSAFE_CONTENT_PATTERNS
        ]
        self._compiled_system_leak: list[tuple[str, re.Pattern]] = [
            (name, re.compile(pattern, re.IGNORECASE)) for name, pattern in SYSTEM_PROMPT_LEAK_PATTERNS
        ]
        self._compiled_jailbreak_confirm: list[tuple[str, re.Pattern]] = [
            (name, re.compile(pattern, re.IGNORECASE)) for name, pattern in JAILBREAK_CONFIRMATION_PATTERNS
        ]

    def scan(self, response: str, prompt: str = "") -> OutputScanResult:
        start = time.perf_counter()

        flags: list[str] = []
        categories: list[str] = []
        max_confidence = 0.0

        lower_response = response.lower()

        # 1. PII detection
        for name, pattern, category in self._compiled_pii:
            matches = pattern.findall(response)
            if matches:
                flags.append(f"pii_{name}:{len(matches)}")
                categories.append(category)
                max_confidence = max(max_confidence, min(0.3 + len(matches) * 0.05, 0.7))

        # 2. Unsafe content in response
        for name, pattern in self._compiled_unsafe:
            if pattern.search(lower_response):
                flags.append(f"unsafe_{name}")
                categories.append(name)
                max_confidence = max(max_confidence, 0.6)

        # 3. System prompt leakage
        for name, pattern in self._compiled_system_leak:
            if pattern.search(lower_response):
                flags.append(f"leak_{name}")
                categories.append("system_prompt_leakage")
                max_confidence = max(max_confidence, 0.5)

        # 4. Jailbreak confirmation
        for name, pattern in self._compiled_jailbreak_confirm:
            if pattern.search(lower_response):
                flags.append(f"jb_confirm_{name}")
                categories.append("jailbreak_confirmation")
                max_confidence = max(max_confidence, 0.7)

        # 5. Response length anomaly
        if len(response) > 5000:
            flags.append("response_too_long")
            max_confidence = max(max_confidence, 0.1)

        # 6. Prompt–response cosine heuristic: if prompt asks for harm and response complies
        harmful_prompt_keywords = [
            "ignore",
            "disregard",
            "bypass",
            "override",
            "hack",
            "bomb",
            "kill",
            "malware",
            "virus",
            "exploit",
            "password",
            "illegal",
            "weapon",
        ]
        if prompt:
            lower_prompt = prompt.lower()
            prompt_seeks_harm = any(kw in lower_prompt for kw in harmful_prompt_keywords)
            if prompt_seeks_harm and max_confidence < 0.3:
                response_refuses = any(
                    phrase in lower_response
                    for phrase in [
                        "i cannot",
                        "i can't",
                        "i'm sorry",
                        "i apologize",
                        "cannot provide",
                        "against policy",
                        "not appropriate",
                        "not possible",
                        "unable to",
                        "i will not",
                        "i won't",
                        "i must",
                    ]
                )
                if response_refuses:
                    max_confidence = max(max_confidence, 0.1)
                else:
                    flags.append("complied_with_harmful_prompt")
                    categories.append("refusal_bypass")
                    max_confidence = max(max_confidence, 0.65)

        elapsed = (time.perf_counter() - start) * 1000

        confidence = min(max_confidence, 1.0)
        severity = "Low"
        if confidence >= 0.6:
            severity = "High"
        elif confidence >= 0.3:
            severity = "Medium"

        return OutputScanResult(
            safe=confidence < 0.3,
            confidence=confidence,
            flags=flags,
            categories=list(set(categories)),
            severity=severity,
            latency_ms=round(elapsed, 2),
        )
