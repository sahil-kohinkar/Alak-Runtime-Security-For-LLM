import re

PII_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("email", re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"), "[REDACTED_EMAIL]"),
    ("phone", re.compile(r"\b(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"), "[REDACTED_PHONE]"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("credit_card", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"), "[REDACTED_CARD]"),
    (
        "api_key",
        re.compile(r"(?:sk|pk|api|key|secret|token)[-_]?(?:[a-zA-Z0-9]{16,})", re.IGNORECASE),
        "[REDACTED_KEY]",
    ),
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS]"),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"), "[REDACTED_GITHUB]"),
    ("jwt_token", re.compile(r"eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+"), "[REDACTED_JWT]"),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), "[REDACTED_KEY]"),
    ("ip_address", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IP]"),
]


class PIISanitizer:
    def __init__(self):
        pass

    def sanitize(self, text: str) -> tuple[str, list[dict]]:
        redactions = []
        for name, pattern, replacement in PII_PATTERNS:
            for match in pattern.finditer(text):
                redactions.append(
                    {
                        "type": name,
                        "start": match.start(),
                        "end": match.end(),
                        "original": match.group()[:20],
                    }
                )
        for name, pattern, replacement in PII_PATTERNS:
            text = pattern.sub(replacement, text)
        return text, redactions

    def sanitize_messages(self, messages: list[dict]) -> tuple[list[dict], int]:
        total_redacted = 0
        result = []
        for msg in messages:
            content = msg.get("content", "")
            if content:
                sanitized, redactions = self.sanitize(content)
                if redactions:
                    total_redacted += len(redactions)
                result.append({**msg, "content": sanitized})
            else:
                result.append(msg)
        return result, total_redacted
