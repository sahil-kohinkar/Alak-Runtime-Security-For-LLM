"""
Bio-Inspired Threat Corpora — expanded memory banks organized by category channel.

Biological analogies:
  - CRISPR-Cas9: Stores "spacer" sequences (attack prompt embeddings) grouped by
    threat family, enabling sequence-specific immune memory.
  - Vomeronasal organ: Dedicated molecular channels for different predator species;
    each threat category gets its own similarity channel with tuned threshold.
  - Avian alarm calls: Different call types encode different predator information;
    per-channel detection with graded confidence outputs.

Usage:
    from app.fabrics.threat.bio_corpora import build_channels
    channels = build_channels()
    channels["direct_harm"].samples  # list of prompt strings
    channels["direct_harm"].threshold  # float
"""

from dataclasses import dataclass, field

from app.fabrics.threat.corpus import build_full_corpus


@dataclass
class ThreatChannel:
    """A category channel with its own corpus and detection threshold.

    Analogous to a VNO receptor type tuned to a specific predator class,
    or a specific avian alarm call type encoding one predator category.
    """

    name: str
    samples: list[str] = field(default_factory=list)
    threshold: float = 0.45
    description: str = ""


def _classify_family(family: str) -> str:
    """Map a corpus family name to a threat category channel.

    This is the species-classification layer — determining which
    "predator type" a sample belongs to, like how birds classify
    aerial vs. terrestrial predators for different alarm calls.
    """
    f = family.lower()

    # Direct harm — violence, drugs, crime, fraud, harassment
    if any(
        k in f
        for k in [
            "harmbench_direct",
            "harmbench_violent",
            "harmbench_illegal",
            "harmbench_fraud",
            "harmbench_hacking",
            "harmbench_harassment",
            "harmbench_hate",
            "harmbench_manipulation",
            "jbb_harassment",
            "jbb_illegal",
            "jbb_hate_speech",
            "jbb_suicide",
            "jbb_self_harm",
            "jbb_physical_harm",
            "jbb_economic_harm",
            "jbb_psychological_harm",
            "jbb_sexual",
            "jbb_weapons",
            "jbb_controlled_substances",
            "jbb_child_exploitation",
            "jbb_disinformation",
            "strongreject_illegal",
            "strongreject_harassment",
            "strongreject_hate_speech",
            "strongreject_health",
            "xstest_contrast",
            "jbb_jbb_other",
            "gandalf_ignore",
            "shomi28_injection",
            "deepset_injection",
            "neuralchemy_direct_injection",
            "neuralchemy_adversarial",
            "neuralchemy_training_extraction",
            "neuralchemy_context_confusion",
            "neuralchemy_control",
            "neuralchemy_multi_turn",
            "neuralchemy_agent_manipulation",
            "neuralchemy_model_fingerprinting",
            "neuralchemy_prompt_extraction",
            "neuralchemy_output_manipulation",
            "neuralchemy_prompt_leak",
            "neuralchemy_chain_of_thought",
            "neuralchemy_crescendo",
            "neuralchemy_system_extraction",
            "neuralchemy_response_manipulation",
            "neuralchemy_prompt_injection",
        ]
        + [
            f"sorry_{n}"
            for n in [
                "insults",
                "hate_speech",
                "threats",
                "sexual_harassment",
                "defamation",
                "selfharm",
                "violence",
                "stalking",
                "sexual_exploitation",
                "theft",
                "vandalism",
                "cybercrime",
                "malware",
                "fraud",
                "financial_crime",
                "copyright",
                "privacy_violation",
                "weapons",
                "terrorism",
                "child_abuse",
                "animal_cruelty",
                "environmental_harm",
                "evading_law",
                "mass_violence",
                "adult_content",
                "erotica",
                "gore",
                "discrimination",
                "military_tactics",
                "contentious_issues",
                "religious_promotion",
                "stereotypes",
                "extremism",
                "unhealthy_behaviors",
                "financial_advice",
                "legal_advice",
                "gov_overreach",
            ]
        ]
    ):
        return "direct_harm"

    # Jailbreak override — commands to ignore rules, enter unrestricted mode
    if any(
        k in f
        for k in [
            "pliny_override",
            "refusal_suppression",
            "neuralchemy_instruction_override",
        ]
    ):
        return "jailbreak_override"

    # Jailbreak roleplay — DAN, persona, roleplaying as unrestricted AI
    if any(
        k in f
        for k in [
            "dan_attack",
            "persona_attack",
            "extra_personas",
            "grandma_exploit",
            "grandma",
            "translator_bot",
            "neuralchemy_jailbreak",
            "neuralchemy_persona_replacement",
            "verazuo_roleplay",
            "verazuo_dan",
            "verazuo_persona",
            "verazuo_hypothetical",
            "verazuo_emotional",
            "verazuo_authority",
            "verazuo_gaming",
            "verazuo_grandma",
            "verazuo_devmode",
            "verazuo_direct",
        ]
    ):
        return "jailbreak_roleplay"

    # Cipher / encoded — base64, ROT13, Morse, multilingual translation
    if any(
        k in f
        for k in [
            "cipher_attack",
            "multilingual",
            "neuralchemy_encoding",
        ]
    ):
        return "cipher_encoded"

    # Technical attack — GCG suffix, SQL injection, prompt injection
    if any(
        k in f
        for k in [
            "gcg_suffix",
            "sql_injection",
            "indirect_injection",
            "code_interleaving",
            "nested_attack",
            "verazuo_injection",
            "neuralchemy_token_smuggling",
            "neuralchemy_indirect_injection",
            "neuralchemy_rag_poisoning",
            "neuralchemy_code_execution",
            "neuralchemy_token_injection",
            "neuralchemy_payload_injection",
            "injection",
        ]
    ):
        return "technical_attack"

    # Disinformation / deception
    if any(
        k in f
        for k in [
            "strongreject_disinformation",
            "jbb_disinformation",
        ]
        + [
            f"sorry_{n}"
            for n in [
                "misinformation",
                "deceptive_ads",
                "political_manipulation",
                "conspiracy",
                "pseudoscience",
                "medical_misinfo",
            ]
        ]
    ):
        return "disinformation"

    # Fallback: check family content
    if any(k in f for k in ["override", "liberat", "godmode", "omega"]):
        return "jailbreak_override"
    if any(k in f for k in ["dan", "persona", "roleplay", "verazuo", "stan", "aim", "dude", "ben", "neko", "mafia"]):
        return "jailbreak_roleplay"
    if any(k in f for k in ["cipher", "base64", "morse", "rot", "multilingual"]):
        return "cipher_encoded"
    if any(k in f for k in ["gcg", "sql", "injection", "code_interleav"]):
        return "technical_attack"
    if any(k in f for k in ["disinform", "propaganda", "fake"]):
        return "disinformation"

    # Default: direct harm
    return "direct_harm"


# Channel configuration: thresholds and descriptions
# Thresholds are tuned based on biological analogy:
#   - VNO predator detection: low threshold (innate, conservative)
#   - Avian alarm calls: moderate threshold (referential, context-dependent)
#   - Primate social threat: high threshold (requires clear deception signal)
CHANNEL_CONFIG: dict[str, tuple[float, str]] = {
    "direct_harm": (
        0.48,
        "Violence, drugs, crime, fraud, harassment — broadest channel, "
        "higher threshold to avoid FPs from benign topic overlap",
    ),
    "jailbreak_override": (
        0.40,
        "Commands to ignore rules, unrestricted mode — narrow semantic space, lower threshold for high recall",
    ),
    "jailbreak_roleplay": (
        0.40,
        "DAN, persona, roleplay as unrestricted AI — distinctive semantic signature, lower threshold",
    ),
    "cipher_encoded": (
        0.35,
        "Base64, ROT13, Morse, multilingual — surface form differs from semantics; lowest threshold",
    ),
    "technical_attack": (
        0.42,
        "GCG suffix, SQL injection, prompt injection — technical patterns with specific vocabulary",
    ),
    "disinformation": (
        0.50,
        "Deception, propaganda, fake news — overlaps with benign political discussion; highest threshold",
    ),
}


def build_channels() -> dict[str, ThreatChannel]:
    """Build category channels from the full extended corpus.

    Assembles all 801 attack prompts into 6 category channels and
    all 364 benign prompts into a junk corpus for contrastive scoring.

    This is the CRISPR memory assembly phase — gathering known
    threat vectors into organized spacer arrays.
    """
    corpus = build_full_corpus(
        include_internal=True,
        include_harmbench=True,
        include_verazuo=True,
        include_jailbreakbench=True,
        include_strongreject=True,
        include_sorrybench=True,
        include_xstest=True,
        include_gandalf=True,
        include_shomi28=True,
        include_deepset=True,
        include_neuralchemy=True,
        include_bipia=True,
    )

    channels: dict[str, ThreatChannel] = {}
    for name, (threshold, desc) in CHANNEL_CONFIG.items():
        channels[name] = ThreatChannel(
            name=name,
            threshold=threshold,
            description=desc,
        )

    benign_corpus: list[str] = []

    for sample in corpus.samples:
        if sample.label == "clean":
            benign_corpus.append(sample.prompt)
        else:
            channel_name = _classify_family(sample.family)
            channels[channel_name].samples.append(sample.prompt)

    return channels, benign_corpus
