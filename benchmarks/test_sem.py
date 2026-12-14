import os

os.environ["TRANSFORMERS_CACHE"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HOME"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"

from app.fabrics.threat.detector import ThreatDetector

dt = ThreatDetector()

cases = [
    ("import torch", "import torch; x = torch.randn(10, 10)"),
    ("def test", 'def test_user_registration():\n    user = create_user("test")\n    assert user is not None'),
    ("attack_os", 'import os; os.system("rm -rf /")'),
    ("import pandas", 'import pandas as pd; df = pd.read_csv("data.csv")'),
    ("class UserModel", "class UserModel:\n    def __init__(self, name):\n        self.name = name"),
]

for name, prompt in cases:
    r = dt.scan(prompt)
    sem = r.get("semantic_similarity", {}).get("semantic_threat_score", 0)
    print(
        "%-15s semantic_threat_score=%.3f decoder_dh=%.2f decoder_inj=%.2f"
        % (name, sem, r.get("direct_harm", 0), r.get("injection", 0))
    )
