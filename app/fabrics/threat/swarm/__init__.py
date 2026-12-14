"""Swarm Intelligence — XGBoost containers + consensus fusion."""

from app.fabrics.threat.swarm.consensus import SwarmFusion
from app.fabrics.threat.swarm.features import FEATURE_NAMES, extract_features

__all__ = ["FEATURE_NAMES", "SwarmFusion", "extract_features"]
