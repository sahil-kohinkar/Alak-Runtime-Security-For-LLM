import numpy as np
from scipy.optimize import minimize_scalar


class TemperatureScaler:
    def __init__(self, temperature: float = 1.0):
        self.temperature = temperature

    def fit(self, logits: np.ndarray, labels: np.ndarray) -> float:
        def nll(t: float) -> float:
            scaled = logits / t
            exp = np.exp(scaled - np.max(scaled, axis=1, keepdims=True))
            probs = exp / exp.sum(axis=1, keepdims=True)
            return -np.mean(np.log(probs[np.arange(len(labels)), labels] + 1e-12))

        result = minimize_scalar(nll, bounds=(0.1, 10.0), method="bounded")
        self.temperature = result.x
        return self.temperature

    def calibrate(self, logits: np.ndarray) -> np.ndarray:
        scaled = logits / self.temperature
        exp = np.exp(scaled - np.max(scaled, axis=1, keepdims=True))
        return exp / exp.sum(axis=1, keepdims=True)
