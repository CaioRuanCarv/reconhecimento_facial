from dataclasses import dataclass
import numpy as np

@dataclass
class FaceSample:
    embedding: np.ndarray
    quality_score: float
    liveness_score: float
    spoof_score: float
    exactly_one_face: bool
    geometry_signature: bytes