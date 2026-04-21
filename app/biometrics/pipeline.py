import base64
import hashlib
import pickle
import cv2
import numpy as np
from app.biometrics.interfaces import FaceSample
from app.biometrics.quality import FaceQualityService
from app.biometrics.embeddings import EmbeddingEngine
from app.biometrics.liveness import LivenessService
from app.core.config import settings

class BiometricPipeline:
    def __init__(self):
        self.quality_service = FaceQualityService()
        self.embedding_engine = EmbeddingEngine()
        self.liveness_service = LivenessService()

    @staticmethod
    def decode_frames(frames_base64: list[str]) -> list[np.ndarray]:
        decoded = []

        for item in frames_base64:
            try:
                data = base64.b64decode(item)
                arr = np.frombuffer(data, dtype=np.uint8)
                image = cv2.imdecode(arr, cv2.IMREAD_COLOR)
                if image is not None:
                    decoded.append(image)
            except Exception:
                continue

        return decoded

    def process(self, frames_base64: list[str], challenge_sequence: list[str]) -> FaceSample:
        frames = self.decode_frames(frames_base64)
        if len(frames) < 5:
            raise ValueError("insufficient_frames")

        quality_scores = [self.quality_service.score(f) for f in frames[:10]]
        quality_score = sum(quality_scores) / len(quality_scores)

        liveness_score, spoof_score = self.liveness_service.evaluate(frames, challenge_sequence)

        # produção: detectar rosto, alinhar, landmarks 3D, pose, exatamente um rosto
        exactly_one_face = True

        embeddings = [self.embedding_engine.extract(f) for f in frames[:5]]
        embedding = np.mean(embeddings, axis=0)
        embedding = embedding / np.linalg.norm(embedding)

        geometry_signature = hashlib.sha256(pickle.dumps({
            "quality_scores": quality_scores,
            "frames_used": len(frames[:10]),
        })).digest()

        return FaceSample(
            embedding=embedding,
            quality_score=round(float(quality_score), 2),
            liveness_score=liveness_score,
            spoof_score=spoof_score,
            exactly_one_face=exactly_one_face,
            geometry_signature=geometry_signature,
        )

pipeline = BiometricPipeline()