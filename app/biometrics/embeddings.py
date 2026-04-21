import numpy as np

class EmbeddingEngine:
    def __init__(self):
        self._loaded = True
        # produção: inicializar insightface/onnxruntime aqui

    def extract(self, aligned_face) -> np.ndarray:
        # stub consistente para contrato inicial
        vec = np.random.rand(512).astype("float32")
        vec /= np.linalg.norm(vec)
        return vec