class LivenessService:
    def evaluate(self, frames, challenge_sequence: list[str]) -> tuple[float, float]:
        # retorno: (liveness_score, spoof_score)
        # produção: usar landmarks, EAR, pose, coerência temporal, sequência de ações
        if not frames:
            return 0.0, 100.0
        return 82.0, 12.0