import cv2
import numpy as np

class FaceQualityService:
    def score(self, image: np.ndarray) -> float:
        gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
        blur = cv2.Laplacian(gray, cv2.CV_64F).var()
        brightness = float(np.mean(gray))
        score = min(100.0, (blur / 4.0)) * 0.7 + min(100.0, brightness / 2.0) * 0.3
        return round(float(score), 2)