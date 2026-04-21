import cv2
import numpy as np

class HeadPoseEstimator:
    def estimate(self, image_points: np.ndarray, model_points: np.ndarray, camera_matrix: np.ndarray, dist_coeffs: np.ndarray):
        success, rvec, tvec = cv2.solvePnP(
            model_points,
            image_points,
            camera_matrix,
            dist_coeffs,
            flags=cv2.SOLVEPNP_ITERATIVE,
        )
        if not success:
            raise ValueError("Pose estimation failed")
        return rvec, tvec