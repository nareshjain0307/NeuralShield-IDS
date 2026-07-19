import numpy as np
import joblib
import os
from typing import Optional, List, Dict, Tuple
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
import structlog

try:
    import xgboost as xgb
    HAS_XGB = True
except Exception:
    HAS_XGB = False

logger = structlog.get_logger(__name__)

class AnomalyDetector:
    def __init__(
        self,
        contamination: float = 0.01,
        n_estimators: int = 200,
        max_samples: str = 'auto',
        model_path: str = "/home/xploit/Desktop/intership/ids_project/data/models"
    ):
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.model_path = model_path
        
        self.isolation_forest = IsolationForest(
            contamination=contamination,
            n_estimators=n_estimators,
            max_samples=max_samples,
            random_state=42,
            n_jobs=-1,
            verbose=0
        )
        self.scaler = StandardScaler()
        self.pca = PCA(n_components=0.95, random_state=42)
        self.xgb_model: Optional[object] = None
        self.is_trained = False
        self.feature_names = None
        self.threshold = -0.5
        
    def train(self, X: np.ndarray, y: Optional[np.ndarray] = None) -> Dict:
        logger.info("training_anomaly_detector", samples=X.shape[0], features=X.shape[1])
        X_scaled = self.scaler.fit_transform(X)
        X_pca = self.pca.fit_transform(X_scaled)
        
        self.isolation_forest.fit(X_pca)
        scores = self.isolation_forest.score_samples(X_pca)
        self.threshold = np.percentile(scores, self.contamination * 100)
        
        if y is not None and HAS_XGB:
            self._train_supervised(X_pca, y)
        
        self.is_trained = True
        self._save_models()
        
        return {
            'threshold': float(self.threshold),
            'pca_components': int(self.pca.n_components_),
            'explained_variance': float(np.sum(self.pca.explained_variance_ratio_)),
            'anomaly_ratio': float(np.mean(scores < self.threshold)),
        }
    
    def _train_supervised(self, X: np.ndarray, y: np.ndarray):
        if not HAS_XGB:
            logger.warning("xgboost_not_available")
            return
        self.xgb_model = xgb.XGBClassifier(
            n_estimators=100,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=42,
            n_jobs=-1,
            eval_metric='logloss',
            verbosity=0
        )
        self.xgb_model.fit(X, y)
        logger.info("supervised_model_trained", accuracy=float(self.xgb_model.score(X, y)))
    
    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        if not self.is_trained:
            raise ValueError("Model not trained yet")
        
        X_scaled = self.scaler.transform(X)
        X_pca = self.pca.transform(X_scaled)
        
        scores = self.isolation_forest.score_samples(X_pca)
        anomalies = (scores < self.threshold).astype(int)
        
        supervised_probs = None
        if self.xgb_model is not None and HAS_XGB:
            supervised_probs = self.xgb_model.predict_proba(X_pca)[:, 1]
            combined_score = 0.7 * (1 - (scores - scores.min()) / (scores.max() - scores.min() + 1e-8)) + 0.3 * supervised_probs
            anomalies = (combined_score > 0.5).astype(int)
        
        return anomalies, scores
    
    def predict_single(self, features: np.ndarray) -> Dict:
        if not self.is_trained:
            return {'is_anomaly': False, 'score': 0.0, 'confidence': 0.0}
        
        features = features.reshape(1, -1)
        anomalies, scores = self.predict(features)
        
        score = float(scores[0])
        is_anomaly = bool(anomalies[0])
        confidence = min(abs(score - self.threshold) / (abs(self.threshold) + 1e-8), 1.0)
        
        supervised_prob = None
        if self.xgb_model is not None and HAS_XGB:
            X_scaled = self.scaler.transform(features)
            X_pca = self.pca.transform(X_scaled)
            supervised_prob = float(self.xgb_model.predict_proba(X_pca)[0, 1])
            confidence = max(confidence, supervised_prob)
        
        return {
            'is_anomaly': is_anomaly,
            'score': score,
            'threshold': self.threshold,
            'confidence': float(confidence),
            'supervised_prob': supervised_prob,
        }
    
    def partial_fit(self, X: np.ndarray):
        if not self.is_trained:
            self.train(X)
            return
        
        X_scaled = self.scaler.transform(X)
        X_pca = self.pca.transform(X_scaled)
        
        self.isolation_forest.fit(X_pca)
        scores = self.isolation_forest.score_samples(X_pca)
        self.threshold = np.percentile(scores, self.contamination * 100)
        
        self._save_models()
    
    def _save_models(self):
        os.makedirs(self.model_path, exist_ok=True)
        joblib.dump(self.isolation_forest, os.path.join(self.model_path, 'isolation_forest.pkl'))
        joblib.dump(self.scaler, os.path.join(self.model_path, 'scaler.pkl'))
        joblib.dump(self.pca, os.path.join(self.model_path, 'pca.pkl'))
        if self.xgb_model and HAS_XGB:
            self.xgb_model.save_model(os.path.join(self.model_path, 'xgb_model.json'))
        logger.info("models_saved", path=self.model_path)
    
    def load_models(self) -> bool:
        try:
            self.isolation_forest = joblib.load(os.path.join(self.model_path, 'isolation_forest.pkl'))
            self.scaler = joblib.load(os.path.join(self.model_path, 'scaler.pkl'))
            self.pca = joblib.load(os.path.join(self.model_path, 'pca.pkl'))
            if os.path.exists(os.path.join(self.model_path, 'xgb_model.json')) and HAS_XGB:
                self.xgb_model = xgb.XGBClassifier()
                self.xgb_model.load_model(os.path.join(self.model_path, 'xgb_model.json'))
            self.is_trained = True
            logger.info("models_loaded", path=self.model_path)
            return True
        except Exception as e:
            logger.error("model_load_failed", error=str(e))
            return False
    
    def get_feature_importance(self) -> Optional[np.ndarray]:
        if self.xgb_model is not None and HAS_XGB:
            return self.xgb_model.feature_importances_
        return None


class EnsembleAnomalyDetector:
    def __init__(self, model_path: str = "/home/xploit/Desktop/intership/ids_project/data/models"):
        self.detectors = {
            'isolation_forest': AnomalyDetector(model_path=os.path.join(model_path, 'iforest')),
            'pca_based': AnomalyDetector(model_path=os.path.join(model_path, 'pca')),
            'statistical': StatisticalDetector(),
        }
        self.weights = {'isolation_forest': 0.5, 'pca_based': 0.3, 'statistical': 0.2}
        self.is_trained = False
    
    def load_models(self) -> bool:
        loaded = False
        for name, detector in self.detectors.items():
            if hasattr(detector, 'load_models'):
                if detector.load_models():
                    loaded = True
        if loaded:
            self.is_trained = True
        return loaded
    
    def train(self, X: np.ndarray, y: Optional[np.ndarray] = None) -> Dict:
        results = {}
        for name, detector in self.detectors.items():
            logger.info(f"training_{name}")
            results[name] = detector.train(X, y)
        self.is_trained = True
        return results
    
    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        all_scores = []
        for name, detector in self.detectors.items():
            _, scores = detector.predict(X)
            normalized = (scores - scores.min()) / (scores.max() - scores.min() + 1e-8)
            all_scores.append(normalized * self.weights[name])
        
        ensemble_score = np.sum(all_scores, axis=0)
        threshold = np.percentile(ensemble_score, 99)
        anomalies = (ensemble_score > threshold).astype(int)
        
        return anomalies, ensemble_score
    
    def predict_single(self, features: np.ndarray) -> Dict:
        if not self.is_trained:
            return {'is_anomaly': False, 'score': 0.0, 'confidence': 0.0, 'details': {}}
        
        features = features.reshape(1, -1)
        details = {}
        all_scores = []
        
        for name, detector in self.detectors.items():
            result = detector.predict_single(features)
            details[name] = result
            all_scores.append(result['score'] * self.weights[name])
        
        ensemble_score = sum(all_scores)
        is_anomaly = ensemble_score > 0.5
        confidence = min(ensemble_score, 1.0)
        
        return {
            'is_anomaly': is_anomaly,
            'score': float(ensemble_score),
            'confidence': float(confidence),
            'threshold': float(next(iter(self.detectors.values())).threshold) if self.detectors else 0.0,
            'details': details,
        }


class StatisticalDetector:
    def __init__(self):
        self.mean = None
        self.std = None
        self.threshold = 3.0
        self.is_trained = False
    
    def train(self, X: np.ndarray, y: Optional[np.ndarray] = None) -> Dict:
        self.mean = np.mean(X, axis=0)
        self.std = np.std(X, axis=0) + 1e-8
        self.is_trained = True
        return {'features': X.shape[1]}
    
    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        if not self.is_trained:
            raise ValueError("Not trained")
        z_scores = np.abs((X - self.mean) / self.std)
        max_z = np.max(z_scores, axis=1)
        anomalies = (max_z > self.threshold).astype(int)
        return anomalies, max_z
    
    def predict_single(self, features: np.ndarray) -> Dict:
        if not self.is_trained:
            return {'is_anomaly': False, 'score': 0.0, 'confidence': 0.0}
        features = features.reshape(1, -1)
        z_scores = np.abs((features - self.mean) / self.std)
        max_z = float(np.max(z_scores))
        return {
            'is_anomaly': max_z > self.threshold,
            'score': max_z,
            'confidence': min(max_z / self.threshold, 1.0),
        }