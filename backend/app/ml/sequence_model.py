import os
import numpy as np
import joblib
from typing import Optional, List, Dict
from sklearn.preprocessing import StandardScaler
import structlog

try:
    import tensorflow as tf
    from tensorflow import keras
    from keras.models import Sequential, Model, load_model
    from keras.layers import LSTM, Dense, RepeatVector, TimeDistributed, Dropout, Bidirectional, MultiHeadAttention, LayerNormalization, GlobalAveragePooling1D
    from keras.callbacks import EarlyStopping, ReduceLROnPlateau, ModelCheckpoint
    from keras.optimizers import Adam
    TF_AVAILABLE = True
except Exception:
    TF_AVAILABLE = False

logger = structlog.get_logger(__name__)

class SequenceModel:
    def __init__(
        self,
        sequence_length: int = 50,
        feature_count: int = 25,
        model_path: str = "/home/xploit/Desktop/intership/ids_project/data/models",
        lstm_units: int = 64,
        dense_units: int = 32,
        dropout_rate: float = 0.2,
    ):
        self.sequence_length = sequence_length
        self.feature_count = feature_count
        self.model_path = model_path
        self.lstm_units = lstm_units
        self.dense_units = dense_units
        self.dropout_rate = dropout_rate
        self.scaler = StandardScaler()
        self.is_trained = False
        self.threshold: Optional[float] = None
        self.model: Optional[any] = None
        
    def _build_model(self) -> any:
        if not TF_AVAILABLE:
            raise RuntimeError("TensorFlow is not installed")

        inputs = keras.Input(shape=(self.sequence_length, self.feature_count))
        x = inputs

        x = Bidirectional(LSTM(self.lstm_units, return_sequences=True))(x)
        x = Dropout(self.dropout_rate)(x)
        x = MultiHeadAttention(num_heads=4, key_dim=self.lstm_units)(x, x)
        x = LayerNormalization()(x)

        encoded = LSTM(self.lstm_units // 2, return_sequences=False)(x)
        encoded = Dropout(self.dropout_rate)(encoded)

        decoded = RepeatVector(self.sequence_length)(encoded)
        decoded = LSTM(self.lstm_units // 2, return_sequences=True)(decoded)
        decoded = TimeDistributed(Dense(self.feature_count))(decoded)

        context = LayerNormalization()(tf.add(inputs, decoded))
        pooled = GlobalAveragePooling1D()(context)
        anomaly_score = Dense(self.dense_units, activation='relu')(pooled)
        anomaly_score = Dropout(self.dropout_rate)(anomaly_score)
        anomaly_score = Dense(1, activation='sigmoid', name='anomaly_output')(anomaly_score)

        model = Model(inputs=inputs, outputs=[decoded, anomaly_score])
        
        model.compile(
            optimizer=Adam(learning_rate=0.001),
            loss={'anomaly_output': 'binary_crossentropy'},
            loss_weights={'anomaly_output': 1.0},
            metrics={'anomaly_output': ['accuracy', 'Precision', 'Recall']},
            weighted_metrics={'anomaly_output': 'AUC'},
        )

        return model
    
    def train(
        self,
        X: np.ndarray,
        y: Optional[np.ndarray] = None,
        epochs: int = 50,
        batch_size: int = 32,
        validation_split: float = 0.2,
    ) -> Dict:
        if not TF_AVAILABLE:
            raise RuntimeError("TensorFlow is not installed")
            
        logger.info("training_sequence_model", samples=X.shape[0], features=X.shape[1])
        
        X_scaled = self.scaler.fit_transform(X.reshape(-1, self.feature_count))
        X_scaled = X_scaled.reshape(X.shape[0], self.sequence_length, self.feature_count)
        
        if self.model is None:
            self.model = self._build_model()
        
        callbacks = [
            EarlyStopping(monitor='val_loss', patience=10, restore_best_weights=True),
            ReduceLROnPlateau(monitor='val_loss', factor=0.5, patience=5, min_lr=1e-6),
            ModelCheckpoint(
                os.path.join(self.model_path, 'sequence_model.h5'),
                monitor='val_anomaly_output_auc',
                mode='max',
                save_best_only=True,
            ),
        ]
        
        if y is not None:
            history = self.model.fit(
                X_scaled,
                {'anomaly_output': y},
                epochs=epochs,
                batch_size=batch_size,
                validation_split=validation_split,
                callbacks=callbacks,
                verbose=1,
            )
        else:
            recon_labels = np.zeros((X_scaled.shape[0], 1))
            history = self.model.fit(
                X_scaled,
                {'anomaly_output': recon_labels},
                epochs=epochs,
                batch_size=batch_size,
                validation_split=validation_split,
                callbacks=callbacks,
                verbose=1,
            )
        
        self.is_trained = True
        self._compute_threshold(X_scaled)
        self.scaler.mean_ = self.scaler.mean_.astype(np.float64)
        self.scaler.scale_ = self.scaler.scale_.astype(np.float64)
        self._save_models()
        
        final_auc = float(history.history.get('val_anomaly_output_auc', [0])[-1])
        final_loss = float(history.history.get('val_loss', [0])[-1])
        
        return {
            'epochs': len(history.history['loss']),
            'final_loss': final_loss,
            'final_auc': final_auc,
            'threshold': float(self.threshold) if self.threshold is not None else None,
        }
    
    def _compute_threshold(self, X: np.ndarray, percentile: float = 95.0):
        if not TF_AVAILABLE or self.model is None:
            return
            
        _, anomaly_scores = self.model.predict(X, verbose=0)
        scores = anomaly_scores.flatten()
        self.threshold = float(np.percentile(scores, percentile))
        logger.info("threshold_computed", threshold=self.threshold, percentile=percentile)
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        if not TF_AVAILABLE or self.model is None:
            raise RuntimeError("TensorFlow model not available")
        
        X_scaled = self.scaler.transform(X.reshape(-1, self.feature_count))
        X_scaled = X_scaled.reshape(X.shape[0], self.sequence_length, self.feature_count)
        
        _, anomaly_scores = self.model.predict(X_scaled, verbose=0)
        anomalies = (anomaly_scores.flatten() > self.threshold).astype(int)
        return anomalies
    
    def predict_single(self, sequence: np.ndarray) -> Dict:
        if not TF_AVAILABLE or self.model is None or self.threshold is None:
            return {'is_anomaly': False, 'score': 0.0, 'confidence': 0.0}
        
        sequence = sequence.reshape(1, self.sequence_length, self.feature_count)
        _, anomaly_score = self.model.predict(sequence, verbose=0)
        score = float(anomaly_score[0, 0])
        confidence = min(score, 1.0)
        return {
            'is_anomaly': score > self.threshold,
            'score': score,
            'threshold': self.threshold,
            'confidence': confidence,
        }
    
    def _save_models(self):
        if not TF_AVAILABLE:
            return
        os.makedirs(self.model_path, exist_ok=True)
        if self.model is not None:
            self.model.save(os.path.join(self.model_path, 'sequence_model.keras'))
        joblib.dump(self.scaler, os.path.join(self.model_path, 'sequence_scaler.pkl'))
        joblib.dump({'threshold': self.threshold, 'is_trained': self.is_trained}, os.path.join(self.model_path, 'sequence_meta.pkl'))
        logger.info("sequence_model_saved", path=self.model_path)
    
    def load_models(self) -> bool:
        if not TF_AVAILABLE:
            return False
        try:
            self.scaler = joblib.load(os.path.join(self.model_path, 'sequence_scaler.pkl'))
            meta = joblib.load(os.path.join(self.model_path, 'sequence_meta.pkl'))
            self.threshold = meta['threshold']
            self.is_trained = meta['is_trained']
            self.model = load_model(os.path.join(self.model_path, 'sequence_model.keras'))
            logger.info("sequence_model_loaded", path=self.model_path)
            return True
        except Exception as e:
            logger.error("sequence_model_load_failed", error=str(e))
            return False
    
    def summarize(self) -> Dict:
        if self.model is not None:
            return {
                'is_trained': self.is_trained,
                'threshold': self.threshold,
                'parameters': int(self.model.count_params()),
            }
        return {'is_trained': self.is_trained}
