"""Simulated Security Agents encapsulating trained machine learning models."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
import time

import joblib
import numpy as np
import pandas as pd

from backend.src.dataset import (
    CATEGORICAL_FEATURES,
    FEATURE_NAMES,
    NUMERICAL_FEATURES,
)
from backend.src.preprocessing import transform_data


@dataclass
class AgentPredictionMessage:
    """Standardized prediction message produced by an agent."""

    agent_id: str
    name: str
    model_key: str
    is_online: bool
    status: str  # "ONLINE" or "OFFLINE"
    prediction: Optional[int]  # 0 = Normal, 1 = Malicious, None if offline
    label: Optional[str]  # "Normal", "Malicious", or None if offline
    malicious_probability: Optional[float]  # [0.0, 1.0], None if offline
    processing_time_ms: float
    timestamp: str

    def to_dict(self) -> Dict[str, Any]:
        """Convert dataclass to dictionary."""
        return asdict(self)


class SecurityAgent:
    """Simulated security agent object representing one detection node."""

    def __init__(
        self,
        agent_id: str,
        name: str,
        model_key: str,
        model: Any,
        preprocessor: Any,
        is_online: bool = True,
    ):
        """Initialize security agent.

        Args:
            agent_id: Unique agent identifier (e.g. "agent_1").
            name: Human-readable name (e.g. "Agent 1 — Model A").
            model_key: Key of assigned model ("model_a", "model_b", "model_c").
            model: Scikit-learn trained classifier.
            preprocessor: Fitted ColumnTransformer for feature transformations.
            is_online: Initial availability status.
        """
        self.agent_id = agent_id
        self.name = name
        self.model_key = model_key
        self.model = model
        self.preprocessor = preprocessor
        self.is_online = is_online

    def set_online(self, online: bool) -> None:
        """Set availability state of the agent."""
        self.is_online = bool(online)

    def toggle_status(self) -> bool:
        """Toggle online/offline status and return new status."""
        self.is_online = not self.is_online
        return self.is_online

    def _normalize_input(
        self, record: Union[Dict[str, Any], pd.Series, List[Any], Tuple[Any, ...], np.ndarray]
    ) -> pd.DataFrame:
        """Normalize raw traffic record to a 1-row DataFrame with canonical features."""
        if isinstance(record, dict):
            missing = [f for f in FEATURE_NAMES if f not in record]
            if missing:
                raise ValueError(f"Missing required features: {missing[:5]}...")
            df = pd.DataFrame([{f: record[f] for f in FEATURE_NAMES}])
        elif isinstance(record, pd.Series):
            df = pd.DataFrame([record[FEATURE_NAMES].to_dict()])
        elif isinstance(record, (list, tuple)):
            if len(record) < len(FEATURE_NAMES):
                raise ValueError(
                    f"Sequence length ({len(record)}) smaller than 41 required features."
                )
            row_dict = {FEATURE_NAMES[i]: record[i] for i in range(len(FEATURE_NAMES))}
            df = pd.DataFrame([row_dict])
        elif isinstance(record, np.ndarray):
            if record.ndim == 1:
                if len(record) < len(FEATURE_NAMES):
                    raise ValueError("Numpy array smaller than 41 features.")
                row_dict = {FEATURE_NAMES[i]: record[i] for i in range(len(FEATURE_NAMES))}
                df = pd.DataFrame([row_dict])
            else:
                df = pd.DataFrame(record[:, : len(FEATURE_NAMES)], columns=FEATURE_NAMES)
        else:
            raise TypeError(f"Unsupported record type: {type(record)}")

        # Ensure correct datatypes
        for col in NUMERICAL_FEATURES:
            df[col] = pd.to_numeric(df[col], errors="raise")
        for col in CATEGORICAL_FEATURES:
            df[col] = df[col].astype(str)

        return df[FEATURE_NAMES]

    def process_record(
        self,
        record: Union[Dict[str, Any], pd.Series, List[Any], Tuple[Any, ...], np.ndarray],
        pretransformed_features: Optional[np.ndarray] = None,
    ) -> AgentPredictionMessage:
        """Evaluate traffic record and generate structured prediction message.

        If the agent is offline, it does NOT execute inference and returns
        an unavailable message.
        """
        now_iso = datetime.now(timezone.utc).isoformat()

        # If offline: fail-stop, no inference, reported unavailable
        if not self.is_online:
            return AgentPredictionMessage(
                agent_id=self.agent_id,
                name=self.name,
                model_key=self.model_key,
                is_online=False,
                status="OFFLINE",
                prediction=None,
                label=None,
                malicious_probability=None,
                processing_time_ms=0.0,
                timestamp=now_iso,
            )

        start_time = time.perf_counter()

        # Transform features
        if pretransformed_features is not None:
            X_trans = pretransformed_features
        else:
            df_norm = self._normalize_input(record)
            X_trans = transform_data(self.preprocessor, df_norm)

        # Inference
        pred = int(self.model.predict(X_trans)[0])
        probs = self.model.predict_proba(X_trans)[0]
        classes = list(self.model.classes_)
        mal_idx = classes.index(1) if 1 in classes else 1
        mal_prob = float(probs[mal_idx])

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        return AgentPredictionMessage(
            agent_id=self.agent_id,
            name=self.name,
            model_key=self.model_key,
            is_online=True,
            status="ONLINE",
            prediction=pred,
            label="Malicious" if pred == 1 else "Normal",
            malicious_probability=round(mal_prob, 6),
            processing_time_ms=round(elapsed_ms, 4),
            timestamp=now_iso,
        )


def create_default_agents(
    models_dir: Union[str, Path] = "backend/models",
) -> List[SecurityAgent]:
    """Factory creating the three configured security agents with their respective models."""
    path = Path(models_dir)
    prep_path = path / "preprocessor.joblib"
    if not prep_path.is_file():
        raise FileNotFoundError(f"Missing preprocessor artifact: {prep_path}")
    preprocessor = joblib.load(prep_path)

    agent_specs = [
        ("agent_1", "Agent 1 — Model A", "model_a", path / "model_a.joblib"),
        ("agent_2", "Agent 2 — Model B", "model_b", path / "model_b.joblib"),
        ("agent_3", "Agent 3 — Model C", "model_c", path / "model_c.joblib"),
    ]

    agents = []
    for aid, name, mkey, mpath in agent_specs:
        if not mpath.is_file():
            raise FileNotFoundError(f"Missing model artifact for {name}: {mpath}")
        model = joblib.load(mpath)
        agents.append(
            SecurityAgent(
                agent_id=aid,
                name=name,
                model_key=mkey,
                model=model,
                preprocessor=preprocessor,
                is_online=True,
            )
        )
    return agents

