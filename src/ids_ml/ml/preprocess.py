from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


@dataclass(frozen=True)
class PreparedData:
    X_train: np.ndarray
    X_test: np.ndarray
    y_train: np.ndarray
    y_test: np.ndarray
    preprocessor: ColumnTransformer
    label_to_id: Dict[str, int]
    id_to_label: Dict[int, str]
    feature_names_out: list[str]


def _load_label_map(label_map_json: Optional[str]) -> Optional[Dict[str, str]]:
    if not label_map_json:
        return None
    p = Path(label_map_json)
    return json.loads(p.read_text(encoding="utf-8"))


def _normalize_labels(
    y: pd.Series,
    *,
    label_map: Optional[Dict[str, str]] = None,
    multiclass: bool = False,
) -> pd.Series:
    y = y.astype(str).str.strip()
    if label_map:
        y = y.map(lambda v: label_map.get(v, v))
    if multiclass:
        return y
    # default 3-class mapping
    y_lower = y.str.lower()
    mapped = pd.Series(index=y.index, dtype=object)
    mapped[y_lower.isin(["normal", "benign", "0"])] = "normal"
    # treat explicit suspicious as suspicious
    mapped[y_lower.isin(["suspicious", "anomaly", "anomalous"])] = "suspicious"
    # everything else becomes malicious by default
    mapped[mapped.isna()] = "malicious"
    return mapped


def prepare_tabular_dataset(
    csv_path: str,
    *,
    label_col: str = "label",
    test_size: float = 0.2,
    random_state: int = 42,
    label_map_json: Optional[str] = None,
    multiclass: bool = False,
) -> PreparedData:
    df = pd.read_csv(csv_path)
    if label_col not in df.columns:
        raise ValueError(f"label_col '{label_col}' not found. Columns: {list(df.columns)[:20]}...")

    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(axis=0, how="any").reset_index(drop=True)

    y_raw = df[label_col]
    X = df.drop(columns=[label_col])

    label_map = _load_label_map(label_map_json)
    y = _normalize_labels(y_raw, label_map=label_map, multiclass=multiclass)

    cat_cols = [c for c in X.columns if not pd.api.types.is_numeric_dtype(X[c])]
    num_cols = [c for c in X.columns if pd.api.types.is_numeric_dtype(X[c])]

    preprocessor = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(with_mean=True, with_std=True), num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore"), cat_cols),
        ],
        remainder="drop",
    )

    X_train_df, X_test_df, y_train_s, y_test_s = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    X_train = preprocessor.fit_transform(X_train_df)
    X_test = preprocessor.transform(X_test_df)

    # stable integer labels
    labels_sorted = sorted(y_train_s.unique().tolist())
    label_to_id = {lbl: i for i, lbl in enumerate(labels_sorted)}
    id_to_label = {i: lbl for lbl, i in label_to_id.items()}

    y_train = y_train_s.map(label_to_id).to_numpy(dtype=int)
    y_test = y_test_s.map(label_to_id).to_numpy(dtype=int)

    feature_names_out: list[str] = []
    try:
        feature_names_out = preprocessor.get_feature_names_out().tolist()
    except Exception:
        feature_names_out = [f"f{i}" for i in range(X_train.shape[1])]

    return PreparedData(
        X_train=np.asarray(X_train.todense()) if hasattr(X_train, "todense") else np.asarray(X_train),
        X_test=np.asarray(X_test.todense()) if hasattr(X_test, "todense") else np.asarray(X_test),
        y_train=y_train,
        y_test=y_test,
        preprocessor=preprocessor,
        label_to_id=label_to_id,
        id_to_label=id_to_label,
        feature_names_out=feature_names_out,
    )

