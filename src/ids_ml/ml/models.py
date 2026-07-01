from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from joblib import dump, load
from sklearn.metrics import accuracy_score, classification_report, f1_score, precision_score, recall_score
from sklearn.neighbors import KNeighborsClassifier
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier


SkModel = Any


@dataclass(frozen=True)
class ModelResult:
    name: str
    model: SkModel
    metrics: Dict[str, float]


def build_sklearn_models(random_state: int = 42) -> List[Tuple[str, SkModel]]:
    return [
        ("random_forest", RandomForestClassifier(n_estimators=300, random_state=random_state, n_jobs=-1)),
        ("decision_tree", DecisionTreeClassifier(random_state=random_state)),
        ("svm_rbf", SVC(kernel="rbf", probability=True)),
        ("knn", KNeighborsClassifier(n_neighbors=7)),
    ]


def evaluate_predictions(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, float]:
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision_macro": float(precision_score(y_true, y_pred, average="macro", zero_division=0)),
        "recall_macro": float(recall_score(y_true, y_pred, average="macro", zero_division=0)),
        "f1_macro": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
    }


def train_and_eval_sklearn(
    models: List[Tuple[str, SkModel]],
    *,
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
) -> List[ModelResult]:
    results: List[ModelResult] = []
    for name, model in models:
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)
        metrics = evaluate_predictions(y_test, y_pred)
        results.append(ModelResult(name=name, model=model, metrics=metrics))
    return results


def pick_best(results: List[ModelResult], metric: str = "f1_macro") -> ModelResult:
    if not results:
        raise ValueError("No model results to choose from.")
    return sorted(results, key=lambda r: r.metrics.get(metric, float("-inf")), reverse=True)[0]


def save_joblib(obj: Any, path: str) -> None:
    dump(obj, path)


def load_joblib(path: str) -> Any:
    return load(path)

