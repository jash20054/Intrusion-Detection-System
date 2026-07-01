from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

from joblib import dump, load


@dataclass(frozen=True)
class SklearnArtifact:
    preprocessor: Any
    model: Any
    label_to_id: Dict[str, int]
    id_to_label: Dict[int, str]

    def predict(self, df_features) -> Any:
        X = self.preprocessor.transform(df_features)
        if hasattr(X, "todense"):
            X = X.todense()
        return self.model.predict(X)

    def predict_proba(self, df_features) -> Optional[Any]:
        X = self.preprocessor.transform(df_features)
        if hasattr(X, "todense"):
            X = X.todense()
        if hasattr(self.model, "predict_proba"):
            return self.model.predict_proba(X)
        return None


def save_sklearn_artifact(artifact: SklearnArtifact, path: str) -> None:
    dump(artifact, path)


def load_sklearn_artifact(path: str) -> SklearnArtifact:
    obj = load(path)
    if not isinstance(obj, SklearnArtifact):
        raise TypeError(f"Unexpected artifact type: {type(obj)}")
    return obj

