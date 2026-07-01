from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import numpy as np
import pandas as pd


def _clean_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [str(c).strip().replace(" ", "_") for c in df.columns]
    return df


def _normalize_label_values(s: pd.Series) -> pd.Series:
    return s.astype(str).str.strip()


def _map_binary_to_tri(label_s: pd.Series) -> pd.Series:
    """
    Map common binary labels to {normal, malicious}.
    """
    v = label_s.astype(str).str.strip().str.lower()
    out = pd.Series(index=label_s.index, dtype=object)
    out[v.isin(["0", "normal", "benign"])] = "normal"
    out[v.isin(["1", "attack", "malicious"])] = "malicious"
    out[out.isna()] = label_s.astype(str)
    return out


def _attack_to_tri(s: pd.Series) -> pd.Series:
    """
    Map attack strings to {normal, malicious}. Suspicious is left for user mapping if desired.
    """
    v = s.astype(str).str.strip()
    v_lower = v.str.lower()
    out = pd.Series(index=v.index, dtype=object)
    out[v_lower.isin(["normal", "benign"])] = "normal"
    out[out.isna()] = "malicious"
    return out


NSLKDD_COLS = [
    # 41 KDD features
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    # label + difficulty
    "label_raw",
    "difficulty",
]


def load_nsl_kdd_txt(path: str) -> pd.DataFrame:
    """
    NSL-KDD KDDTrain+.txt / KDDTest+.txt loader.
    Format: comma-separated, 43 columns (41 features + label + difficulty).
    """
    df = pd.read_csv(path, header=None, names=NSLKDD_COLS)
    df = _clean_columns(df)
    df["label_raw"] = _normalize_label_values(df["label_raw"])
    return df


def adapt_nsl_kdd(
    path: str,
    *,
    label_mode: str = "tri",  # "tri" or "multiclass"
) -> pd.DataFrame:
    df = load_nsl_kdd_txt(path)
    if label_mode == "multiclass":
        df["label"] = df["label_raw"].astype(str).str.rstrip(".")
    else:
        # NSL-KDD uses "normal." plus attack names with trailing dot
        raw = df["label_raw"].astype(str).str.rstrip(".")
        df["label"] = _attack_to_tri(raw)
    df = df.drop(columns=["label_raw", "difficulty"], errors="ignore")
    return df


def adapt_unsw_nb15(
    path: str,
    *,
    label_mode: str = "tri",  # "tri" or "multiclass"
) -> pd.DataFrame:
    """
    UNSW-NB15 CSV typically includes:
    - label: 0/1
    - attack_cat: category (e.g., Fuzzers, Exploits) sometimes empty for normal
    """
    df = pd.read_csv(path)
    df = _clean_columns(df)

    if "label" in df.columns and "attack_cat" in df.columns:
        if label_mode == "multiclass":
            attack = df["attack_cat"].fillna("").astype(str).str.strip()
            df["label"] = np.where(df["label"].astype(int) == 0, "normal", attack.replace({"": "attack"}))
        else:
            df["label"] = _map_binary_to_tri(df["label"])
        # keep attack_cat as feature only if multiclass off? (it leaks target).
        df = df.drop(columns=["attack_cat"], errors="ignore")
    elif "attack_cat" in df.columns:
        df["label"] = _attack_to_tri(df["attack_cat"])
        df = df.drop(columns=["attack_cat"], errors="ignore")
    else:
        raise ValueError("UNSW-NB15 adapter needs 'label' and/or 'attack_cat' columns.")

    return df


def adapt_cicids2017(
    path: str,
    *,
    label_mode: str = "tri",  # "tri" or "multiclass"
) -> pd.DataFrame:
    """
    CICIDS2017 CSVs often have label column named 'Label' or ' Label' (leading space).
    """
    df = pd.read_csv(path)
    df = _clean_columns(df)

    # find label column variants
    label_col = None
    for c in ("Label", "label", "Label_", "Label__"):
        if c in df.columns:
            label_col = c
            break
    # common normalized version of " Label"
    if label_col is None and "Label" in [str(c).strip() for c in df.columns]:
        # already handled by _clean_columns, but keep safe
        label_col = "Label"
    if label_col is None:
        # heuristic: any column ending with 'Label'
        for c in df.columns:
            if str(c).lower().endswith("label"):
                label_col = c
                break
    if label_col is None:
        raise ValueError("CICIDS2017 adapter could not find a label column (expected Label).")

    raw = _normalize_label_values(df[label_col])
    if label_mode == "multiclass":
        df["label"] = raw.astype(str)
    else:
        df["label"] = _attack_to_tri(raw)
    df = df.drop(columns=[label_col], errors="ignore")
    return df


def guess_dataset_type(path: str) -> str:
    """
    Guess dataset family from file name and columns.
    Returns: 'nsl-kdd' | 'unsw-nb15' | 'cicids2017'
    """
    p = Path(path)
    name = p.name.lower()
    if name.endswith(".txt") and ("kddtrain" in name or "kddtest" in name or "nsl" in str(p).lower()):
        return "nsl-kdd"

    if name.endswith(".csv"):
        try:
            df_head = pd.read_csv(path, nrows=5)
            cols = [str(c).strip().lower() for c in df_head.columns]
        except Exception:
            cols = []

        if "attack_cat" in cols or ("proto" in cols and "state" in cols and "service" in cols):
            return "unsw-nb15"
        if "label" in cols or " label" in cols or any(c.endswith("label") for c in cols):
            # CICIDS2017 typically has many flow features like Flow_Duration, Tot_Fwd_Pkts, etc.
            if any("flow_duration" in c for c in cols) or any("tot_fwd_pkts" in c for c in cols):
                return "cicids2017"

    # fallback
    return "cicids2017"


def adapt_any(
    path: str,
    *,
    dataset_type: Optional[str] = None,
    label_mode: str = "tri",
) -> Tuple[str, pd.DataFrame]:
    ds = dataset_type or guess_dataset_type(path)
    if ds == "nsl-kdd":
        return ds, adapt_nsl_kdd(path, label_mode=label_mode)
    if ds == "unsw-nb15":
        return ds, adapt_unsw_nb15(path, label_mode=label_mode)
    if ds == "cicids2017":
        return ds, adapt_cicids2017(path, label_mode=label_mode)
    raise ValueError(f"Unknown dataset_type: {ds}")

