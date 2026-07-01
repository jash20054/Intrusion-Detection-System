<<<<<<< HEAD
# Intrusion Detection System (IDS) using Machine Learning

A real-world, portfolio-ready **Intrusion Detection System (IDS)** project that simulates how modern IDS/NSM pipelines:

- capture network traffic (live + PCAP),
- extract flow/traffic features,
- train and compare multiple ML models,
- run **real-time intrusion detection** with alerts,
- expose a **Flask dashboard** for live stats and detections.

> This repo is designed for a cybersecurity portfolio, internship showcase, and resume project. It emphasizes a clean structure, reproducibility, and realistic IDS workflow.

## What you get

- **Traffic ingestion**
  - Live capture (Scapy sniff)
  - PCAP parsing (Scapy `PcapReader`)
- **Feature extraction**
  - Packet features + **flow-level aggregation** (5‑tuple flows)
- **Dataset preparation**
  - Cleaning, missing-value handling
  - Categorical encoding
  - Normalization / scaling
  - Train/test split
- **ML models (baseline + deep learning)**
  - Random Forest, Decision Tree, SVM, KNN (scikit-learn)
  - Feed-forward Neural Network (TensorFlow/Keras)
- **Evaluation**
  - Accuracy, Precision, Recall, F1
  - Confusion matrix + saved plots
- **Real-time IDS**
  - Continuous capture → feature extraction → inference → alert generation
  - Attack-style labeling heuristics for demo alerts (port scan, DDoS-like burst, brute-force-like repeated connects)
- **Dashboard**
  - Flask web UI (live stats, alerts, model info)
  - JSON endpoints for charts/polling

## Repo structure

```
ids-ml/
  data/
    raw/                 # Put downloaded datasets + pcaps here (NOT tracked)
    processed/           # Prepared ML-ready datasets
    models/              # Saved models + preprocessors
  reports/
    figures/             # Confusion matrices, charts
  src/ids_ml/
    capture/             # Live capture + pcap reading
    features/            # Packet + flow features
    ml/                  # Preprocess, train, evaluate, infer
    realtime/            # Real-time IDS loop + alerting
    dashboard/           # Flask app
    utils/               # Shared helpers
  scripts/
    train.py
    evaluate.py
    realtime_ids.py
    dashboard.py
    pcap_to_features.py
  notebooks/
    01_eda_template.py   # Notebook-style script starter
  requirements.txt
  .gitignore
```

## Setup

### 1) Create a virtual environment

On Windows PowerShell:

```powershell
cd C:\Users\jash\ids-ml
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Optional (Neural Network / TensorFlow):

```powershell
pip install -r requirements-dl.txt
```

### 2) Datasets (choose one)

This repo supports training from **tabular IDS datasets** (recommended first), and also supports **PCAP → features** for demos.

- Put dataset files in `data/raw/`
- Then run training (examples below)

See `data/RAW_DATASETS.md` for dataset options + expected formats.

## Quickstart (recommended)

### A) Train & compare ML models (tabular dataset)

Example with a CSV you place in `data/raw/`:

```powershell
python scripts\train.py --data-csv data\raw\your_dataset.csv --label-col label
```

Outputs:
- saved preprocessors + best model in `data/models/`
- metrics JSON in `reports/`
- confusion matrix plot in `reports/figures/`

### A.1) Prepare common IDS datasets (NSL-KDD / UNSW-NB15 / CICIDS2017)

Convert raw downloads into a unified training CSV:

```powershell
python scripts\prepare_dataset.py --in-path data\raw\NSL-KDD\KDDTrain+.txt --dataset-type nsl-kdd --label-mode tri --out data\processed\nslkdd_train.csv
python scripts\train.py --data-csv data\processed\nslkdd_train.csv --label-col label
```

### B) Convert a PCAP into flow features (demo)

```powershell
python scripts\pcap_to_features.py --pcap data\raw\sample.pcap --out data\processed\pcap_flows.csv
```

### C) Run real-time IDS (live sniff)

> You may need admin privileges or Npcap installed to sniff on Windows.

```powershell
python scripts\realtime_ids.py --iface "Wi-Fi" --model-path data\models\best_model.joblib
```

### D) Run the dashboard

```powershell
python scripts\dashboard.py
```

Then open `http://127.0.0.1:5000`.

## Security & ethics

This project is for **defensive security learning**. Test only on networks and systems you own or have explicit permission to assess.

## Resume bullets (copy-friendly)

- Built an end-to-end **ML-based Intrusion Detection System**: packet/PCAP ingestion → flow feature extraction → model training/evaluation → real-time inference and alerting.
- Implemented and benchmarked **RF/DT/SVM/KNN + TensorFlow NN**, reporting accuracy/precision/recall/F1 and confusion matrices.
- Delivered a **Flask monitoring dashboard** with live traffic stats, protocol distribution, and alert log API.

=======
# Intrusion-Detection-System
>>>>>>> e0aa5350f4544b9af2d06931119cc9c075187cab
