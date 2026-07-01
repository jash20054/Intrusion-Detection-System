## Datasets (recommended)

You can train models using any of these popular IDS datasets (download separately):

- **CICIDS2017**
- **NSL-KDD**
- **UNSW-NB15**

### Where to put files

Place raw datasets in:

`data/raw/`

Examples:

- `data/raw/NSL-KDD/KDDTrain+.txt`
- `data/raw/UNSW-NB15/UNSW_NB15_training-set.csv`
- `data/raw/CICIDS2017/Wednesday-workingHours.pcap_ISCX.csv`

### Expected training format for `scripts/train.py`

The trainer expects a **single CSV** with:

- **one label column** (default: `label`) representing classes:
  - `normal`
  - `malicious`
  - `suspicious` (optional; can be mapped from attacks or generated via heuristics)
- other columns are features (numeric or categorical)

If your dataset uses many attack labels (e.g., `DoS`, `PortScan`, `Bot`), you can:

- keep them and set `--multiclass` to train multi-class directly, or
- map them to {normal, malicious, suspicious} using `--label-map-json`.

## One-command dataset preparation (recommended)

This repo includes adapters to convert common datasets into a unified CSV.

### NSL-KDD

Input example:
- `data/raw/NSL-KDD/KDDTrain+.txt`

Convert:

```powershell
python scripts\prepare_dataset.py --in-path data\raw\NSL-KDD\KDDTrain+.txt --dataset-type nsl-kdd --label-mode tri --out data\processed\nslkdd_train.csv
```

### UNSW-NB15

Input example:
- `data/raw/UNSW-NB15/UNSW_NB15_training-set.csv`

Convert:

```powershell
python scripts\prepare_dataset.py --in-path data\raw\UNSW-NB15\UNSW_NB15_training-set.csv --dataset-type unsw-nb15 --label-mode tri --out data\processed\unsw_train.csv
```

### CICIDS2017

Input example:
- `data/raw/CICIDS2017/Wednesday-workingHours.pcap_ISCX.csv`

Convert:

```powershell
python scripts\prepare_dataset.py --in-path data\raw\CICIDS2017\Wednesday-workingHours.pcap_ISCX.csv --dataset-type cicids2017 --label-mode tri --out data\processed\cicids_train.csv
```

