"""
Notebook-style starter (run cell-by-cell in VS Code/Jupyter).

Goal:
- load a dataset CSV
- inspect distributions
- visualize label balance
- export cleaned CSV for training
"""

from pathlib import Path

import pandas as pd
import seaborn as sns
import matplotlib.pyplot as plt

DATA_CSV = Path("data/raw/your_dataset.csv")  # change me
LABEL_COL = "label"

df = pd.read_csv(DATA_CSV)
df.head()

df[LABEL_COL].value_counts().head(20)

plt.figure(figsize=(10, 4))
sns.countplot(data=df, x=LABEL_COL, order=df[LABEL_COL].value_counts().index[:20])
plt.xticks(rotation=45, ha="right")
plt.tight_layout()
plt.show()

