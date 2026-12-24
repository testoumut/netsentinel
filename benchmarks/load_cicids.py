import numpy as np
import pandas as pd

CICIDS_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "SYN Flag Count",
    "FIN Flag Count",
    "Average Packet Size",
]


def load_and_clean_cicids(csv_path: str, max_rows: int = 50000, seed: int = 42) -> pd.DataFrame:
    """Load CIC-IDS2017 CSV, strip whitespace, clean Inf/NaN values, and binarize labels."""
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = df.columns.str.strip()

    missing = [col for col in CICIDS_FEATURES + ["Label"] if col not in df.columns]
    if missing:
        raise ValueError(f"Missing expected CIC-IDS2017 columns: {missing}")

    df = df[CICIDS_FEATURES + ["Label"]].copy()

    for col in CICIDS_FEATURES:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)

    df["label"] = (df["Label"].str.strip().str.upper() != "BENIGN").astype(int)
    df.drop(columns=["Label"], inplace=True)

    if max_rows and len(df) > max_rows:
        df = (
            df.groupby("label", group_keys=False)
            .sample(frac=max_rows / len(df), random_state=seed)
            .reset_index(drop=True)
        )

    return df
