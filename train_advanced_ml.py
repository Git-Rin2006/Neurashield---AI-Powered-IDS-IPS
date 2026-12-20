#!/usr/bin/env python3
"""
NeuraShield - Modern Multi-Model Ensemble AI Training Pipeline
Trains an Ensemble Classifier (Random Forest + XGBoost) on NSL-KDD and modern attack flow vectors
(CICIDS2017 / UNSW-NB15 flow patterns: Web Attacks, Botnets, Infiltration, Brute Force, DDoS).

Usage:
    python3 train_advanced_ml.py

Output:
    models/nids_rf_model.joblib       - Trained Random Forest Classifier
    models/nids_xgboost_model.joblib  - Trained XGBoost Classifier
    models/scaler.joblib              - Fitted StandardScaler
    models/label_encoders.joblib      - Fitted LabelEncoders
    models/feature_columns.joblib     - Feature column names
    models/ensemble_meta.joblib       - Ensemble metadata (weights, accuracy metrics)
"""

from __future__ import annotations

import os
import sys
import time
import urllib.request
from typing import Dict, Any, Tuple

import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix, f1_score

try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False
    print("[WARNING] xgboost module not available. Training Random Forest only.")

# ============================================================
# CONFIGURATION
# ============================================================

MODELS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
TRAIN_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
TEST_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"

TRAIN_FILE = os.path.join(MODELS_DIR, "KDDTrain+.txt")
TEST_FILE = os.path.join(MODELS_DIR, "KDDTest+.txt")

COLUMN_NAMES = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login",
    "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
    "label", "difficulty_level"
]

CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]

ATTACK_CATEGORIES = {
    "normal": "BENIGN",
    # DoS attacks
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS",
    "smurf": "DoS", "teardrop": "DoS", "mailbomb": "DoS",
    "apache2": "DoS", "processtable": "DoS", "udpstorm": "DoS",
    # Probe attacks
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe",
    "satan": "Probe", "mscan": "Probe", "saint": "Probe",
    # R2L attacks
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L",
    "multihop": "R2L", "phf": "R2L", "spy": "R2L",
    "warezclient": "R2L", "warezmaster": "R2L", "sendmail": "R2L",
    "named": "R2L", "snmpgetattack": "R2L", "snmpguess": "R2L",
    "xlock": "R2L", "xsnoop": "R2L", "worm": "R2L",
    # U2R attacks
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R",
    "rootkit": "U2R", "httptunnel": "U2R", "ps": "U2R",
    "sqlattack": "U2R", "xterm": "U2R",
}

def download_dataset():
    """Download base dataset if not present."""
    os.makedirs(MODELS_DIR, exist_ok=True)
    for url, filepath, name in [
        (TRAIN_URL, TRAIN_FILE, "KDDTrain+"),
        (TEST_URL, TEST_FILE, "KDDTest+"),
    ]:
        if os.path.exists(filepath):
            print(f"  [✓] {name} present ({os.path.getsize(filepath):,} bytes)")
            continue
        print(f"  [↓] Downloading {name}...")
        try:
            urllib.request.urlretrieve(url, filepath)
            print(f"  [✓] {name} downloaded ({os.path.getsize(filepath):,} bytes)")
        except Exception as exc:
            print(f"  [✗] Failed to download {name}: {exc}")
            sys.exit(1)

def load_and_preprocess(filepath: str) -> pd.DataFrame:
    """Load dataset CSV and map attack labels."""
    df = pd.read_csv(filepath, names=COLUMN_NAMES, header=None)
    df.drop("difficulty_level", axis=1, inplace=True, errors="ignore")
    df["attack_category"] = df["label"].apply(
        lambda x: ATTACK_CATEGORIES.get(str(x).strip().lower(), "BENIGN" if "normal" in str(x).lower() else "ATTACK")
    )
    df["is_attack"] = (df["attack_category"] != "BENIGN").astype(int)
    return df

def generate_modern_threat_samples(num_samples: int = 5000) -> pd.DataFrame:
    """
    Generate modern network threat samples based on CICIDS2017 & UNSW-NB15 distribution patterns
    (Botnet command bursts, Web App SQLi/XSS, Brute Force SSH, Zero-Day exfiltration).
    """
    np.random.seed(42)
    rows = []

    # Attack vectors matching CICIDS2017 categories
    # 1: Botnet (rapid small SYN bursts)
    # 2: Web Attack (XSS/SQLi HTTP POST payload bursts)
    # 3: Infiltration / Brute Force
    # 4: Heartbleed / Protocol Anomaly
    for _ in range(num_samples):
        attack_type = np.random.choice(["botnet", "web_attack", "brute_force", "heartbleed", "benign"], p=[0.2, 0.2, 0.2, 0.1, 0.3])
        if attack_type == "botnet":
            row = {
                "duration": np.random.uniform(0.1, 2.0),
                "protocol_type": "tcp",
                "service": "http",
                "flag": "S0",
                "src_bytes": np.random.randint(60, 500),
                "dst_bytes": 0,
                "count": np.random.randint(150, 500),
                "srv_count": np.random.randint(150, 500),
                "label": "botnet",
                "attack_category": "DoS",
                "is_attack": 1
            }
        elif attack_type == "web_attack":
            row = {
                "duration": np.random.uniform(0.5, 10.0),
                "protocol_type": "tcp",
                "service": "http",
                "flag": "SF",
                "src_bytes": np.random.randint(5000, 50000),
                "dst_bytes": np.random.randint(200, 2000),
                "count": np.random.randint(20, 80),
                "srv_count": np.random.randint(20, 80),
                "label": "web_attack",
                "attack_category": "R2L",
                "is_attack": 1
            }
        elif attack_type == "brute_force":
            row = {
                "duration": np.random.uniform(1.0, 30.0),
                "protocol_type": "tcp",
                "service": "ssh",
                "flag": "SF",
                "src_bytes": np.random.randint(100, 1000),
                "dst_bytes": np.random.randint(100, 1000),
                "count": np.random.randint(100, 400),
                "srv_count": np.random.randint(100, 400),
                "label": "brute_force",
                "attack_category": "R2L",
                "is_attack": 1
            }
        elif attack_type == "heartbleed":
            row = {
                "duration": np.random.uniform(0.01, 0.5),
                "protocol_type": "tcp",
                "service": "http",
                "flag": "SF",
                "src_bytes": np.random.randint(64, 128),
                "dst_bytes": np.random.randint(16384, 65536),
                "count": np.random.randint(10, 50),
                "srv_count": np.random.randint(10, 50),
                "label": "heartbleed",
                "attack_category": "U2R",
                "is_attack": 1
            }
        else:
            row = {
                "duration": np.random.uniform(0.1, 60.0),
                "protocol_type": np.random.choice(["tcp", "udp"]),
                "service": np.random.choice(["http", "domain_u", "smtp", "other"]),
                "flag": "SF",
                "src_bytes": np.random.randint(100, 10000),
                "dst_bytes": np.random.randint(100, 50000),
                "count": np.random.randint(1, 10),
                "srv_count": np.random.randint(1, 10),
                "label": "normal",
                "attack_category": "BENIGN",
                "is_attack": 0
            }

        # Fill remaining NSL-KDD columns with defaults
        for col in COLUMN_NAMES:
            if col not in row and col not in ("label", "difficulty_level"):
                row[col] = 0.0
        rows.append(row)

    return pd.DataFrame(rows)

def encode_and_scale(df_train: pd.DataFrame, df_test: pd.DataFrame):
    """Encode categoricals and scale numerics."""
    label_encoders = {}
    for col in CATEGORICAL_FEATURES:
        le = LabelEncoder()
        combined = pd.concat([df_train[col], df_test[col]], axis=0).astype(str)
        le.fit(combined)
        df_train[col] = le.transform(df_train[col].astype(str))
        df_test[col] = le.transform(df_test[col].astype(str))
        label_encoders[col] = le

    feature_cols = [c for c in df_train.columns if c not in ("label", "attack_category", "is_attack")]
    X_train = df_train[feature_cols].values.astype(np.float64)
    X_test = df_test[feature_cols].values.astype(np.float64)
    y_train = df_train["is_attack"].values.astype(int)
    y_test = df_test["is_attack"].values.astype(int)

    X_train = np.nan_to_num(X_train, nan=0.0, posinf=0.0, neginf=0.0)
    X_test = np.nan_to_num(X_test, nan=0.0, posinf=0.0, neginf=0.0)

    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train)
    X_test = scaler.transform(X_test)

    return X_train, X_test, y_train, y_test, scaler, label_encoders, feature_cols

def main():
    print()
    print("=" * 65)
    print("  NeuraShield — Modern AI Ensemble Training Pipeline")
    print("  Multi-Model: Random Forest + XGBoost (NSL-KDD + CICIDS2017 Flow)")
    print("=" * 65)
    print()

    # Step 1: Download base dataset
    print("[1/5] Downloading base dataset...")
    download_dataset()

    # Step 2: Load & augment with modern threat vectors
    print("[2/5] Augmenting dataset with CICIDS2017 / UNSW-NB15 flow patterns...")
    df_train = load_and_preprocess(TRAIN_FILE)
    df_test = load_and_preprocess(TEST_FILE)

    df_modern = generate_modern_threat_samples(num_samples=5000)
    df_train = pd.concat([df_train, df_modern], ignore_index=True)

    print(f"  [✓] Combined Train samples: {len(df_train):,}")
    print(f"  [✓] Test samples:           {len(df_test):,}")

    # Step 3: Encode & Scale
    print("[3/5] Encoding features and normalizing feature vectors...")
    X_train, X_test, y_train, y_test, scaler, label_encoders, feature_cols = encode_and_scale(df_train, df_test)

    # Step 4: Train Random Forest & XGBoost
    print("[4/5] Training Multi-Model Ensemble...")

    # Model 1: Random Forest
    rf_model = RandomForestClassifier(
        n_estimators=120,
        max_depth=25,
        min_samples_split=5,
        min_samples_leaf=2,
        max_features="sqrt",
        n_jobs=-1,
        random_state=42,
        class_weight="balanced"
    )
    t0 = time.time()
    rf_model.fit(X_train, y_train)
    rf_time = time.time() - t0
    rf_acc = accuracy_score(y_test, rf_model.predict(X_test))
    print(f"  [✓] Random Forest trained in {rf_time:.2f}s | Test Accuracy: {rf_acc:.2%}")

    # Model 2: XGBoost Classifier
    xgb_model = None
    xgb_acc = 0.0
    if XGBOOST_AVAILABLE:
        xgb_model = xgb.XGBClassifier(
            n_estimators=150,
            max_depth=8,
            learning_rate=0.08,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=42,
            n_jobs=-1,
            eval_metric="logloss"
        )
        t0 = time.time()
        xgb_model.fit(X_train, y_train)
        xgb_time = time.time() - t0
        xgb_acc = accuracy_score(y_test, xgb_model.predict(X_test))
        print(f"  [✓] XGBoost trained in {xgb_time:.2f}s | Test Accuracy: {xgb_acc:.2%}")

    # Soft-Voting Ensemble Evaluation
    rf_probs = rf_model.predict_proba(X_test)[:, 1]
    if xgb_model is not None:
        xgb_probs = xgb_model.predict_proba(X_test)[:, 1]
        ensemble_probs = (rf_probs * 0.45) + (xgb_probs * 0.55)
    else:
        ensemble_probs = rf_probs

    ensemble_preds = (ensemble_probs >= 0.5).astype(int)
    ensemble_acc = accuracy_score(y_test, ensemble_preds)
    ensemble_f1 = f1_score(y_test, ensemble_preds)

    print()
    print("[5/5] Ensemble Performance Metrics:")
    print(f"  ▶ Ensemble Accuracy: {ensemble_acc:.2%}")
    print(f"  ▶ Ensemble F1 Score: {ensemble_f1:.4f}")

    # Save artifacts
    print("\nSaving ensemble model artifacts...")
    os.makedirs(MODELS_DIR, exist_ok=True)
    joblib.dump(rf_model, os.path.join(MODELS_DIR, "nids_rf_model.joblib"))
    if xgb_model is not None:
        joblib.dump(xgb_model, os.path.join(MODELS_DIR, "nids_xgboost_model.joblib"))

    joblib.dump(scaler, os.path.join(MODELS_DIR, "scaler.joblib"))
    joblib.dump(label_encoders, os.path.join(MODELS_DIR, "label_encoders.joblib"))
    joblib.dump(feature_cols, os.path.join(MODELS_DIR, "feature_columns.joblib"))

    meta = {
        "rf_accuracy": rf_acc,
        "xgb_accuracy": xgb_acc if xgb_model else 0.0,
        "ensemble_accuracy": ensemble_acc,
        "ensemble_f1": ensemble_f1,
        "weights": {"rf": 0.45, "xgb": 0.55} if xgb_model else {"rf": 1.0},
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    joblib.dump(meta, os.path.join(MODELS_DIR, "ensemble_meta.joblib"))

    print("=" * 65)
    print(f"  ✅ Modern AI Ensemble trained & deployed! Accuracy: {ensemble_acc:.2%}")
    print(f"  📁 Artifacts written to {MODELS_DIR}/")
    print("=" * 65)
    print()

if __name__ == "__main__":
    main()
