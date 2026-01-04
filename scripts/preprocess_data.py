import pandas as pd
import numpy as np
from pathlib import Path
import sys
sys.path.append('src')
ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
sys.path.insert(0, str(SRC_DIR))
ROOT_DIR = Path(__file__).resolve().parents[1]
DATA_RAW_DIR = ROOT_DIR / "scripts" / "data" / "raw"
DATA_PROCESSED_DIR = ROOT_DIR / "scripts" / "data" / "processed"
DATA_MODELS_DIR = ROOT_DIR / "scripts" / "data" / "models"


from ml_modules.preprocessing.advance_feature_extractor import AdvancedHTTPFeatureExtractor
from ml_modules.preprocessing.complete_feature_extractor import CompleteFeatureExtractor
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
import joblib
print("ROOT_DIR:", ROOT_DIR)
print("DATA_RAW_DIR:", DATA_RAW_DIR)
print("Files found:", list(DATA_RAW_DIR.glob("*.csv")))
import inspect
print("IMPORTED FROM:")
print(inspect.getfile(CompleteFeatureExtractor))
print("METHODS:")
print([m for m in dir(CompleteFeatureExtractor) if "extract" in m])
print("extract_features_batch exists:",
      hasattr(CompleteFeatureExtractor, "extract_features_batch"))


def load_all_datasets():
    """Load and combine all available datasets"""
    print("Loading datasets...")
    
    datasets = []
    
    # Load synthetic data
    for name in ['train', 'val', 'test']:
        path = Path(f"data/raw/synthetic_traffic_{name}.csv")
        if path.exists():
            df = pd.read_csv(path)
            df['source'] = f'synthetic_{name}'
            datasets.append(df)
            print(f"  ✓ Loaded {len(df)} from {path.name}")
            
    
    # Load CSIC parsed data
    csic_path = Path("data/raw/csic_parsed.csv")
    if csic_path.exists():
        df = pd.read_csv(csic_path)
        df['source'] = 'csic'
        datasets.append(df)
        print(f"  ✓ Loaded {len(df)} from {csic_path.name}")
    
    if not datasets:
        print("No datasets found! Run data generation scripts first.")
        return None
    
    # Combine all datasets
    combined_df = pd.concat(datasets, ignore_index=True)
    print(f"\nTotal records: {len(combined_df)}")
    
    return combined_df

def preprocess_pipeline():
    """Complete preprocessing pipeline"""
    
    # Load data
    df = load_all_datasets()
    if df is None:
        return
    
    print("\n" + "="*70)
    print("Feature Extraction")
    print("="*70)
    
    # Extract features
    extractor = AdvancedHTTPFeatureExtractor()
    features_df = extractor.extract_features_batch(df)
    
    # Add labels
    features_df['label'] = df['label'].values
    features_df['label_binary'] = (df['label'] == 'attack').astype(int)
    
    # Save raw features
    features_path = Path("data/processed/features_raw.csv")
    features_df.to_csv(features_path, index=False)
    print(f"\n✓ Saved raw features to {features_path}")
    
    print("\n" + "="*70)
    print("Data Splitting")
    print("="*70)
    
    # Separate features and labels
    X = features_df.drop(['label', 'label_binary'], axis=1)
    y = features_df['label_binary']
    
    # Train-validation-test split
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )
    
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
    )
    
    print(f"Training set:   {len(X_train)} samples ({y_train.sum()} attacks)")
    print(f"Validation set: {len(X_val)} samples ({y_val.sum()} attacks)")
    print(f"Test set:       {len(X_test)} samples ({y_test.sum()} attacks)")
    
    print("\n" + "="*70)
    print("Feature Scaling")
    print("="*70)
    
    # Standardize features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)
    X_test_scaled = scaler.transform(X_test)
    
    # Save scaler
    scaler_path = Path("data/models/scaler.pkl")
    scaler_path.parent.mkdir(exist_ok=True)
    joblib.dump(scaler, scaler_path)
    print(f"✓ Saved scaler to {scaler_path}")
    
    # Save processed datasets
    processed_dir = Path("data/processed")
    processed_dir.mkdir(exist_ok=True)
    
    # Save as numpy arrays for efficiency
    np.save(processed_dir / "X_train.npy", X_train_scaled)
    np.save(processed_dir / "X_val.npy", X_val_scaled)
    np.save(processed_dir / "X_test.npy", X_test_scaled)
    np.save(processed_dir / "y_train.npy", y_train.values)
    np.save(processed_dir / "y_val.npy", y_val.values)
    np.save(processed_dir / "y_test.npy", y_test.values)
    
    # Also save feature names
    feature_names = X.columns.tolist()
    pd.DataFrame({'feature_name': feature_names}).to_csv(
        processed_dir / "feature_names.csv", index=False
    )
    
    print(f"✓ Saved processed datasets to {processed_dir}")
    
    print("\n" + "="*70)
    print("Dataset Summary")
    print("="*70)
    print(f"Number of features: {X_train_scaled.shape[1]}")
    print(f"Training samples:   {X_train_scaled.shape[0]}")
    print(f"Validation samples: {X_val_scaled.shape[0]}")
    print(f"Test samples:       {X_test_scaled.shape[0]}")
    print("\nClass distribution:")
    print(f"  Training   - Normal: {len(y_train)-y_train.sum()}, Attack: {y_train.sum()}")
    print(f"  Validation - Normal: {len(y_val)-y_val.sum()}, Attack: {y_val.sum()}")
    print(f"  Test       - Normal: {len(y_test)-y_test.sum()}, Attack: {y_test.sum()}")
    
    print("\n✓ Preprocessing complete!")


def preprocess_complete_pipeline():


    print("\n" + "="*70)
    print("SENTINEL-AI: Complete Preprocessing Pipeline")
    print("="*70)
    
    # Load all datasets
    print("\n1. Loading datasets...")
    datasets = []
    
    for name in ['train', 'val', 'test']:
        # path = Path(f"data/raw/synthetic_traffic_{name}.csv")
        path = DATA_RAW_DIR / f"synthetic_traffic_{name}.csv"
        if path.exists():
            df = pd.read_csv(path)
            df['source'] = f'synthetic_{name}'
            datasets.append(df)
            print(f"   ✓ {path.name}: {len(df)} records")
    
    if not datasets:
        print("No datasets found!")
        return
    
    combined_df = pd.concat(datasets, ignore_index=True)
    print(f"\n   Total records: {len(combined_df)}")
    print(f"   Normal: {len(combined_df[combined_df['label']=='normal'])}")
    print(f"   Attack: {len(combined_df[combined_df['label']=='attack'])}")
    
    # Extract features
    print("\n2. Extracting features...")
    geoip_path = Path("data/geoip/GeoLite2-City.mmdb")
    extractor = CompleteFeatureExtractor(
        geoip_db_path=geoip_path if geoip_path.exists() else None
    )
    
    features_df = extractor.extract_features_batch(combined_df)
    
    # Add labels
    features_df['label'] = combined_df['label'].values
    features_df['label_binary'] = (combined_df['label'] == 'attack').astype(int)
    
    # Save raw features
    raw_features_path = Path("data/processed/features_complete.csv")
    raw_features_path.parent.mkdir(exist_ok=True, parents=True)
    features_df.to_csv(raw_features_path, index=False)
    print(f"\n   ✓ Saved raw features: {raw_features_path}")
    print(f"     Features: {len(features_df.columns)-2}")  # -2 for label columns
    
    # Split data
    print("\n3. Splitting data...")
    X = features_df.drop(['label', 'label_binary'], axis=1)
    y = features_df['label_binary']
    
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )
    
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
    )
    
    print(f"   Training:   {len(X_train)} ({y_train.sum()} attacks)")
    print(f"   Validation: {len(X_val)} ({y_val.sum()} attacks)")
    print(f"   Test:       {len(X_test)} ({y_test.sum()} attacks)")
    
    # Scale features
    print("\n4. Scaling features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)
    X_test_scaled = scaler.transform(X_test)
    
    # Save everything
    print("\n5. Saving processed data...")
    processed_dir = Path("data/processed")
    
    np.save(processed_dir / "X_train.npy", X_train_scaled)
    np.save(processed_dir / "X_val.npy", X_val_scaled)
    np.save(processed_dir / "X_test.npy", X_test_scaled)
    np.save(processed_dir / "y_train.npy", y_train.values)
    np.save(processed_dir / "y_val.npy", y_val.values)
    np.save(processed_dir / "y_test.npy", y_test.values)
    
    # Save scaler and feature names
    joblib.dump(scaler, Path("data/models/scaler.pkl"))
    pd.DataFrame({'feature_name': X.columns.tolist()}).to_csv(
        processed_dir / "feature_names.csv", index=False
    )
    
    print(f"   ✓ Saved to {processed_dir}")
    
    print("\n" + "="*70)
    print("✓ Preprocessing Complete!")
    print("="*70)
    print(f"Features: {X_train_scaled.shape[1]}")
    print(f"Training samples: {X_train_scaled.shape[0]}")
    print(f"\nReady for model training!")


if __name__ == "__main__":
    preprocess_complete_pipeline()


# Check processed data
import numpy as np
from pathlib import Path

for name in ['X_train', 'X_val', 'X_test', 'y_train', 'y_val', 'y_test']:
    path = Path(f"data/processed/{name}.npy")
    if path.exists():
        data = np.load(path)
        print(f"  {name}: {data.shape}")
