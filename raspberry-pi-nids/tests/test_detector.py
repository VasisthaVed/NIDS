import pandas as pd
import glob
import os

def merge_datasets():
    # Define the data folder containing all CSV files
    data_folder = "data"
    
    # Specifically list the CIC-IDS-2017 files we want to merge
    target_files = [
        "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        "Friday-WorkingHours-Morning.pcap_ISCX.csv",
        "Monday-WorkingHours.pcap_ISCX.csv",
        "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
        "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
        "Tuesday-WorkingHours.pcap_ISCX.csv",
        "Wednesday-workingHours.pcap_ISCX.csv"
    ]
    
    # Initialize empty list to store dataframes
    dfs = []
    total_records = 0
    
    # Load each target CSV file
    for filename in target_files:
        file_path = os.path.join(data_folder, filename)
        if os.path.exists(file_path):
            print(f"Loading: {filename}")
            df = pd.read_csv(file_path, low_memory=False)
            total_records += len(df)
            print(f"Records in {filename}: {len(df)}")
            dfs.append(df)
        else:
            print(f"Warning: File not found - {filename}")
    
    if not dfs:
        raise ValueError("No valid CSV files found to merge!")
    
    # Merge all dataframes into one
    print("\nMerging datasets...")
    merged_df = pd.concat(dfs, ignore_index=True)
    
    # Remove duplicate rows
    initial_rows = len(merged_df)
    merged_df = merged_df.drop_duplicates()
    duplicates_removed = initial_rows - len(merged_df)
    print(f"Removed {duplicates_removed} duplicate rows")
    
    # Fill missing values with forward-fill method
    merged_df = merged_df.ffill()
    
    # Standardize column names
    merged_df.columns = merged_df.columns.str.strip()
    
    # Convert Label column to binary
    if "Label" in merged_df.columns:
        print("\nConverting labels to binary format...")
        merged_df["label"] = merged_df["Label"].astype(str).apply(
            lambda x: 0 if x.strip().upper() == "BENIGN" else 1
        )
        merged_df = merged_df.drop(columns=["Label"])
    
    # Drop unnecessary columns
    drop_columns = [
        "Flow ID", 
        "Source IP", 
        "Destination IP", 
        "Timestamp",
        "Source Port",
        "Destination Port"
    ]
    merged_df = merged_df.drop(columns=drop_columns, errors="ignore")
    
    # Additional preprocessing
    # Convert categorical columns to numeric
    categorical_columns = ["Protocol"]
    for col in categorical_columns:
        if col in merged_df.columns:
            merged_df[col] = pd.Categorical(merged_df[col]).codes
    
    # Save the final merged dataset
    final_path = os.path.join(data_folder, "final_training_data.csv")
    merged_df.to_csv(final_path, index=False)
    
    # Print summary statistics
    print(f"\n✅ Merged dataset saved as: {final_path}")
    print(f"📝 Total records after merging: {len(merged_df)}")
    print(f"🔍 Label distribution:")
    print(merged_df['label'].value_counts())
    print("\n📊 Dataset Statistics:")
    print(merged_df.describe())
    
    # Print memory usage
    memory_usage = merged_df.memory_usage(deep=True).sum() / 1024**2
    print(f"\n💾 Dataset memory usage: {memory_usage:.2f} MB")
    
    return merged_df

if __name__ == "__main__":
    try:
        print("Starting dataset merger...")
        merged_df = merge_datasets()
        print("\nDataset merger completed successfully!")
        
        # Verify data quality
        print("\nVerifying data quality...")
        print(f"Number of missing values:\n{merged_df.isnull().sum().sum()}")
        print(f"Number of features: {merged_df.shape[1]}")
        
    except Exception as e:
        print(f"Error during dataset merger: {str(e)}")