import pandas as pd
import os

def check_csv_file(file_path):
    print(f"\nChecking file: {os.path.basename(file_path)}")
    try:
        # Try reading with different encodings
        for encoding in ['utf-8', 'utf-8-sig', 'latin1', 'cp1252']:
            try:
                # Read just first few rows
                df = pd.read_csv(file_path, nrows=5, encoding=encoding)
                print(f"Successfully read with encoding: {encoding}")
                print("\nColumns:")
                print(df.columns.tolist())
                print("\nFirst few rows:")
                print(df.head())
                return
            except UnicodeDecodeError:
                continue
            except Exception as e:
                print(f"Error with encoding {encoding}: {str(e)}")
    except Exception as e:
        print(f"Failed to read file: {str(e)}")

def main():
    data_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
    csv_files = [f for f in os.listdir(data_dir) if f.endswith('.csv')]
    
    if not csv_files:
        print("No CSV files found in data directory")
        return
        
    # Check first file in detail
    first_file = os.path.join(data_dir, csv_files[0])
    check_csv_file(first_file)

if __name__ == "__main__":
    main()
