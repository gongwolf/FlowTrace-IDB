import pandas as pd
import os
import glob

import os
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

import config

DATASET = config.CICDDOS2019
DATASET.csv_dir.mkdir(parents=True, exist_ok=True)


folder_1 = DATASET.csv_dir / "01-12"
folder_2 = DATASET.csv_dir / "03-11"

# Define folders containing CSV parts
all_folders = [folder_1, folder_2]
all_csv_files = []

for folder in all_folders:
    # Use glob to find all files ending in .csv in the current folder
    # os.path.join creates a platform-independent path (e.g., '1/*.csv')
    csv_files_in_folder = glob.glob(os.path.join(folder, "*.csv"))
    all_csv_files.extend(csv_files_in_folder)
    
print(f"Found {len(all_csv_files)} CSV files to combine.") 

all_dataframes=[]

# Iterate through all found CSV files and load them
for file in all_csv_files:
    try:
        # Read the current CSV file into a DataFrame
        df = pd.read_csv(file, low_memory=False)
        # Add the DataFrame to our list
        all_dataframes.append(df)
        print(f"Successfully read {file}")
    except Exception as e:
        print(f"Could not read file {file}. Error: {e}")

output_file_name = DATASET.public_flow_csv

if all_dataframes:
    # pd.concat takes a list of DataFrames and stacks them on top of each other
    # ignore_index=True resets the row index for the new combined DataFrame
    combined_df = pd.concat(all_dataframes, ignore_index=True)

    # --- Step 4: Export to a new CSV file ---
    # index=False prevents pandas from writing the DataFrame index as a column
    combined_df.to_csv(output_file_name, index=False)
    
    print(f"\nSuccess! All files have been combined into '{output_file_name}'.")
else:
    print("\nNo CSV files were found to combine.")
