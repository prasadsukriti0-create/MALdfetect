import pandas as pd

df = pd.read_csv('C:/Users/LENOVO/malware-detection-ml/data/PE_Header.csv')

print("Shape:",df.shape)
print("\nColumn names:")
print(df.columns.tolist())

print("\nFirst 5 rows:")
print(df.head())

print("\nType value counts:")
print(df['Type'].value_counts())

