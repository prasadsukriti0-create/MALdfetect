import pandas as pd
df = pd.read_csv('C:/Users/LENOVO/malware-detection-ml/data/PE_Header.csv')
df.sample(20, random_state=1).to_csv('../data/sample_test.csv', index=False)
print("Saved sample_test.csv")