# MalDetect: Static PE Malware Classifier

MalDetect is a machine learning project that classifies Windows Portable Executable (PE) files into malware families using **static analysis**. Files are examined without being executed. A Random Forest model does the classification, and an interactive Streamlit dashboard presents the results.

## Highlights

- **Static analysis:** no sandbox or execution of suspicious files is needed
- **Random Forest classifier** covering 7 malware families
- **89% accuracy** on a dataset of 19,000+ samples
- **Streamlit dashboard** with Plotly visualizations
- **Feature importance analysis** showing which attributes drive the model's predictions

## Why static analysis?

Running malware to study its behaviour is slow and needs an isolated environment. Static analysis reads information from the file itself, which makes it fast and safer for first-level triage. Its limitation is that packed or obfuscated files can hide their real characteristics.

## How it works

1. **Data:** labelled PE samples from 7 malware families
2. **Features:** static attributes of each PE file
3. **Training:** a Random Forest learns to separate the families
4. **Evaluation:** performance is measured and important features are analysed
5. **Dashboard:** results and visualizations are shown in Streamlit

## Tech stack

Python, Random Forest, Streamlit, Plotly

## Getting started

```bash
git clone https://github.com/<your-username>/<repo-name>.git
cd <repo-name>
pip install -r requirements.txt
streamlit run app.py
```

## Results

| Metric | Value |
|---|---|
| Accuracy | 89% |
| Samples | 19,000+ |
| Malware families | 7 |

## Limitations

- Packed or obfuscated files may be misclassified
- The model only knows the 7 families it was trained on
- It is an academic project and not a replacement for antivirus software

## Future improvements

- Add dynamic analysis features
- Compare with gradient boosting models such as XGBoost or LightGBM
- Report per-family precision, recall and F1-score

## Author

**Sukriti**, B.Tech Computer Science and Engineering, Bhilai Institute of Technology, Raipur
