import streamlit as st
import pandas as pd
import joblib
import plotly.express as px
import plotly.graph_objects as go
import pefile
from datetime import datetime

st.set_page_config(page_title="MalDetect", page_icon="🛡️", layout="wide")

MALWARE_FAMILIES = {
    0: "Benign", 1: "RedLineStealer (Info-stealer)", 2: "Downloader",
    3: "RAT (Remote Access Trojan)", 4: "Banking Trojan",
    5: "SnakeKeyLogger", 6: "Spyware"
}
FAMILY_COLORS = {
    "Benign": "#00e676", "RedLineStealer (Info-stealer)": "#ffb300",
    "Downloader": "#ffd54f", "RAT (Remote Access Trojan)": "#ff6e40",
    "Banking Trojan": "#ff3b5c", "SnakeKeyLogger": "#c774ff", "Spyware": "#ff8a5c"
}

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');
html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
#MainMenu, footer, [data-testid="stDecoration"] { visibility: hidden; }
.block-container { max-width: 1100px; padding-top: 1.5rem; }
.hero-title { font-family:'Space Grotesk',sans-serif; font-size:2.4rem; font-weight:700;
  background:linear-gradient(90deg,#00e5ff,#39ff88); -webkit-background-clip:text; -webkit-text-fill-color:transparent; margin-bottom:0;}
.hero-sub { color:#7d8998; font-size:0.95rem; margin-top:2px; margin-bottom:20px; }
.metric-card { background:#11161d; border:1px solid #1f2733; border-left:4px solid #00e5ff;
  border-radius:6px; padding:14px 18px; margin-bottom:10px; }
.metric-card .label { color:#7d8998; font-size:0.75rem; text-transform:uppercase; letter-spacing:0.06em; }
.metric-card .value { font-family:'JetBrains Mono',monospace; font-size:1.7rem; font-weight:600; color:#e6edf3; }
.verdict-banner { border-radius:6px; padding:18px 22px; display:flex; align-items:center; gap:14px; margin:14px 0; border:1px solid; }
.verdict-clean { background:rgba(0,230,118,0.08); border-color:#00e676; }
.verdict-malicious { background:rgba(255,59,92,0.08); border-color:#ff3b5c; animation:pulse 2s infinite; }
@keyframes pulse { 0%{box-shadow:0 0 0 0 rgba(255,59,92,.35);} 70%{box-shadow:0 0 0 12px rgba(255,59,92,0);} 100%{box-shadow:0 0 0 0 rgba(255,59,92,0);} }
.verdict-icon { font-size:2rem; }
.verdict-text .title { font-size:1.15rem; font-weight:700; font-family:'Space Grotesk',sans-serif; }
.verdict-clean .title { color:#00e676; } .verdict-malicious .title { color:#ff3b5c; }
.verdict-text .sub { color:#a9b4bd; font-size:0.82rem; font-family:'JetBrains Mono',monospace; }
.stButton>button, .stDownloadButton>button { background:linear-gradient(90deg,#00b8d9,#00e676); color:#06110c;
  border:none; border-radius:5px; font-weight:600; padding:0.5rem 1.2rem; }
.stTabs [data-baseweb="tab"] { background:#11161d; border-radius:5px 5px 0 0; padding:8px 16px; color:#7d8998; font-family:'JetBrains Mono',monospace; font-size:0.85rem; }
.stTabs [aria-selected="true"] { color:#00e5ff !important; border-bottom:2px solid #00e5ff; }
[data-testid="stFileUploader"] { border:1px dashed #2a3441; border-radius:8px; padding:6px; background:#0d1218; }
</style>
""", unsafe_allow_html=True)

st.markdown("<div class='hero-title'>🛡️ MalDetect</div>", unsafe_allow_html=True)
st.markdown("<div class='hero-sub'>Static PE-header malware family classifier — analyzes structure, never executes files</div>", unsafe_allow_html=True)

@st.cache_resource
def load_model():
    return joblib.load("models/malware_type_classifier.pkl"), joblib.load("models/feature_columns.pkl")

model, feature_columns = load_model()

def extract_pe_features(file_bytes, feature_columns):
    pe = pefile.PE(data=file_bytes)
    dos, fh, opt = pe.DOS_HEADER, pe.FILE_HEADER, pe.OPTIONAL_HEADER
    raw = {
        'e_magic': dos.e_magic, 'e_cblp': dos.e_cblp, 'e_cp': dos.e_cp, 'e_crlc': dos.e_crlc,
        'e_cparhdr': dos.e_cparhdr, 'e_minalloc': dos.e_minalloc, 'e_maxalloc': dos.e_maxalloc,
        'ss': dos.e_ss, 'e_sp': dos.e_sp, 'e_csum': dos.e_csum, 'e_ip': dos.e_ip, 'e_cs': dos.e_cs,
        'e_lfarlc': dos.e_lfarlc, 'e_ovno': dos.e_ovno, 'e_oemid': dos.e_oemid, 'e_oeminfo': dos.e_oeminfo,
        'e_lfanew': dos.e_lfanew, 'NumberOfSections': fh.NumberOfSections, 'TimeDateStamp': fh.TimeDateStamp,
        'PointerToSymbolTable': fh.PointerToSymbolTable, 'NumberOfSymbols': fh.NumberOfSymbols,
        'SizeOfOptionHeader': fh.SizeOfOptionalHeader, 'Characteristics': fh.Characteristics, 'Magic': opt.Magic,
        'MajorLinkerVersion': opt.MajorLinkerVersion, 'MinorLinkerVersion': opt.MinorLinkerVersion,
        'SizeOfCode': opt.SizeOfCode, 'SizeOfInitializedData': opt.SizeOfInitializedData,
        'SizeOfUninitializedData': opt.SizeOfUninitializedData, 'AddressOfEntryPoint': opt.AddressOfEntryPoint,
        'BaseOfCode': opt.BaseOfCode, 'ImageBase': opt.ImageBase, 'SectionAlignment': opt.SectionAlignment,
        'FileAlignment': opt.FileAlignment, 'MajorOperatingSystemVersion': opt.MajorOperatingSystemVersion,
        'MinorOperatingSystemVersion': opt.MinorOperatingSystemVersion, 'MajorImageVersion': opt.MajorImageVersion,
        'MinorImageVersion': opt.MinorImageVersion, 'MajorSubsystemVersion': opt.MajorSubsystemVersion,
        'MinorSubsystemVersion': opt.MinorSubsystemVersion, 'Reserved1': getattr(opt, 'Reserved1', 0),
        'SizeOfImage': opt.SizeOfImage, 'SizeOfHeaders': opt.SizeOfHeaders, 'CheckSum': opt.CheckSum,
        'Subsystem': opt.Subsystem, 'DllCharacteristics': opt.DllCharacteristics,
        'SizeOfStackReserve': opt.SizeOfStackReserve, 'SizeOfStackCommit': opt.SizeOfStackCommit,
        'SizeOfHeapReserve': opt.SizeOfHeapReserve, 'SizeOfHeapCommit': opt.SizeOfHeapCommit,
        'LoaderFlags': opt.LoaderFlags, 'NumberOfRvaAndSizes': opt.NumberOfRvaAndSizes,
    }
    return pd.DataFrame([{col: raw.get(col, 0) for col in feature_columns}])

def generate_single_report_html(filename, family, prediction, confidence):
    verdict = "MALICIOUS" if prediction != 0 else "CLEAN"
    color = "#ff3b5c" if verdict == "MALICIOUS" else "#00e676"
    return f"""<html><head><meta charset="utf-8"><style>
    body {{ font-family: Arial, sans-serif; background:#0a0e14; color:#e6edf3; padding:40px; }}
    .card {{ background:#11161d; border:1px solid #1f2733; border-radius:8px; padding:30px; max-width:600px; margin:auto; }}
    h1 {{ color:#00e5ff; }} .verdict {{ font-size:1.4rem; font-weight:bold; color:{color}; margin:20px 0; }}
    table {{ width:100%; border-collapse:collapse; margin-top:20px; }}
    td {{ padding:8px; border-bottom:1px solid #1f2733; }} .label {{ color:#7d8998; width:40%; }}
    .footer {{ margin-top:30px; font-size:0.8rem; color:#7d8998; }}
    </style></head><body><div class="card">
    <h1>🛡️ Malware Analysis Report</h1>
    <p class="label">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    <table>
      <tr><td class="label">File Name</td><td>{filename}</td></tr>
      <tr><td class="label">Predicted Family</td><td>{family}</td></tr>
      <tr><td class="label">Confidence</td><td>{confidence:.1%}</td></tr>
    </table>
    <div class="verdict">Verdict: {verdict}</div>
    <div class="footer">Note: Generated by a static ML model analyzing PE header structure only. The file was never executed. Open this file and press Ctrl+P to save as PDF if needed.</div>
    </div></body></html>"""

def generate_batch_report_html(display_df):
    rows = "".join(
        f"<tr><td>{row.get('SHA256','N/A')}</td><td>{row['Predicted_Family']}</td><td>{row['Confidence']:.1%}</td></tr>"
        for _, row in display_df.iterrows()
    )
    return f"""<html><head><meta charset="utf-8"><style>
    body {{ font-family: Arial, sans-serif; background:#0a0e14; color:#e6edf3; padding:40px; }}
    .card {{ background:#11161d; border:1px solid #1f2733; border-radius:8px; padding:30px; max-width:900px; margin:auto; }}
    h1 {{ color:#00e5ff; }}
    table {{ width:100%; border-collapse:collapse; margin-top:20px; font-size:0.85rem; }}
    th {{ text-align:left; color:#7d8998; border-bottom:1px solid #1f2733; padding:8px; }}
    td {{ padding:8px; border-bottom:1px solid #1f2733; word-break:break-all; }}
    .footer {{ margin-top:30px; font-size:0.8rem; color:#7d8998; }}
    </style></head><body><div class="card">
    <h1>🛡️ Batch Malware Analysis Report</h1>
    <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp; Total files: {len(display_df)}</p>
    <table><tr><th>SHA256</th><th>Predicted Family</th><th>Confidence</th></tr>{rows}</table>
    <div class="footer">Note: Generated by a static ML model. Open this file and press Ctrl+P to save as PDF if needed.</div>
    </div></body></html>"""

def dark_layout(fig):
    fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                       font=dict(family="Inter, sans-serif", color="#d8e1e8"))
    return fig

def verdict_banner(family, is_malicious, filename=""):
    cls = "verdict-malicious" if is_malicious else "verdict-clean"
    icon = "🚨" if is_malicious else "✅"
    title = f"THREAT DETECTED — {family}" if is_malicious else "CLEAN — No Threat Detected"
    st.markdown(f"""<div class="verdict-banner {cls}"><div class="verdict-icon">{icon}</div>
        <div class="verdict-text"><div class="title">{title}</div><div class="sub">{filename}</div></div></div>""",
        unsafe_allow_html=True)

def metric_card(label, value, color="#00e5ff"):
    st.markdown(f"""<div class="metric-card" style="border-left-color:{color}">
        <div class="label">{label}</div><div class="value">{value}</div></div>""", unsafe_allow_html=True)

def confidence_gauge(confidence, is_malicious):
    fig = go.Figure(go.Indicator(mode="gauge+number", value=confidence*100, number={'suffix': "%"},
        title={'text': "Model Confidence"},
        gauge={'axis': {'range': [0, 100]}, 'bar': {'color': "#ff3b5c" if is_malicious else "#00e676"},
               'bgcolor': "#11161d",
               'steps': [{'range': [0, 50], 'color': "#1a1f27"}, {'range': [50, 80], 'color': "#20262f"}, {'range': [80, 100], 'color': "#262d38"}]}))
    return dark_layout(fig)

with st.sidebar:
    st.markdown("### 🛡️ MalDetect")
    st.caption("Static PE Analysis Engine")
    st.divider()
    st.markdown("**Model:** `RandomForestClassifier`")
    st.markdown("**Accuracy:** 89%")
    st.markdown("**Classes:** 7 (1 benign + 6 threat families)")
    st.divider()
    st.markdown("**Detected Families**")
    for fam, color in FAMILY_COLORS.items():
        st.markdown(f"<span style='color:{color}'>●</span> {fam}", unsafe_allow_html=True)
    st.divider()
    st.caption("⚠️ Static analysis only. Files are never executed.")

tab1, tab2 = st.tabs(["📄  SINGLE FILE", "📊  BATCH SCAN"])

with tab1:
    exe_file = st.file_uploader("Upload .exe or .dll for instant static analysis", type=["exe", "dll"], key="exe")
    if exe_file is not None:
        with st.spinner("Parsing PE structure..."):
            try:
                X = extract_pe_features(exe_file.getvalue(), feature_columns)
                prediction = model.predict(X)[0]
                confidence = model.predict_proba(X).max()
                family = MALWARE_FAMILIES.get(prediction, "Unknown")
                is_malicious = prediction != 0
                verdict_banner(family, is_malicious, exe_file.name)
                st.plotly_chart(confidence_gauge(confidence, is_malicious), use_container_width=True)
                html_report = generate_single_report_html(exe_file.name, family, prediction, confidence)
                st.download_button("📄 Download HTML Report", data=html_report,
                                    file_name=f"scan_{exe_file.name}.html", mime="text/html")
            except Exception as e:
                st.warning(f"Couldn't parse this file as a valid PE executable: {e}")

with tab2:
    uploaded_file = st.file_uploader("Upload a PE_Header-style CSV", type=["csv"], key="csv")
    if uploaded_file is not None:
        df = pd.read_csv(uploaded_file)
        display_df = df.copy()
        X = df.drop(columns=[c for c in ['SHA256', 'Type'] if c in df.columns], errors='ignore').reindex(columns=feature_columns, fill_value=0)
        predictions = model.predict(X)
        probabilities = model.predict_proba(X)
        display_df['Predicted_Type'] = predictions
        display_df['Predicted_Family'] = display_df['Predicted_Type'].map(MALWARE_FAMILIES)
        display_df['Confidence'] = probabilities.max(axis=1).round(3)

        malicious_count = int((display_df['Predicted_Type'] != 0).sum())
        benign_count = len(display_df) - malicious_count

        c1, c2 = st.columns([1, 1])
        with c1:
            fig_donut = go.Figure(data=[go.Pie(labels=["Benign", "Malicious"], values=[benign_count, malicious_count],
                hole=0.65, marker=dict(colors=["#00e676", "#ff3b5c"]))])
            st.plotly_chart(dark_layout(fig_donut), use_container_width=True)
        with c2:
            metric_card("Files Scanned", len(display_df))
            metric_card("Malicious Detected", malicious_count, "#ff3b5c")
            metric_card("Avg. Confidence", f"{display_df['Confidence'].mean():.1%}", "#00e676")

        st.dataframe(display_df[[c for c in ['SHA256'] if c in display_df.columns] + ['Predicted_Type', 'Predicted_Family', 'Confidence']], use_container_width=True)

        html_report = generate_batch_report_html(display_df)
        st.download_button("📄 Download HTML Report", data=html_report, file_name="batch_scan_report.html", mime="text/html")

        fam_counts = display_df['Predicted_Family'].value_counts().reset_index()
        fam_counts.columns = ['Family', 'Count']
        fig_bar = px.bar(fam_counts, x='Family', y='Count', color='Family', color_discrete_map=FAMILY_COLORS, text='Count')
        fig_bar.update_traces(textposition='outside')
        fig_bar.update_layout(showlegend=False, xaxis_tickangle=-30)
        st.plotly_chart(dark_layout(fig_bar), use_container_width=True)

st.divider()
st.caption("Random Forest Classifier · Static PE header analysis · Built for educational cybersecurity research")