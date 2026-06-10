import streamlit as st
import pandas as pd
import joblib
import base64
import os

# --------------------------------------------------
# PAGE CONFIG
# --------------------------------------------------

st.set_page_config(
    page_title="Network Attack Detection",
    page_icon="🛡️",
    layout="wide"
)

# --------------------------------------------------
# LOAD MODEL FILES
# --------------------------------------------------

model = joblib.load("network_model_ML.pkl")
encoder_proto = joblib.load("encoder_proto.sav")
encoder_service = joblib.load("encoder_service.sav")
scaler = joblib.load("scaler_DT.sav")

# --------------------------------------------------
# BACKGROUND VIDEO
# --------------------------------------------------

def add_bg_video(video_path):

    if not os.path.exists(video_path):
        st.warning(f"Video not found: {video_path}")
        return

    with open(video_path, "rb") as video:
        video_bytes = video.read()

    encoded = base64.b64encode(video_bytes).decode()

    st.markdown(
        f"""
        <style>

        .stApp {{
            background: transparent;
        }}

        #bgvideo {{
            position: fixed;
            right: 0;
            bottom: 0;
            min-width: 100%;
            min-height: 100%;
            z-index: -100;
            opacity: 0.15;
        }}

        .main {{
            background: rgba(0,0,0,0);
        }}

        </style>

        <video autoplay muted loop id="bgvideo">
            <source src="data:video/mp4;base64,{encoded}" type="video/mp4">
        </video>
        """,
        unsafe_allow_html=True
    )

# Change filename if needed
add_bg_video("assets/bg_vdo.mp4")

# --------------------------------------------------
# CUSTOM CSS
# --------------------------------------------------

st.markdown("""
<style>

html, body, [class*="css"]{
    color:white;
}

.block-container{
    padding-top:1rem;
}

.main-title{
    text-align:center;
    color:#00ff99;
    font-size:50px;
    font-weight:bold;
}

.sub-title{
    text-align:center;
    color:white;
    font-size:18px;
    margin-bottom:20px;
}

.stButton > button{
    width:100%;
    height:55px;
    background:#00ff99;
    color:black;
    font-size:20px;
    font-weight:bold;
    border-radius:10px;
    border:none;
}

.stButton > button:hover{
    background:#00cc77;
}

.result-normal{
    background:#00cc66;
    padding:25px;
    border-radius:15px;
    text-align:center;
    font-size:30px;
    font-weight:bold;
    color:white;
}

.result-attack{
    background:#ff4444;
    padding:25px;
    border-radius:15px;
    text-align:center;
    font-size:30px;
    font-weight:bold;
    color:white;
}

</style>
""", unsafe_allow_html=True)

# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

with st.sidebar:

    st.title("🛡️ Security Dashboard")

    st.markdown("### Detection Engine")

    model_active = st.toggle(
        "Power Switch",
        value=False
    )

    if model_active:

        st.markdown("""
        <div style="
            background:#00cc66;
            color:white;
            padding:4px;
            border-radius:10px;
            text-align:center;
            font-weight:bold;
            font-size:18px;
            box-shadow:0 0 20px #00cc66;">
            🟢 MODEL STATUS : ACTIVE
        </div>
        """, unsafe_allow_html=True)

        st.caption("🛡️ Intrusion Detection Engine Online")

    else:

        st.markdown("""
        <div style="
            background:#ff4444;
            color:white;
            padding:4px;
            border-radius:10px;
            text-align:center;
            font-weight:bold;
            font-size:18px;
            box-shadow:0 0 20px red;">
            🔴 MODEL STATUS : INACTIVE
        </div>
        """, unsafe_allow_html=True)

        st.caption("⚠️ Intrusion Detection Engine Offline")

    st.markdown("---")

    st.markdown("""
### About

This system predicts whether network traffic is:

✅ Normal Traffic

🚨 Attack Traffic

using Machine Learning.
""")

    st.markdown("---")

    st.info("""
Supported Features

✔ Protocol

✔ Service

✔ Packets

✔ Bytes

✔ TTL

✔ Load Metrics

✔ TCP Metrics
""")

# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.markdown(
    """
    <div class="main-title">
    🛡️ Network Attack Detection System
    </div>
    """,
    unsafe_allow_html=True
)

st.markdown(
    """
    <div class="sub-title">
    AI Powered Intrusion Detection Dashboard
    </div>
    """,
    unsafe_allow_html=True
)

# --------------------------------------------------
# INPUTS
# --------------------------------------------------

col1, col2 = st.columns(2)

with col1:

    st.subheader("📡 Traffic Information")

    dur = st.number_input("Duration", min_value=0.0)

    proto = st.selectbox(
        "Protocol",
        encoder_proto.classes_
    )

    service = st.selectbox(
        "Service",
        encoder_service.classes_
    )

    spkts = st.number_input(
        "Source Packets",
        min_value=0
    )

    dpkts = st.number_input(
        "Destination Packets",
        min_value=0
    )

    sbytes = st.number_input(
        "Source Bytes",
        min_value=0
    )

    dbytes = st.number_input(
        "Destination Bytes",
        min_value=0
    )

with col2:

    st.subheader("⚙️ Network Metrics")

    rate = st.number_input(
        "Rate",
        min_value=0.0
    )

    sttl = st.number_input(
        "Source TTL",
        min_value=0
    )

    sload = st.number_input(
        "Source Load",
        min_value=0.0
    )

    dload = st.number_input(
        "Destination Load",
        min_value=0.0
    )

    sinpkt = st.number_input(
        "Source Inter Packet Time",
        min_value=0.0
    )

    tcprtt = st.number_input(
        "TCP RTT",
        min_value=0.0
    )

    ct_srv_src = st.number_input(
        "CT_SRV_SRC",
        min_value=0
    )

# --------------------------------------------------
# PREDICT
# --------------------------------------------------

st.markdown("<br>", unsafe_allow_html=True)

predict_btn = st.button(
    "🔍 Analyze Network Traffic",
    disabled=not model_active
)
if not model_active:
    st.warning(
        "⚠️ Detection Engine is OFF. Enable the Power Switch from the Security Dashboard."
    )
if model_active:

    st.markdown("""
    <div style="
        background:#1e1e1e;
        color:#00ff99;
        padding:12px;
        border-radius:10px;
        margin-top:10px;
        text-align:center;
        font-weight:bold;">
        SYSTEM ONLINE
    </div>
    """, unsafe_allow_html=True)

else:

    st.markdown("""
    <div style="
        background:#1e1e1e;
        color:#ff4444;
        padding:12px;
        border-radius:10px;
        margin-top:10px;
        text-align:center;
        font-weight:bold;">
        SYSTEM OFFLINE
    </div>
    """, unsafe_allow_html=True)
if predict_btn:

    proto_encoded = encoder_proto.transform([proto])[0]
    service_encoded = encoder_service.transform([service])[0]

    data = pd.DataFrame([[
        dur,
        proto_encoded,
        service_encoded,
        spkts,
        dpkts,
        sbytes,
        dbytes,
        rate,
        sttl,
        sload,
        dload,
        sinpkt,
        tcprtt,
        ct_srv_src
    ]], columns=[
        'dur',
        'proto',
        'service',
        'spkts',
        'dpkts',
        'sbytes',
        'dbytes',
        'rate',
        'sttl',
        'sload',
        'dload',
        'sinpkt',
        'tcprtt',
        'ct_srv_src'
    ])

    data_scaled = scaler.transform(data)

    prediction = model.predict(data_scaled)[0]

    st.markdown("<br>", unsafe_allow_html=True)

    if prediction == 1:

        st.markdown(
            """
            <div class="result-attack">
            🚨 NETWORK ATTACK DETECTED
            </div>
            """,
            unsafe_allow_html=True
        )

    else:

        st.markdown(
            """
            <div class="result-normal">
            ✅ NORMAL NETWORK TRAFFIC
            </div>
            """,
            unsafe_allow_html=True
        )

# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.markdown("<br><br>", unsafe_allow_html=True)

st.markdown("---")

st.markdown(
    """
    <center>
        <h4>
        Network Intrusion Detection System using Machine Learning
        </h4>
    </center>
    """,
    unsafe_allow_html=True
)