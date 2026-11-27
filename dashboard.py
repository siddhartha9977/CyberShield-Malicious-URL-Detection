import re, ipaddress, json, csv, io
from pathlib import Path
from urllib.parse import urlparse
from datetime import datetime
import numpy as np
import pandas as pd
import joblib
import streamlit as st
import plotly.graph_objects as go
import plotly.express as px

BASE=Path(__file__).resolve().parent
FEATURES=['URL length','HTTPS present','IP address host','@ symbol','Hyphen count','Subdomain count','Suspicious word count','Digit count','Special character count','URL shortener']
WORDS=['login','verify','account','update','secure','password','bank','free','prize','wallet','confirm','urgent','signin']
SHORT=['bit.ly','tinyurl.com','t.co','goo.gl','is.gd']
def extract(url):
    raw=url.strip(); normalized=raw if '://' in raw else 'http://'+raw
    p=urlparse(normalized); host=(p.hostname or '').lower()
    try: ipaddress.ip_address(host); is_ip=1
    except ValueError: is_ip=0
    return [len(raw),int(p.scheme.lower()=='https'),is_ip,int('@' in raw),raw.count('-'),max(0,len(host.split('.'))-2),sum(w in raw.lower() for w in WORDS),sum(c.isdigit() for c in raw),sum(c in '@?&=%_' for c in raw),int(host in SHORT)]

st.set_page_config(page_title='Explainable AI-Based Fraudulent Website Detection and Risk Analysis System',page_icon='🛡️',layout='wide',initial_sidebar_state='expanded')
st.markdown('''<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html,body,[class*="css"],.stApp{font-family:Inter,sans-serif} .stApp{background:#08111f;color:#e8f0fc}
[data-testid="stSidebar"]{background:#0c182a;border-right:1px solid #24354d}
[data-testid="stMetric"]{background:#101f34;border:1px solid #273c55;border-radius:15px;padding:16px}
[data-testid="stMetricValue"]{color:#f4f8ff;font-weight:800}
h1,h2,h3{letter-spacing:-.025em} .hero{background:linear-gradient(115deg,#102a4c,#0c1a2d 75%);border:1px solid #274d74;padding:28px;border-radius:20px;margin-bottom:22px}
.hero h1{font-size:clamp(23px,3vw,35px);color:#f5faff;margin:0 0 8px}.hero p{color:#a9c3dc;margin:0}
.panel{background:#101f34;border:1px solid #273c55;border-radius:16px;padding:20px;margin:10px 0}
.small{color:#9bb1ca;font-size:13px}.risk{font-size:48px;font-weight:800;letter-spacing:-2px}
div.stButton>button[kind="primary"]{background:linear-gradient(100deg,#0b83d6,#2c68e8);border:0;border-radius:11px;font-weight:700}
[data-testid="stDataFrame"]{border-radius:12px}
</style>''',unsafe_allow_html=True)

st.sidebar.markdown('## 🛡️ AI Security Console')
st.sidebar.caption('Fraudulent Website Detection & Risk Analysis')
page=st.sidebar.radio('NAVIGATION',['🔎 URL Scanner','📈 Model Analytics','🕘 Scan History','ℹ️ About Project'])
st.sidebar.divider()
st.sidebar.success('● Local ML inference')
st.sidebar.caption('Random Forest • 10 URL indicators • UCI PhiUSIIL')
st.sidebar.caption('Academic research prototype — not a live security guarantee.')

st.markdown('<div class="hero"><h1>Explainable AI-Based Fraudulent Website Detection and Risk Analysis System</h1><p>Machine Learning Security Dashboard · URL Intelligence · Explainable Model Analytics</p></div>',unsafe_allow_html=True)
cache=BASE/'real_url_model.joblib'; results=BASE/'REAL_DATASET_RESULTS.json'
if not cache.exists() or not results.exists():
    st.error('Trained model files not found. Place dashboard.py in the SAME folder as real_app.py and run real_app.py once to generate real_url_model.joblib and REAL_DATASET_RESULTS.json.')
    st.stop()
@st.cache_resource
def load_model(path,mtime): return joblib.load(path)['model']
model=load_model(str(cache),cache.stat().st_mtime)
report=json.loads(results.read_text(encoding='utf-8'))
metrics=report['metrics']; cm=np.array(report['confusion_matrix_rows_actual_cols_predicted'])

if 'history' not in st.session_state: st.session_state.history=[]

if page=='🔎 URL Scanner':
    st.subheader('Live URL Security Scanner')
    with st.form('scanner'):
        url=st.text_input('Website address',value='http://secure-bank-update-101.example.test/verify/login?id=12345',placeholder='https://example.com')
        scan=st.form_submit_button('🔎 Analyze Website',type='primary',use_container_width=True)
    if scan:
        u=url.strip(); parsed=urlparse(u if '://' in u else 'http://'+u)
        if not u or '.' not in (parsed.hostname or ''):
            st.error('Enter a valid website address with a domain.')
        else:
            feat=extract(u); score=float(model.predict_proba(np.asarray([feat],dtype=np.float32))[0][1]); suspicious=score>=.5
            st.session_state.last={'url':u,'features':feat,'score':score,'time':datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
            st.session_state.history.insert(0,st.session_state.last.copy())
    if 'last' in st.session_state:
        last=st.session_state.last; score=last['score']; suspicious=score>=.5; feat=last['features']
        c1,c2=st.columns([1,1.3])
        with c1:
            label='SUSPICIOUS' if suspicious else 'LIKELY LEGITIMATE'; color='#fb7185' if suspicious else '#34d399'
            st.markdown(f'<div class="panel"><div class="small">CLASSIFICATION RESULT</div><h2 style="color:{color};margin:12px 0">{label}</h2><div class="risk" style="color:{color}">{score*100:.1f}%</div><div class="small">Model suspicious-class score · not a verified risk probability</div></div>',unsafe_allow_html=True)
            fig=go.Figure(go.Indicator(mode='gauge+number',value=score*100,number={'suffix':'%'},gauge={'axis':{'range':[0,100]},'bar':{'color':color},'bgcolor':'#182d47','steps':[{'range':[0,50],'color':'#133c3c'},{'range':[50,100],'color':'#4a2034'}]}))
            fig.update_layout(height=250,margin=dict(l=20,r=20,t=30,b=10),paper_bgcolor='#101f34',font_color='#e8f0fc')
            st.plotly_chart(fig,use_container_width=True)
        with c2:
            st.markdown('#### Extracted URL Indicators')
            df=pd.DataFrame({'Feature':FEATURES,'Extracted value':feat})
            st.dataframe(df,hide_index=True,use_container_width=True,height=385)
        st.markdown('#### Live URL Feature Profile')
        display_names=['URL length','HTTPS absent','IP address host','@ symbol','Hyphen count','Subdomain count','Suspicious words','Digit count','Special characters','URL shortener']
        values=[feat[0],1-feat[1],*feat[2:]]
        fig=px.bar(x=values,y=display_names,orientation='h',labels={'x':'Raw feature value (different scales)','y':''},color=values,color_continuous_scale=['#38bdf8','#6366f1'])
        fig.update_layout(height=410,paper_bgcolor='#101f34',plot_bgcolor='#101f34',font_color='#d8e7f6',coloraxis_showscale=False,yaxis={'categoryorder':'total ascending'},margin=dict(l=10,r=20,t=15,b=25))
        st.plotly_chart(fig,use_container_width=True)
        st.info('The live feature profile changes for each URL. The global feature-importance chart does NOT explain the causes of this individual prediction.')
        data={'url':last['url'],'timestamp':last['time'],'classification':'Suspicious' if suspicious else 'Likely legitimate','model_suspicious_score':round(score,6),'extracted_features':dict(zip(FEATURES,feat)),'model_limitations':report.get('limitations','URL-only academic model')}
        st.download_button('⬇ Download this scan (JSON)',json.dumps(data,indent=2),'url_scan_report.json','application/json')
    else: st.info('Enter a URL and click Analyze Website to see the actual trained-model prediction.')
elif page=='📈 Model Analytics':
    st.subheader('Real Dataset Model Evaluation')
    cols=st.columns(4)
    for c,(name,val) in zip(cols,metrics.items()): c.metric(name,f'{val*100:.2f}%')
    a,b,c=st.columns(3)
    a.metric('Training URLs',f"{report['training_rows']:,}")
    b.metric('Test URLs',f"{report['testing_rows']:,}")
    c.metric('Features',str(len(FEATURES)))
    col1,col2=st.columns(2)
    with col1:
        st.markdown('#### Confusion Matrix')
        fig=px.imshow(cm,text_auto=True,x=['Predicted Legitimate','Predicted Phishing'],y=['Actual Legitimate','Actual Phishing'],color_continuous_scale='Blues')
        fig.update_layout(height=390,paper_bgcolor='#101f34',font_color='#e8f0fc',margin=dict(l=10,r=10,t=10,b=10))
        st.plotly_chart(fig,use_container_width=True)
    with col2:
        st.markdown('#### Model Performance')
        fig=px.bar(x=list(metrics.keys()),y=[v*100 for v in metrics.values()],text=[f'{v*100:.2f}%' for v in metrics.values()],labels={'x':'','y':'Score (%)'},color=list(metrics.keys()))
        fig.update_traces(textposition='outside');fig.update_layout(height=390,yaxis_range=[0,105],paper_bgcolor='#101f34',plot_bgcolor='#101f34',font_color='#e8f0fc',showlegend=False,margin=dict(l=10,r=10,t=10,b=10))
        st.plotly_chart(fig,use_container_width=True)
    st.markdown('#### Figure 3 — Global Random Forest Feature Importance')
    importance=pd.DataFrame({'Feature':FEATURES,'Importance':model.feature_importances_}).sort_values('Importance')
    fig=px.bar(importance,x='Importance',y='Feature',orientation='h',color='Importance',color_continuous_scale='Blues')
    fig.update_layout(height=470,paper_bgcolor='#101f34',plot_bgcolor='#101f34',font_color='#e8f0fc',coloraxis_showscale=False,margin=dict(l=10,r=10,t=10,b=10))
    st.plotly_chart(fig,use_container_width=True)
    st.caption('Metrics are from a single held-out random split of the real UCI dataset. Importance is global, not a per-URL causal explanation. The charts remain unchanged unless the model is retrained and evaluated.')
elif page=='🕘 Scan History':
    st.subheader('Session Scan History')
    st.caption('Stored only in this browser session; no persistent database or external website requests.')
    if st.session_state.history:
        rows=[{'Time':r['time'],'URL':r['url'],'Prediction':'Suspicious' if r['score']>=.5 else 'Likely legitimate','Suspicious score':f"{r['score']*100:.1f}%"} for r in st.session_state.history]
        st.dataframe(pd.DataFrame(rows),hide_index=True,use_container_width=True)
        st.download_button('⬇ Export scan history CSV',pd.DataFrame(rows).to_csv(index=False).encode('utf-8'),'scan_history.csv','text/csv')
        if st.button('Clear session history'): st.session_state.history=[];st.rerun()
    else: st.info('No scans yet. Analyze URLs in the URL Scanner tab.')
else:
    st.subheader('Project Information')
    st.markdown('**Title:** Explainable AI-Based Fraudulent Website Detection and Risk Analysis System')
    st.markdown('**Method:** Supervised Machine Learning — Random Forest classifier')
    st.markdown('**Dataset:** [UCI PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)')
    st.markdown('**Explanation method:** Global model feature importance and live extracted URL indicators (not SHAP/LIME).')
    st.markdown('**Scope:** URL-only lexical analysis; the application does not browse, inspect page contents, or verify live site safety.')
    st.warning('A high suspicious score is not proof that a site is malicious, and a low score is not proof that a site is safe.')
