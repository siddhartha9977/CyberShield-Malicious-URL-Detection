🛡️ CyberShield – Malicious Website Detection System

An AI/ML-powered web application that analyzes website URLs and identifies potentially suspicious or phishing websites using a Random Forest machine learning classifier.

🚀 Project Overview

CyberShield is a machine learning-based website detection system designed to help users identify potentially fraudulent websites.

The application extracts URL-based features and uses a trained Random Forest model to classify URLs as **Suspicious** or **Likely Legitimate**.

It also provides model analytics, visualizations, and scan history through an interactive Streamlit dashboard.

✨ Key Features

- URL security scanner
- Random Forest machine learning classification
- Extraction of 10 URL-based indicators
- Suspicious URL score visualization
- Model performance analytics
- Confusion matrix visualization
- Global feature importance analysis
- Session-based scan history
- JSON scan report download
- Interactive Streamlit dashboard

 🛠️ Technologies Used

- Python
- Machine Learning
- Random Forest Classifier
- Scikit-learn
- Streamlit
- NumPy
- Pandas
- Plotly
- Joblib

 📊 Dataset

**UCI PhiUSIIL Phishing URL Dataset**

Dataset source: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

The project uses URL-based indicators such as:

1. URL length
2. HTTPS presence
3. IP address in hostname
4. @ symbol presence
5. Hyphen count
6. Subdomain count
7. Suspicious word count
8. Digit count
9. Special character count
10. URL shortener detection

📈 Model Performance

| Evaluation Metric | Score |
|---|---:|
| Accuracy | 95.73% |
| Precision | 97.26% |
| Recall | 94.10% |
| F1 Score | 95.65% |

These results are from the project's held-out test dataset evaluation.

🖥️ Application Modules

 1. URL Scanner
Accepts a website URL, extracts relevant features and predicts whether it is suspicious or likely legitimate.

 2. Model Analytics
Displays model evaluation metrics, confusion matrix and global feature importance.

 3. Scan History
Maintains the URLs scanned during the current browser session.

 4. About Project
Provides information about the methodology, dataset and limitations.

⚙️ Installation and Execution

Step 1: Clone the repository

```bash
git clone https://github.com/siddhartha9977/CyberShield-Malicious-URL-Detection.git
```

Step 2: Open the project directory

```bash
cd CyberShield-Malicious-URL-Detection
```

 Step 3: Install dependencies

```bash
pip install -r requirements.txt
```

 Step 4: Run the application

```bash
streamlit run dashboard.py
```

The application will open in your browser.

 📁 Project Structure

```text
CyberShield/
│
├── dashboard.py
├── real_url_model.joblib
├── REAL_DATASET_RESULTS.json
├── requirements.txt
├── README.md
└── .gitignore
```

 ⚠️ Limitations

- Detection is based on URL-level features only.
- The application does not inspect website page content.
- Model scores are not verified probabilities of malicious activity.
- A prediction is not a guarantee that a website is safe or unsafe.
- Scan history is maintained only during the current session.

 🎯 Future Enhancements

- Real-time threat intelligence integration
- Website content analysis
- Advanced explainable AI techniques
- Improved phishing detection methods
- Persistent scan history

 👨‍💻 Author

Velivolu Siddhartha

Computer Science and Engineering – Artificial Intelligence and Machine Learning

 📜 Disclaimer

This project is developed for academic and educational purposes. It should not be considered a replacement for professional cybersecurity tools.