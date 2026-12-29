# CyberShield AI (PS 01)
## Demo video
[Watch the demo] https://drive.google.com/file/d/1xC5CTk6XBra6422DnqRPukVW1Zx0EXOk/view?usp=drive_link
## Run it (Windows, VS Code terminal)
1. Install Python (tick "Add Python to PATH") and VS Code with the Python extension.
2. Unzip, then in VS Code: File > Open Folder > CyberShield_AI (the folder that contains app.py).
3. Terminal > New Terminal, then run one line at a time:

       py -m venv venv
       venv\Scripts\python -m pip install -r requirements.txt
       venv\Scripts\python -m ml.train_model
       venv\Scripts\python app.py

4. Open http://127.0.0.1:5000 in your browser. Press Ctrl+C in the terminal to stop.

Mac/Linux: use `python3` instead of `py`, and `venv/bin/python` instead of `venv\Scripts\python`.

## Who does what
| Member | Files | First task |
|---|---|---|
| 1 - Frontend | frontend/ | Improve the design; add a pie chart and highlight suspicious words |
| 2 - ML | ml/, detection/message_detector.py, dataset/ | Replace the demo data with real public data and retrain |
| 3 - Backend | app.py, detection/url_detector.py, detection/risk_engine.py | Add brands and URL rules; set up GitHub |

Everyone: add test cases to evaluation/test_cases.csv. Include ones that fool the system.

## PS 01 status
| Deliverable | Status |
|---|---|
| 1. URL, email, SMS application | Working first version |
| 2. Multi-layer analysis (URL, content, links, impersonation) | Working first version |
| 3. Safe / Suspicious / Malicious with risk score | Working; thresholds need tuning |
| 4. Explainable reasons | Working |
| 5. Phishing technique testing | Started; add many more cases |
| 6. Dashboard | Basic |
| 7. Evaluation report | Script works; NOT meaningful until tested on real data |

## Important
- dataset/message_dataset.csv is 40 invented examples, only to make the code run.
  Never quote its accuracy to judges.
- For real data, look at the UCI "SMS Spam Collection" (spam is not exactly fraud, so say so)
  and a public phishing email dataset. Save as columns label,text with label fraud or safe.
- Keep the test set separate from training data, and do not tune rules only to pass it.
- The app never visits scanned links. It judges the text of the address only.

## Commands
    venv\Scripts\python -m evaluation.evaluation_report
