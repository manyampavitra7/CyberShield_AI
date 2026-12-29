"""Flask backend (Member 3). Run: python app.py"""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from detection.risk_engine import analyse

DB = Path(__file__).parent / "database" / "history.db"
app = Flask(__name__, template_folder="frontend/templates", static_folder="frontend/static")


def query(sql, values=()):
    DB.parent.mkdir(exist_ok=True)
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, "
                   "time TEXT DEFAULT (datetime('now','localtime')), type TEXT, "
                   "preview TEXT, score INTEGER, label TEXT, reasons TEXT)")
        return db.execute(sql, values).fetchall()


@app.get("/")
def home():
    return render_template("index.html")


@app.post("/api/scan")
def scan():
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    kind, text = data.get("type"), str(data.get("text", "")).strip()
    if kind not in ("url", "email", "sms") or not text or len(text) > 10000:
        return jsonify(error="Choose a type and enter 1 to 10,000 characters."), 400
    result = analyse(kind, text)
    query("INSERT INTO scans (type, preview, score, label, reasons) VALUES (?,?,?,?,?)",
          (kind, text[:80], result["score"], result["label"], json.dumps(result["reasons"])))
    return jsonify(result)


@app.get("/api/history")
def history():
    rows = query("SELECT time, type, preview, score, label FROM scans ORDER BY id DESC LIMIT 20")
    counts = dict(query("SELECT label, COUNT(*) FROM scans GROUP BY label"))
    keys = ("time", "type", "preview", "score", "label")
    return jsonify(history=[dict(zip(keys, row)) for row in rows], counts=counts)


if __name__ == "__main__":
    app.run(debug=False, port=5000)
