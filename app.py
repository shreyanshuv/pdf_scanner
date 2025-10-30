# app.py
import os
from flask import Flask, request, render_template, redirect, url_for, send_from_directory, flash
from werkzeug.utils import secure_filename
from scanner_core import scan_pdf_file, ALLOWED_EXTENSIONS, REPORTS_DIR
import pathlib

UPLOAD_DIR = pathlib.Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "change-me-for-prod")
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50 MB max upload

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/upload", methods=["POST"])
def upload():
    if "pdf_file" not in request.files:
        flash("No file part")
        return redirect(url_for("index"))
    file = request.files["pdf_file"]
    if file.filename == "":
        flash("No selected file")
        return redirect(url_for("index"))
    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        dest = UPLOAD_DIR / filename
        file.save(dest)
        # run scan
        report = scan_pdf_file(dest)
        # report contains 'hash' field -> use to name report file
        report_path = REPORTS_DIR / f"{report['hash']}.json"
        return render_template("result.html", report=report, report_path=str(report_path))
    else:
        flash("Invalid file type. Please upload a PDF.")
        return redirect(url_for("index"))

@app.route("/reports/<path:filename>")
def reports(filename):
    return send_from_directory(REPORTS_DIR, filename, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
