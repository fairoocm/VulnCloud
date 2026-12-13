from ai.analyzer import analyze_scan_result
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

from flask import Flask, abort, jsonify, render_template, request, send_file, url_for
from scanner.headers import analyze_headers
from scanner.history import (
    get_assessment,
    initialize_history,
    list_assessments,
    save_assessment,
    update_assessment_result,
)
from reports.pdf_report import create_pdf_report

app = Flask(__name__)
app.config["HISTORY_DB"] = str(Path(app.instance_path) / "vulncloud_history.db")
initialize_history(app.config["HISTORY_DB"])

@app.route("/", methods=["GET", "POST"])
def dashboard():
    scan_result = None
    target = ""
    authorized = False
    history_id = None

    if request.method == "POST":
        target = request.form.get("target", "").strip()
        authorized = request.form.get("authorized") == "yes"

        scan_result = analyze_headers(target, authorized=authorized)

        history_id = save_assessment(
            app.config["HISTORY_DB"],
            scan_result
        )

    return render_template(
        "index.html",
        scan_result=scan_result,
        target=target,
        authorized=authorized,
        history_id=history_id,
    )
@app.route("/history")
def history():
    assessments = list_assessments(app.config["HISTORY_DB"])
    return render_template("history.html", assessments=assessments)


@app.route("/history/<int:assessment_id>")
def history_detail(assessment_id):
    assessment = get_assessment(app.config["HISTORY_DB"], assessment_id)
    if assessment is None:
        abort(404)
    return render_template("history_detail.html", assessment=assessment)


@app.route("/api/assessments/<int:assessment_id>/ai-analysis", methods=["POST"])
def generate_ai_analysis(assessment_id):
    assessment = get_assessment(
        app.config["HISTORY_DB"],
        assessment_id
    )

    if assessment is None:
        return jsonify({
            "success": False,
            "error": "Assessment not found."
        }), 404

    scan_result = assessment["result"]

    if not scan_result.get("success"):
        return jsonify({
            "success": False,
            "error": "The assessment was unsuccessful."
        }), 400

    existing = scan_result.get("ai_analysis")

    if isinstance(existing, dict) and existing.get("success"):
        return jsonify(existing)

    ai_result = analyze_scan_result(scan_result)
    scan_result["ai_analysis"] = ai_result

    updated = update_assessment_result(
        app.config["HISTORY_DB"],
        assessment_id,
        scan_result
    )

    if not updated:
        return jsonify({
            "success": False,
            "error": "Unable to update assessment history."
        }), 500

    status_code = 200 if ai_result.get("success") else 503
    return jsonify(ai_result), status_code
    @app.route("/download-report/<int:assessment_id>", methods=["POST"])
def download_report(assessment_id):
    # Retrieve the saved assessment from SQLite.
    assessment = get_assessment(
        app.config["HISTORY_DB"],
        assessment_id
    )

    if assessment is None:
        return "Assessment not found.", 404

    scan_result = assessment.get("result", {})

    if not isinstance(scan_result, dict) or not scan_result.get("success"):
        return (
            "Unable to generate the report because the saved assessment was unsuccessful.",
            400,
            {"Content-Type": "text/plain; charset=utf-8"},
        )

    # Generate the PDF using the saved scan and AI analysis.
    pdf_buffer = BytesIO()
    create_pdf_report(scan_result, pdf_buffer)
    pdf_buffer.seek(0)

    return send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"VulnCloud_Assessment_{assessment_id}.pdf",
    )

    pdf_buffer = BytesIO()
    create_pdf_report(scan_result, pdf_buffer)
    pdf_buffer.seek(0)
    return send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="VulnCloud_Assessment_Report.pdf",
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8001, debug=False)