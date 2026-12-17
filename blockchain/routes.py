
"""Flask API routes for VulnCloud blockchain report integrity."""

import base64
import hashlib
from io import BytesIO

from flask import Blueprint, current_app, jsonify, request

from blockchain.service import (
    get_blockchain_status,
    verify_anchor_transaction,
)
from blockchain.storage import (
    delete_pending_report,
    get_pending_report,
    initialize_integrity_store,
    list_integrity_records,
    register_pending_report,
    save_integrity_record,
)
from reports.pdf_report import create_pdf_report
from scanner.history import get_assessment


blockchain_bp = Blueprint("blockchain", __name__)


def _database():
    db_path = current_app.config["HISTORY_DB"]
    initialize_integrity_store(db_path)
    return db_path


@blockchain_bp.get("/api/blockchain/status")
def blockchain_status():
    try:
        status = get_blockchain_status()
        return jsonify({"success": True, **status})
    except Exception:
        current_app.logger.exception("Blockchain status check failed")
        return jsonify({
            "success": False,
            "error": "The Sepolia blockchain connection is currently unavailable.",
        }), 503


@blockchain_bp.post(
    "/api/assessments/<int:assessment_id>/prepare-blockchain-report"
)
def prepare_blockchain_report(assessment_id):
    assessment = get_assessment(
        current_app.config["HISTORY_DB"],
        assessment_id,
    )

    if assessment is None:
        return jsonify({
            "success": False,
            "error": "Assessment not found.",
        }), 404

    scan_result = assessment.get("result", {})

    if not isinstance(scan_result, dict) or not scan_result.get("success"):
        return jsonify({
            "success": False,
            "error": "A successful assessment is required.",
        }), 400

    try:
        # Generate the exact PDF bytes that will be downloaded and anchored.
        pdf_buffer = BytesIO()
        create_pdf_report(scan_result, pdf_buffer)
        pdf_bytes = pdf_buffer.getvalue()

        if not pdf_bytes.startswith(b"%PDF-"):
            raise RuntimeError("PDF generation did not produce a valid PDF.")

        report_hash = hashlib.sha256(pdf_bytes).hexdigest()

        pending = register_pending_report(
            _database(),
            assessment_id,
            report_hash,
            ttl_seconds=900,
        )

        return jsonify({
            "success": True,
            "assessment_id": assessment_id,
            "report_sha256": report_hash,
            "filename": f"VulnCloud_Assessment_{assessment_id}.pdf",
            "pdf_base64": base64.b64encode(pdf_bytes).decode("ascii"),
            "expires_at": pending["expires_at"],
        })

    except Exception:
        current_app.logger.exception("Unable to prepare blockchain report")
        return jsonify({
            "success": False,
            "error": "Unable to prepare the PDF for blockchain registration.",
        }), 500


@blockchain_bp.post(
    "/api/assessments/<int:assessment_id>/anchor-report"
)
def anchor_report(assessment_id):
    payload = request.get_json(silent=True) or {}

    report_hash = str(payload.get("report_sha256", "")).lower()
    transaction_hash = str(payload.get("transaction_hash", "")).strip()

    if not report_hash or not transaction_hash:
        return jsonify({
            "success": False,
            "error": "Report hash and transaction hash are required.",
        }), 400

    db_path = _database()

    pending = get_pending_report(
        db_path,
        assessment_id,
        report_hash,
    )

    if pending is None:
        return jsonify({
            "success": False,
            "error": "The PDF hash is missing, expired, or belongs to another assessment. Prepare the report again.",
        }), 400

    try:
        # Independently check the transaction, receipt, owner and on-chain hash.
        verified = verify_anchor_transaction(
            transaction_hash,
            report_hash,
        )

        record = {
            "assessment_id": assessment_id,
            **verified,
        }

        saved = save_integrity_record(db_path, record)
        delete_pending_report(db_path, report_hash)

        return jsonify({
            "success": True,
            "message": "PDF integrity record verified and saved.",
            "record": saved,
            "transaction_url": (
                "https://sepolia.etherscan.io/tx/"
                + verified["transaction_hash"]
            ),
        })

    except ValueError as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 400
    except Exception:
        current_app.logger.exception("Blockchain anchor verification failed")
        return jsonify({
            "success": False,
            "error": "Unable to verify the blockchain transaction. The report was not marked as anchored.",
        }), 502


@blockchain_bp.get(
    "/api/assessments/<int:assessment_id>/integrity"
)
def assessment_integrity(assessment_id):
    try:
        records = list_integrity_records(
            _database(),
            assessment_id,
        )

        return jsonify({
            "success": True,
            "assessment_id": assessment_id,
            "records": records,
        })

    except Exception:
        current_app.logger.exception("Unable to retrieve integrity records")
        return jsonify({
            "success": False,
            "error": "Unable to retrieve blockchain integrity records.",
        }), 500
