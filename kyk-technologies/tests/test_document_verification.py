"""Test suite for Document Management, 16 Official Document Types,
Manager & Admin Review (Approve / Reject), and Employee Re-upload Workflow.
"""

import io
import pytest
from app import app
import db

@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client

def login(client, email, password):
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, f"Login failed for {email}: {res.get_data(as_text=True)}"
    data = res.get_json()
    assert "token" in data
    return data["token"], data

def test_document_types_endpoint(client):
    """Verify that all 16 requested official document types are exposed by the API."""
    token, _ = login(client, "employee@kyktechnologies.com", "Emp@12345")
    headers = {"Authorization": f"Bearer {token}"}
    res = client.get("/api/documents/types", headers=headers)
    assert res.status_code == 200
    types = res.get_json()
    type_names = [t["type"] for t in types]

    expected_16 = [
        "Employee Resume / CV",
        "Offer Letter",
        "Appointment Letter",
        "Employment Agreement",
        "Joining Letter",
        "Employee ID Proof",
        "Aadhaar Card",
        "PAN Card",
        "Passport",
        "Address Proof",
        "Educational Certificates",
        "Experience Certificates",
        "Relieving Letter",
        "Resignation Letter",
        "Salary Slips",
        "Bank Account Details Form"
    ]
    for expected in expected_16:
        assert expected in type_names, f"Missing document type: {expected}"

def test_document_upload_review_reject_reupload_approve(client):
    """End-to-End Test:
    1. Employee uploads Aadhaar Card.
    2. Manager checks and rejects with reason 'Blurry scan'.
    3. Employee sees rejected status and re-uploads document.
    4. Status resets to 'pending'.
    5. Manager reviews again and approves.
    6. Status becomes 'approved'.
    """
    emp_token, emp_data = login(client, "employee@kyktechnologies.com", "Emp@12345")
    emp_headers = {"Authorization": f"Bearer {emp_token}"}

    mgr_token, mgr_data = login(client, "team.lead@kyktechnologies.com", "Lead@12345")
    mgr_headers = {"Authorization": f"Bearer {mgr_token}"}

    # 1. Employee uploads Aadhaar Card file
    dummy_pdf = io.BytesIO(b"%PDF-1.4 dummy aadhaar card content")
    upload_res = client.post(
        "/api/documents/upload",
        headers=emp_headers,
        data={
            "file": (dummy_pdf, "aadhaar_card_front_back.pdf"),
            "docType": "Aadhaar Card",
            "title": "Aadhaar Card - Front & Back",
            "category": "identity",
            "notes": "Original colored scan"
        },
        content_type="multipart/form-data"
    )
    assert upload_res.status_code == 201, upload_res.get_data(as_text=True)
    uploaded_doc = upload_res.get_json()
    doc_id = uploaded_doc["id"]
    assert uploaded_doc["status"] == "pending"
    assert uploaded_doc["docType"] == "Aadhaar Card"

    # 2. Manager checks Document Review list
    review_res = client.get("/api/documents/all?status=pending", headers=mgr_headers)
    assert review_res.status_code == 200
    pending_docs = review_res.get_json()
    assert any(d["id"] == doc_id for d in pending_docs)

    # 3. Manager rejects the document with feedback
    reject_reason = "Document scan is blurry and QR code is unreadable. Please re-upload a clear copy."
    reject_res = client.post(
        f"/api/documents/{doc_id}/reject",
        headers=mgr_headers,
        json={"reason": reject_reason}
    )
    assert reject_res.status_code == 200
    rej_data = reject_res.get_json()
    assert rej_data["status"] == "rejected"

    # 4. Employee checks My Documents
    my_docs_res = client.get("/api/documents/my", headers=emp_headers)
    assert my_docs_res.status_code == 200
    my_data = my_docs_res.get_json()
    assert my_data["stats"]["rejectedCount"] >= 1

    # Find Aadhaar card in the 16 checklist slots
    aadhaar_item = next(c for c in my_data["checklist"] if c["type"] == "Aadhaar Card")
    assert aadhaar_item["status"] == "rejected"
    assert aadhaar_item["isRejected"] is True
    assert aadhaar_item["rejectionReason"] == reject_reason

    # 5. Employee re-uploads corrected document
    corrected_pdf = io.BytesIO(b"%PDF-1.4 high resolution clear aadhaar copy")
    reupload_res = client.post(
        "/api/documents/upload",
        headers=emp_headers,
        data={
            "file": (corrected_pdf, "aadhaar_card_hd_clear.pdf"),
            "docId": str(doc_id),
            "docType": "Aadhaar Card",
            "title": "Aadhaar Card - High Resolution Clear Copy",
            "category": "identity",
            "notes": "Re-uploaded clear 300 DPI scan as requested."
        },
        content_type="multipart/form-data"
    )
    assert reupload_res.status_code == 201
    reuploaded_doc = reupload_res.get_json()
    assert reuploaded_doc["status"] == "pending", "Status must reset to pending on re-upload!"
    assert reuploaded_doc["rejectionReason"] is None, "Previous rejection reason must be cleared!"
    assert reuploaded_doc["version"] >= 2, "Document version must increment!"

    # 6. Manager approves the re-uploaded document
    approve_res = client.post(
        f"/api/documents/{doc_id}/approve",
        headers=mgr_headers,
        json={"notes": "Aadhaar is clear and fully legible. Approved."}
    )
    assert approve_res.status_code == 200
    assert approve_res.get_json()["status"] == "approved"

    # 7. Employee checks My Documents again and verifies status is Approved
    final_my_res = client.get("/api/documents/my", headers=emp_headers)
    assert final_my_res.status_code == 200
    final_data = final_my_res.get_json()
    final_aadhaar = next(c for c in final_data["checklist"] if c["type"] == "Aadhaar Card")
    assert final_aadhaar["status"] == "approved"
    assert final_aadhaar["isApproved"] is True


def test_uploaded_document_view_and_revoked_session(client):
    """Verify both uploader and admin can view uploaded files via Bearer auth and
    that revoked/kicked sessions are rejected consistently on /api/auth/me and /api/admin/files/."""
    emp_token, _ = login(client, "employee@kyktechnologies.com", "Emp@12345")
    emp_headers = {"Authorization": f"Bearer {emp_token}"}

    admin_token, _ = login(client, "admin@kyktechnologies.com", "Admin@12345")
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    pdf_bytes = b"%PDF-1.4 sample pan card bytes"
    upload_res = client.post(
        "/api/documents/upload",
        headers=emp_headers,
        data={
            "file": (io.BytesIO(pdf_bytes), "pan_card.pdf"),
            "docType": "PAN Card",
            "title": "PAN Card",
            "category": "identity",
        },
        content_type="multipart/form-data",
    )
    assert upload_res.status_code == 201, upload_res.get_data(as_text=True)
    file_url = upload_res.get_json()["fileUrl"]
    assert file_url.startswith("/api/admin/files/")

    # Uploader (employee) can view their uploaded file via Bearer header
    emp_view = client.get(file_url, headers=emp_headers)
    assert emp_view.status_code == 200
    assert emp_view.data == pdf_bytes

    # Admin can view the employee's uploaded file via Bearer header
    admin_view = client.get(file_url, headers=admin_headers)
    assert admin_view.status_code == 200
    assert admin_view.data == pdf_bytes

    # Revoking/logging out the employee session must reject both /api/auth/me and file access
    logout_res = client.post("/api/auth/logout", headers=emp_headers)
    assert logout_res.status_code == 200

    me_after = client.get("/api/auth/me", headers=emp_headers)
    assert me_after.status_code == 401
    assert me_after.get_json().get("kicked") is True

    file_after = client.get(file_url, headers=emp_headers)
    assert file_after.status_code == 401
    assert file_after.get_json().get("kicked") is True


def test_cross_role_uploads_visible_to_admin_and_hr_and_db_blob_fallback(client):
    """Verify documents uploaded by employee and other roles appear for Admin and HR Manager,
    and remain downloadable from file_blobs even if local disk files are removed."""
    import os
    from app import UPLOAD_DIR

    emp_token, _ = login(client, "employee@kyktechnologies.com", "Emp@12345")
    emp_headers = {"Authorization": f"Bearer {emp_token}"}

    admin_token, _ = login(client, "admin@kyktechnologies.com", "Admin@12345")
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    hr_token, _ = login(client, "hr.manager@kyktechnologies.com", "Hr@12345")
    hr_headers = {"Authorization": f"Bearer {hr_token}"}

    rec_token, _ = login(client, "recruiter@kyktechnologies.com", "Recruiter@12345")
    rec_headers = {"Authorization": f"Bearer {rec_token}"}

    # Employee and Recruiter upload custom/standard documents
    emp_bytes = b"%PDF-1.4 employee degree certificate"
    emp_up = client.post(
        "/api/documents/upload",
        headers=emp_headers,
        data={
            "file": (io.BytesIO(emp_bytes), "degree.pdf"),
            "docType": "Educational Certificates",
            "title": "BTech Degree Certificate",
            "category": "educational",
        },
        content_type="multipart/form-data",
    )
    assert emp_up.status_code == 201
    emp_doc = emp_up.get_json()

    rec_bytes = b"%PDF-1.4 recruiter id proof"
    rec_up = client.post(
        "/api/documents/upload",
        headers=rec_headers,
        data={
            "file": (io.BytesIO(rec_bytes), "rec_id.pdf"),
            "docType": "Employee ID Proof",
            "title": "Recruiter National ID",
            "category": "identity",
        },
        content_type="multipart/form-data",
    )
    assert rec_up.status_code == 201
    rec_doc = rec_up.get_json()

    # Both Admin and HR Manager must see both uploaded documents in /api/documents/all
    for reviewer_headers in (admin_headers, hr_headers):
        res = client.get("/api/documents/all", headers=reviewer_headers)
        assert res.status_code == 200
        ids = {d["id"] for d in res.get_json()}
        assert emp_doc["id"] in ids
        assert rec_doc["id"] in ids

    # Simulate ephemeral container restart deleting the local file on disk
    stored_filename = emp_doc["fileUrl"].split("/")[-1]
    disk_file = os.path.join(UPLOAD_DIR, stored_filename)
    if os.path.exists(disk_file):
        os.remove(disk_file)

    # Admin and HR Manager can still view/download the file via DB file_blobs fallback
    for reviewer_headers in (admin_headers, hr_headers):
        file_res = client.get(emp_doc["fileUrl"], headers=reviewer_headers)
        assert file_res.status_code == 200
        assert file_res.data == emp_bytes


def test_file_availability_flag_and_generic_mimetype_fallback(client):
    """Verify fileAvailable flag reflects actual storage, missing files return 404,
    and DB blobs uploaded with application/octet-stream infer PDF MIME type inline."""
    import os
    from app import UPLOAD_DIR

    emp_token, _ = login(client, "employee@kyktechnologies.com", "Emp@12345")
    emp_headers = {"Authorization": f"Bearer {emp_token}"}
    admin_token, _ = login(client, "admin@kyktechnologies.com", "Admin@12345")
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    rec_token, _ = login(client, "recruiter@kyktechnologies.com", "Recruiter@12345")
    rec_headers = {"Authorization": f"Bearer {rec_token}"}

    pdf_bytes = b"%PDF-1.4 octet-stream upload test"
    up_res = client.post(
        "/api/documents/upload",
        headers=emp_headers,
        data={
            "file": (io.BytesIO(pdf_bytes), "passport_scan.pdf", "application/octet-stream"),
            "docType": "Passport",
            "title": "Passport Scan",
            "category": "identity",
        },
        content_type="multipart/form-data",
    )
    assert up_res.status_code == 201
    doc = up_res.get_json()
    assert doc.get("fileAvailable") is True

    # Delete disk copy to force DB file_blobs fallback and check inferred PDF mimetype
    stored = doc["fileUrl"].split("/")[-1]
    disk_path = os.path.join(UPLOAD_DIR, stored)
    if os.path.exists(disk_path):
        os.remove(disk_path)

    view_res = client.get(doc["fileUrl"], headers=admin_headers)
    assert view_res.status_code == 200
    assert view_res.data == pdf_bytes
    assert view_res.mimetype == "application/pdf"

    # Unrelated non-reviewer cannot overwrite another employee's docId
    forbidden_reup = client.post(
        "/api/documents/upload",
        headers=rec_headers,
        data={
            "file": (io.BytesIO(b"%PDF-1.4 hijack"), "hijack.pdf"),
            "docId": str(doc["id"]),
            "docType": "Passport",
        },
        content_type="multipart/form-data",
    )
    assert forbidden_reup.status_code == 403

    # If both disk and blob are absent, fileAvailable must be False and download returns 404
    if os.path.exists(disk_path):
        os.remove(disk_path)
    if hasattr(db, "delete_file_blob"):
        db.delete_file_blob(stored)

    my_res = client.get("/api/documents/my", headers=emp_headers)
    assert my_res.status_code == 200
    matched = next(d for d in my_res.get_json()["documents"] if d["id"] == doc["id"])
    assert matched.get("fileAvailable") is False

    all_res = client.get("/api/documents/all", headers=admin_headers)
    assert all_res.status_code == 200
    matched_admin = next(d for d in all_res.get_json() if d["id"] == doc["id"])
    assert matched_admin.get("fileAvailable") is False

    missing_res = client.get(doc["fileUrl"], headers=admin_headers)
    assert missing_res.status_code == 404
    assert "file not found" in missing_res.get_json()["error"].lower()
