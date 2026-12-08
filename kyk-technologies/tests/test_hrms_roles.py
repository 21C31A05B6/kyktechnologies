"""Comprehensive End-to-End Test Suite for KYK Technologies HRMS Portal
Tests all 4 roles (Admin, HR Manager, Team Lead / Manager, Employee) across all 12 modules.
"""

import pytest
import json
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

def test_01_admin_role_and_governance(client):
    token, auth_data = login(client, "admin@kyktechnologies.com", "Admin@12345")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Verify Profile & RBAC
    me_res = client.get("/api/auth/me", headers=headers)
    assert me_res.status_code == 200
    me = me_res.get_json()["admin"]
    assert me["role"] in {"super_admin", "admin"}
    assert "departments" in me["tabs"]
    assert "payroll" in me["tabs"]
    assert "audit_log" in me["tabs"]

    # 2. Departments & Branches
    depts_res = client.get("/api/org/departments", headers=headers)
    assert depts_res.status_code == 200
    depts = depts_res.get_json()
    assert len(depts) >= 1

    branches_res = client.get("/api/org/branches", headers=headers)
    assert branches_res.status_code == 200
    branches = branches_res.get_json()
    assert len(branches) >= 1

    # 3. Analytics Summary & Audit Logs
    rep_res = client.get("/api/reports/analytics-summary", headers=headers)
    assert rep_res.status_code == 200
    rep = rep_res.get_json()
    assert "totalEmployees" in rep
    assert "monthlyPayrollCost" in rep

    audit_res = client.get("/api/audit-logs", headers=headers)
    assert audit_res.status_code == 200
    assert len(audit_res.get_json()) >= 1

def test_02_hr_manager_operations(client):
    token, auth_data = login(client, "hr.manager@kyktechnologies.com", "Hr@12345")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Verify HR profile
    me_res = client.get("/api/auth/me", headers=headers)
    assert me_res.status_code == 200
    me = me_res.get_json()["admin"]
    assert me["role"] in {"hr_manager", "hr"}

    # 2. Recruitment & Candidate List
    apps_res = client.get("/api/admin/applications", headers=headers)
    assert apps_res.status_code == 200

    # 3. Onboarding Tasks
    onb_res = client.get("/api/onboarding/tasks", headers=headers)
    assert onb_res.status_code == 200
    tasks = onb_res.get_json()
    assert len(tasks) >= 1

    # 4. Payroll Runs & Generation
    runs_res = client.get("/api/payroll/runs", headers=headers)
    assert runs_res.status_code == 200

    # 5. Leave List
    leaves_res = client.get("/api/admin/leave", headers=headers)
    assert leaves_res.status_code == 200

def test_03_manager_team_workflow(client):
    token, auth_data = login(client, "team.lead@kyktechnologies.com", "Lead@12345")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Verify Manager profile
    me_res = client.get("/api/auth/me", headers=headers)
    assert me_res.status_code == 200
    me = me_res.get_json()["admin"]
    assert me["role"] in {"team_lead", "manager"}

    # 2. Team Members
    team_res = client.get("/api/manager/team", headers=headers)
    assert team_res.status_code == 200
    team = team_res.get_json()
    assert len(team) >= 1

    # 3. Team Timesheets & Goals
    ts_res = client.get("/api/manager/timesheets", headers=headers)
    assert ts_res.status_code == 200

    goals_res = client.get("/api/performance/team-goals", headers=headers)
    assert goals_res.status_code == 200

def test_04_employee_self_service(client):
    token, auth_data = login(client, "employee@kyktechnologies.com", "Emp@12345")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Verify Employee profile
    me_res = client.get("/api/auth/me", headers=headers)
    assert me_res.status_code == 200
    me = me_res.get_json()["admin"]
    assert me["role"] == "employee"

    # 2. Attendance punch
    att_today = client.get("/api/attendance/today", headers=headers)
    assert att_today.status_code == 200

    # 3. Leave balances & apply
    bal_res = client.get("/api/leave/balances", headers=headers)
    assert bal_res.status_code == 200
    bals = bal_res.get_json()["balances"]
    assert "Casual Leave" in bals or "Sick Leave" in bals

    # 4. Submit timesheet
    ts_res = client.post("/api/timesheets/submit", headers=headers, json={
        "weekStartDate": "2026-10-12",
        "projectName": "Enterprise HRMS Platform",
        "hoursBreakdown": {"mon": 8, "tue": 8, "wed": 8, "thu": 8, "fri": 8},
        "totalHours": 40,
        "notes": "Delivered complete RBAC authentication and employee self-service."
    })
    assert ts_res.status_code in {200, 201}

    # 5. Check my timesheets
    my_ts = client.get("/api/timesheets/my", headers=headers)
    assert my_ts.status_code == 200
    assert len(my_ts.get_json()) >= 1

    # 6. Check my payslips
    my_payslips = client.get("/api/payslips/my", headers=headers)
    assert my_payslips.status_code == 200

    # 7. Check notifications
    notifs = client.get("/api/notifications", headers=headers)
    assert notifs.status_code == 200

def test_05_recruiter_hrms_permissions(client):
    token, auth_data = login(client, "recruiter@kyktechnologies.com", "Recruiter@12345")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Verify Recruiter profile & HRMS tabs
    me_res = client.get("/api/auth/me", headers=headers)
    assert me_res.status_code == 200
    me = me_res.get_json()["admin"]
    assert me["role"] == "recruiter"
    assert "recruitment" in me["tabs"]
    assert "onboarding" in me["tabs"]
    assert "my_attendance" in me["tabs"]
    assert "my_leaves" in me["tabs"]
    assert "my_payslips" in me["tabs"]
    assert "payroll" not in me["tabs"]
    assert "audit_log" not in me["tabs"]

    # 2. Recruiter can access recruitment & onboarding
    onb_res = client.get("/api/onboarding/tasks", headers=headers)
    assert onb_res.status_code == 200

    # 3. Recruiter cannot perform admin/HR-only actions like payroll runs or creating branches
    payroll_res = client.post("/api/payroll/runs", headers=headers, json={"month": "2026-10"})
    assert payroll_res.status_code == 403

    branch_res = client.post("/api/admin/branches", headers=headers, json={"name": "Test", "city": "Test"})
    assert branch_res.status_code == 403

def test_06_content_manager_hrms_permissions(client):
    token, auth_data = login(client, "content.manager@kyktechnologies.com", "Content@12345")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Verify Content Manager profile & HRMS tabs
    me_res = client.get("/api/auth/me", headers=headers)
    assert me_res.status_code == 200
    me = me_res.get_json()["admin"]
    assert me["role"] == "content_manager"
    assert "my_attendance" in me["tabs"]
    assert "my_leaves" in me["tabs"]
    assert "my_payslips" in me["tabs"]
    assert "payroll" not in me["tabs"]
    assert "team" not in me["tabs"]

    # 2. Content Manager can access self-service
    att_today = client.get("/api/attendance/today", headers=headers)
    assert att_today.status_code == 200

    # 3. Content Manager cannot manage team or payroll
    mgr_res = client.get("/api/manager/team", headers=headers)
    assert mgr_res.status_code == 403

def test_07_client_and_viewer_hrms_access_denied(client):
    # Test Client
    client_token, _ = login(client, "client@kyktechnologies.com", "Client@12345")
    c_headers = {"Authorization": f"Bearer {client_token}"}

    c_me_res = client.get("/api/auth/me", headers=c_headers)
    assert c_me_res.status_code == 200
    c_me = c_me_res.get_json()["admin"]
    assert c_me["role"] == "client"
    # Client has NO HRMS tabs
    hrms_tabs = {"my_attendance", "attendance", "payroll", "leave_mgmt", "my_leaves", "my_payslips", "timesheets", "employees"}
    assert not any(t in c_me["tabs"] for t in hrms_tabs)

    # Client cannot access HRMS endpoints (403 forbidden)
    att_res = client.get("/api/attendance/today", headers=c_headers)
    assert att_res.status_code == 403

    leave_res = client.get("/api/leave/balances", headers=c_headers)
    assert leave_res.status_code == 403

    payslip_res = client.get("/api/payslips/my", headers=c_headers)
    assert payslip_res.status_code == 403

    emp_res = client.get("/api/admin/employees", headers=c_headers)
    assert emp_res.status_code == 403

    # Test Viewer
    viewer_token, _ = login(client, "viewer@kyktechnologies.com", "Viewer@12345")
    v_headers = {"Authorization": f"Bearer {viewer_token}"}

    v_me_res = client.get("/api/auth/me", headers=v_headers)
    assert v_me_res.status_code == 200
    v_me = v_me_res.get_json()["admin"]
    assert v_me["role"] == "viewer"
    assert not any(t in v_me["tabs"] for t in hrms_tabs)

    # Viewer cannot access HRMS endpoints
    v_att = client.get("/api/attendance/today", headers=v_headers)
    assert v_att.status_code == 403

    v_emp = client.get("/api/admin/employees", headers=v_headers)
    assert v_emp.status_code == 403

    # Ensure static HTML pages for client, viewer, and general user do not expose any HRMS portal links/buttons
    for page in ["client-portal.html", "viewer-dashboard.html", "user-dashboard.html"]:
        res = client.get(f"/{page}")
        assert res.status_code == 200
        html = res.get_data(as_text=True)
        assert "/hrms-portal.html" not in html
        assert "HRMS Portal" not in html


def test_08_live_presence_excludes_users_and_viewers(client):
    """Verify Live Presence excludes general users and viewers while tracking all other roles."""
    admin_token, _ = login(client, "admin@kyktechnologies.com", "Admin@12345")
    emp_token, _ = login(client, "employee@kyktechnologies.com", "Emp@12345")
    viewer_token, _ = login(client, "viewer@kyktechnologies.com", "Viewer@12345")
    client_token, _ = login(client, "client@kyktechnologies.com", "Client@12345")

    # Create and log in a general user via /api/auth/signup + /api/auth/user-login
    user_email = "presence.excluded.user@kyktechnologies.com"
    client.post("/api/auth/signup", json={
        "name": "General Portal User",
        "email": user_email,
        "password": "User@12345",
    })
    u_login = client.post("/api/auth/user-login", json={
        "email": user_email,
        "password": "User@12345",
    })
    assert u_login.status_code == 200
    user_token = u_login.get_json()["token"]

    # Heartbeats for viewer and user must succeed without tracking them
    hb_viewer = client.post("/api/presence/heartbeat", headers={"Authorization": f"Bearer {viewer_token}"})
    assert hb_viewer.status_code == 200
    assert hb_viewer.get_json().get("tracked") is False

    hb_user = client.post("/api/presence/heartbeat", headers={"Authorization": f"Bearer {user_token}"})
    assert hb_user.status_code == 200
    assert hb_user.get_json().get("tracked") is False

    # Heartbeats for employee and client must be tracked
    hb_emp = client.post("/api/presence/heartbeat", headers={"Authorization": f"Bearer {emp_token}"})
    assert hb_emp.status_code == 200
    assert hb_emp.get_json().get("ok") is True
    assert hb_emp.get_json().get("tracked") is not False

    hb_client = client.post("/api/presence/heartbeat", headers={"Authorization": f"Bearer {client_token}"})
    assert hb_client.status_code == 200
    assert hb_client.get_json().get("tracked") is not False

    pres_res = client.get("/api/admin/presence", headers={"Authorization": f"Bearer {admin_token}"})
    assert pres_res.status_code == 200
    users = pres_res.get_json().get("users", [])
    emails = {u.get("email") for u in users}
    roles = {u.get("role") for u in users}

    assert user_email not in emails
    assert "viewer@kyktechnologies.com" not in emails
    assert "user" not in roles
    assert "viewer" not in roles
    assert "employee@kyktechnologies.com" in emails
    assert "client@kyktechnologies.com" in emails


def test_09_live_presence_preserves_session_start_and_pauses_on_screen_off(client):
    """Verify heartbeats preserve session start, screen_off stops counting, and screen on resumes."""
    from datetime import datetime, timedelta
    from app import IST, _presence_cache, _presence_lock

    admin_token, _ = login(client, "admin@kyktechnologies.com", "Admin@12345")
    emp_token, _ = login(client, "employee@kyktechnologies.com", "Emp@12345")
    emp_headers = {"Authorization": f"Bearer {emp_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Simulate employee having been online for 5 minutes
    five_min_ago = (datetime.now(IST) - timedelta(minutes=5)).isoformat()
    with _presence_lock:
        entry = _presence_cache.get("employee@kyktechnologies.com")
        assert entry is not None
        entry["lastOnline"] = five_min_ago
        entry["lastSeen"] = five_min_ago

    # Heartbeat must NOT reset lastOnline back to now
    hb_res = client.post("/api/presence/heartbeat", headers=emp_headers)
    assert hb_res.status_code == 200
    with _presence_lock:
        entry_after = _presence_cache.get("employee@kyktechnologies.com")
        assert entry_after["lastOnline"] == five_min_ago

    pres_online = client.get("/api/admin/presence", headers=admin_headers).get_json()
    emp_row = next(u for u in pres_online["users"] if u["email"] == "employee@kyktechnologies.com")
    assert emp_row["status"] == "online"
    assert emp_row["todayActiveSeconds"] >= 290

    # Screen off pauses counting at that point
    off_res = client.post("/api/presence/event", json={"event": "screen_off"}, headers=emp_headers)
    assert off_res.status_code == 200
    pres_off = client.get("/api/admin/presence", headers=admin_headers).get_json()
    emp_off = next(u for u in pres_off["users"] if u["email"] == "employee@kyktechnologies.com")
    assert emp_off["status"] == "offline"
    paused_secs = emp_off["todayActiveSeconds"]
    assert paused_secs >= 290

    # Screen back on resumes counting from paused total
    on_res = client.post("/api/presence/heartbeat", headers=emp_headers)
    assert on_res.status_code == 200
    pres_resumed = client.get("/api/admin/presence", headers=admin_headers).get_json()
    emp_resumed = next(u for u in pres_resumed["users"] if u["email"] == "employee@kyktechnologies.com")
    assert emp_resumed["status"] == "online"
    assert emp_resumed["todayActiveSeconds"] >= paused_secs


def test_10_notifications_handles_null_fields_without_500(client):
    """Verify GET /api/notifications and POST /api/notifications/mark-read tolerate null userEmail/createdAt."""
    admin_token, _ = login(client, "admin@kyktechnologies.com", "Admin@12345")
    headers = {"Authorization": f"Bearer {admin_token}"}

    inserted = db.insert("notifications", {
        "userId": None,
        "userEmail": None,
        "role": "all",
        "title": "Null Field Notification",
        "message": "Should not cause 500 error.",
        "category": "info",
        "read": False,
        "createdAt": None,
    })
    try:
        res = client.get("/api/notifications", headers=headers)
        assert res.status_code == 200
        rows = res.get_json()
        assert isinstance(rows, list)
        assert any(r.get("id") == inserted["id"] for r in rows)

        mark_res = client.post("/api/notifications/mark-read", headers=headers)
        assert mark_res.status_code == 200
    finally:
        db.remove("notifications", inserted["id"])


def test_11_user_dashboard_details_and_login_index_redirect(client):
    """Verify general user dashboard API fields, high-contrast user-dashboard CSS, and /index.html default login redirect."""
    email = "normal.dashboard.user@kyktechnologies.com"
    client.post("/api/auth/signup", json={
        "name": "Normal Portal User",
        "email": email,
        "password": "User@12345",
    })
    u_login = client.post("/api/auth/user-login", json={
        "email": email,
        "password": "User@12345",
    })
    assert u_login.status_code == 200
    token = u_login.get_json()["token"]

    dash_res = client.get("/api/auth/user/dashboard", headers={"Authorization": f"Bearer {token}"})
    assert dash_res.status_code == 200
    payload = dash_res.get_json()
    assert payload["user"]["name"] == "Normal Portal User"
    assert payload["user"]["email"] == email
    assert payload["user"]["role"] == "user"
    assert payload["user"]["status"] == "active"

    html_res = client.get("/user-dashboard.html")
    assert html_res.status_code == 200
    html = html_res.get_data(as_text=True)
    assert ".detail-value { color:var(--ink)" in html
    assert ".user-page { min-block-size:100vh; background:var(--bg-app); color:var(--ink); }" in html

    js_res = client.get("/js/dash-common.js")
    assert js_res.status_code == 200
    assert "loginButton.dataset.redirect || '/index.html'" in js_res.get_data(as_text=True)


def test_12_admin_user_full_edit_details_and_hard_delete(client):
    """Verify full account edit (including email & employee fields), delete preview details, and complete permanent deletion."""
    admin_token, _ = login(client, "admin@kyktechnologies.com", "Admin@12345")
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    orig_email = "lifecycle.staff@kyktechnologies.com"
    new_email = "lifecycle.staff.updated@kyktechnologies.com"

    # 1. Create staff/employee account
    create_res = client.post("/api/admin/users", headers=admin_headers, json={
        "name": "Lifecycle Staff",
        "email": orig_email,
        "password": "Password@123",
        "role": "employee",
        "department": "Engineering & Product",
        "designation": "Software Engineer",
        "phone": "+91 90000 11111",
        "joiningDate": "2026-01-10",
        "shift": "morning",
        "status": "active",
        "employmentType": "Full-time",
        "basicSalary": 65000,
    })
    assert create_res.status_code == 201
    created_id = create_res.get_json()["id"]

    # Log in as the created employee and generate presence + attendance records
    emp_token, _ = login(client, orig_email, "Password@123")
    emp_headers = {"Authorization": f"Bearer {emp_token}"}
    assert client.post("/api/presence/heartbeat", headers=emp_headers).status_code == 200

    # 2. Full edit including email, password, role, department, salary
    edit_res = client.put(f"/api/admin/users/{created_id}", headers=admin_headers, json={
        "name": "Lifecycle Lead Updated",
        "email": new_email,
        "password": "NewPassword@456",
        "role": "team_lead",
        "department": "Executive",
        "designation": "Team Lead",
        "phone": "+91 90000 22222",
        "shift": "evening",
        "status": "active",
        "employmentType": "Contract",
        "basicSalary": 85000,
    })
    assert edit_res.status_code == 200
    edited = edit_res.get_json()
    assert edited["name"] == "Lifecycle Lead Updated"
    assert edited["email"] == new_email
    assert edited["role"] == "team_lead"
    assert edited["employmentType"] == "Contract"
    assert float(edited["basicSalary"]) == 85000.0

    # Prior session token and old password must be invalidated
    assert client.get("/api/auth/me", headers=emp_headers).status_code == 401
    assert client.post("/api/auth/login", json={"email": orig_email, "password": "Password@123"}).status_code == 401
    assert client.post("/api/auth/login", json={"email": new_email, "password": "Password@123"}).status_code == 401

    # New credentials must log in cleanly
    new_token, _ = login(client, new_email, "NewPassword@456")
    new_headers = {"Authorization": f"Bearer {new_token}"}
    assert client.get("/api/auth/me", headers=new_headers).status_code == 200

    # 3. Details endpoint returns account, linked employee, and related record counts
    details_res = client.get(f"/api/admin/users/{created_id}/details", headers=admin_headers)
    assert details_res.status_code == 200
    details = details_res.get_json()
    assert details["account"]["email"] == new_email
    assert details["employee"] is not None
    assert details["employee"]["employmentType"] == "Contract"
    assert details["relatedCounts"]["employees"] == 1
    assert details["relatedCounts"]["sessions"] >= 1
    assert details["relatedCounts"]["presenceLogs"] >= 1

    # 4. Permanent delete removes all records and immediately invalidates credentials & active tokens
    del_res = client.delete(f"/api/admin/users/{created_id}?hard=true", headers=admin_headers)
    assert del_res.status_code == 200
    assert client.get(f"/api/admin/users/{created_id}/details", headers=admin_headers).status_code == 404
    assert client.get("/api/auth/me", headers=new_headers).status_code == 401
    assert client.post("/api/auth/login", json={"email": new_email, "password": "NewPassword@456"}).status_code == 401
    assert not any((e.get("email") or "").lower() in (orig_email, new_email) for e in (db.read("employees") or []))
    assert not any(str(p.get("adminId")) == str(created_id) for p in (db.read("presence_logs") or []))


def test_13_individual_payslip_generator_and_role_access(client):
    admin_token, _ = login(client, "admin@kyktechnologies.com", "Admin@12345")
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    emp_token, _ = login(client, "employee@kyktechnologies.com", "Emp@12345")
    emp_headers = {"Authorization": f"Bearer {emp_token}"}

    rec_token, _ = login(client, "recruiter@kyktechnologies.com", "Recruiter@12345")
    rec_headers = {"Authorization": f"Bearer {rec_token}"}

    # 1. Admin can list ALL payroll staff (employees + other HRMS staff roles) and company metadata
    staff_res = client.get("/api/payroll/staff", headers=admin_headers)
    assert staff_res.status_code == 200
    staff_payload = staff_res.get_json()
    staff = staff_payload["staff"]
    emails = {s.get("email") for s in staff}
    assert "employee@kyktechnologies.com" in emails
    assert "recruiter@kyktechnologies.com" in emails
    assert staff_payload["company"].get("name")

    # Non-HR roles cannot list payroll staff or generate payslips
    assert client.get("/api/payroll/staff", headers=emp_headers).status_code == 403
    assert client.get("/api/payroll/staff", headers=rec_headers).status_code == 403

    # 2. Generate a draft payslip for Recruiter using exact reference photo calculations
    rec_person = next(s for s in staff if s.get("email") == "recruiter@kyktechnologies.com")
    gen_res = client.post("/api/payroll/payslips/generate", headers=admin_headers, json={
        "staffKey": rec_person["staffKey"],
        "monthYear": "2026-10",
        "lopDays": 0,
        "basic": 32000,
        "hra": 12800,
        "allowances": 15200,
        "pf": 3840,
        "professionalTax": 200,
        "advanceRecovery": 1000,
        "tax": 0,
        "status": "draft",
        "saveAsDefault": False,
    })
    assert gen_res.status_code in (200, 201), gen_res.get_data(as_text=True)
    slip = gen_res.get_json()["payslip"]
    slip_id = slip["id"]
    assert slip["payPeriod"] == "1\u201331 October 2026"
    assert slip["totalDays"] == 31
    assert slip["paidDays"] == 31
    assert slip["lopDays"] == 0
    assert slip["grossEarnings"] == 60000
    assert slip["deductions"] == 5040
    assert slip["netPay"] == 54960
    assert slip["status"] == "draft"

    # Draft payslip must NOT be visible to recruiter yet
    rec_my_before = client.get("/api/payslips/my", headers=rec_headers).get_json()
    assert not any(p["id"] == slip_id for p in rec_my_before)
    assert client.get(f"/api/payslips/{slip_id}", headers=rec_headers).status_code == 403

    # 3. Publish payslip -> Recruiter immediately sees it; Employee cannot access Recruiter's slip
    pub_res = client.post(f"/api/payroll/payslips/{slip_id}/publish", headers=admin_headers)
    assert pub_res.status_code == 200
    assert pub_res.get_json()["status"] == "published"

    rec_my_after = client.get("/api/payslips/my", headers=rec_headers).get_json()
    matched = next((p for p in rec_my_after if p["id"] == slip_id), None)
    assert matched is not None
    assert matched["netPay"] == 54960

    detail_res = client.get(f"/api/payslips/{slip_id}", headers=rec_headers)
    assert detail_res.status_code == 200
    assert detail_res.get_json()["payslip"]["grossEarnings"] == 60000

    # Other employees cannot inspect someone else's payslip
    assert client.get(f"/api/payslips/{slip_id}", headers=emp_headers).status_code == 403

    # 4. Admin can list & delete generated payslips cleanly
    all_slips = client.get("/api/payroll/payslips?monthYear=2026-10", headers=admin_headers).get_json()
    assert any(p["id"] == slip_id for p in all_slips)
    del_res = client.delete(f"/api/payroll/payslips/{slip_id}", headers=admin_headers)
    assert del_res.status_code == 200


def test_14_custom_employee_id_crud_and_sync(client):
    admin_token, _ = login(client, "admin@kyktechnologies.com", "Admin@12345")
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    email = "empid.test@kyktechnologies.com"

    # 1. Create employee via /api/admin/users with explicit employeeCode
    create_res = client.post("/api/admin/users", headers=admin_headers, json={
        "name": "Meera Shah",
        "email": email,
        "password": "Password@123",
        "role": "employee",
        "employeeCode": "EMP-047",
        "department": "Operations",
        "designation": "Operations Executive",
        "basicSalary": 32000,
    })
    assert create_res.status_code == 201, create_res.get_data(as_text=True)
    created = create_res.get_json()
    assert created["employeeCode"] == "EMP-047"
    uid = created["id"]

    # Duplicate employeeCode must be rejected
    dup_res = client.post("/api/admin/users", headers=admin_headers, json={
        "name": "Duplicate Code",
        "email": "empid.dup@kyktechnologies.com",
        "password": "Password@123",
        "role": "employee",
        "employeeCode": "EMP-047",
    })
    assert dup_res.status_code == 400

    # Payroll staff and user list both reflect EMP-047
    staff = client.get("/api/payroll/staff", headers=admin_headers).get_json()["staff"]
    meera = next(s for s in staff if s["email"] == email)
    assert meera["employeeCode"] == "EMP-047"

    # 2. Update employeeCode via PUT /api/admin/users/<id>
    upd_res = client.put(f"/api/admin/users/{uid}", headers=admin_headers, json={
        "employeeCode": "EMP-147",
    })
    assert upd_res.status_code == 200
    assert upd_res.get_json()["employeeCode"] == "EMP-147"

    emp_token, _ = login(client, email, "Password@123")
    prof_res = client.get("/api/profile", headers={"Authorization": f"Bearer {emp_token}"})
    assert prof_res.status_code == 200
    assert prof_res.get_json()["employeeCode"] == "EMP-147"

    # Cleanup
    assert client.delete(f"/api/admin/users/{uid}?hard=true", headers=admin_headers).status_code == 200


if __name__ == "__main__":
    pytest.main(["-v", __file__])
