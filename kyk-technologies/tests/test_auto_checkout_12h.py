import datetime as _dt
import pytest
from app import (
    app,
    db,
    _today_key,
    _now_local,
    _auto_checkout_stale_records,
    AUTO_CHECKOUT_HOURS,
    COMPANY_TZ,
)


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def login(client, email, password):
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, f"Login failed for {email}: {res.data}"
    data = res.get_json()
    token = data["token"]
    me_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_res.status_code == 200
    admin = me_res.get_json()["admin"]
    return token, admin


def test_auto_checkout_after_12_hours_marks_absent(client):
    """
    Test that when an employee checks in and forgets to check out:
    1. If >= 12 hours have elapsed, they are automatically checked out at checkIn + 12 hours.
    2. workedSeconds is set to 0.
    3. dayStatus is set to 'Absent' (not considered present).
    4. autoCheckedOut and forgotCheckout flags are set.
    """
    token, admin = login(client, "employee@kyktechnologies.com", "Emp@12345")
    headers = {"Authorization": f"Bearer {token}"}

    # Clean previous records for this employee
    all_att = [r for r in db.read("attendance") if r.get("adminId") != admin["id"]]
    db.write("attendance", all_att)

    now = _now_local()
    # Simulate a check-in from yesterday (14 hours ago)
    checkin_dt = now - _dt.timedelta(hours=14)
    checkin_iso = checkin_dt.isoformat()
    yesterday_date = checkin_dt.strftime("%Y-%m-%d")

    row = db.insert("attendance", {
        "adminId": admin["id"],
        "adminName": admin.get("name", "Ananya Rao"),
        "adminEmail": admin.get("email", "employee@kyktechnologies.com"),
        "adminRole": "employee",
        "shift": "morning",
        "date": yesterday_date,
        "checkIn": checkin_iso,
        "checkOut": None,
        "breaks": [{"start": (checkin_dt + _dt.timedelta(hours=4)).isoformat(), "end": None}],
        "onBreak": True,
        "workedSeconds": 0,
        "dayStatus": None,
        "lateByMinutes": 0,
        "earlyLeaveByMinutes": 0,
        "overtimeSeconds": 0,
    })

    # Trigger sweep
    closed = _auto_checkout_stale_records(admin["id"])
    assert len(closed) >= 1

    updated_row = db.find("attendance", row["id"])
    assert updated_row is not None
    assert updated_row["checkOut"] is not None

    # Check that checkOut time is EXACTLY checkIn + 12 hours
    expected_checkout_dt = checkin_dt + _dt.timedelta(hours=AUTO_CHECKOUT_HOURS)
    assert _dt.datetime.fromisoformat(updated_row["checkOut"]) == expected_checkout_dt

    # Check that attendance is NOT considered present
    assert updated_row["dayStatus"] == "Absent"
    assert updated_row["workedSeconds"] == 0
    assert updated_row["workedFormatted"] == "0h 0m 0s"
    assert updated_row["autoCheckedOut"] is True
    assert updated_row["forgotCheckout"] is True
    assert updated_row["onBreak"] is False

    # Check that open break was closed at or before checkout
    for b in updated_row["breaks"]:
        assert b["end"] is not None


def test_can_checkin_next_day_after_stale_forgotten_checkout(client):
    """
    Test that an employee who forgot to check out yesterday is NOT blocked
    from checking in today because the system automatically checked them out.
    """
    token, admin = login(client, "employee@kyktechnologies.com", "Emp@12345")
    headers = {"Authorization": f"Bearer {token}"}

    # Clean records
    all_att = [r for r in db.read("attendance") if r.get("adminId") != admin["id"]]
    db.write("attendance", all_att)

    now = _now_local()
    # Check-in from yesterday (at least 1 day ago) with no check-out
    old_checkin = (now - _dt.timedelta(days=1)).replace(hour=10, minute=0, second=0, microsecond=0)
    old_date = old_checkin.strftime("%Y-%m-%d")

    db.insert("attendance", {
        "adminId": admin["id"],
        "adminName": admin.get("name", "Ananya Rao"),
        "adminEmail": admin.get("email", "employee@kyktechnologies.com"),
        "adminRole": "employee",
        "shift": "morning",
        "date": old_date,
        "checkIn": old_checkin.isoformat(),
        "checkOut": None,
        "breaks": [],
        "onBreak": False,
        "workedSeconds": 0,
        "dayStatus": None,
    })

    # Today's check-in attempt MUST succeed without unclosed-punch error!
    res = client.post("/api/attendance/checkin", headers=headers)
    assert res.status_code == 201, f"Expected 201 check-in, got {res.status_code}: {res.data}"
    data = res.get_json()
    assert data["checkIn"] is not None
    assert data["checkOut"] is None
    assert data["date"] == _today_key()


def test_checkout_attempt_after_auto_checkout_returns_400(client):
    """
    Test that if an employee attempts to manually check out after 12 hours have already
    elapsed and auto-checkout triggered, the system informs them they were auto-checked out
    and marked Absent.
    """
    token, admin = login(client, "employee@kyktechnologies.com", "Emp@12345")
    headers = {"Authorization": f"Bearer {token}"}

    all_att = [r for r in db.read("attendance") if r.get("adminId") != admin["id"]]
    db.write("attendance", all_att)

    now = _now_local()
    old_checkin = now - _dt.timedelta(hours=13)
    today_date = _today_key()

    db.insert("attendance", {
        "adminId": admin["id"],
        "adminName": admin.get("name", "Ananya Rao"),
        "adminEmail": admin.get("email", "employee@kyktechnologies.com"),
        "adminRole": "employee",
        "shift": "morning",
        "date": today_date,
        "checkIn": old_checkin.isoformat(),
        "checkOut": None,
        "breaks": [],
        "onBreak": False,
        "workedSeconds": 0,
        "dayStatus": None,
    })

    # When they hit checkout
    res = client.post("/api/attendance/checkout", headers=headers)
    assert res.status_code == 400
    err = res.get_json()["error"].lower()
    assert "automatically checked out" in err or "absent" in err


def test_calendar_and_admin_register_summary_exclude_auto_absent_from_present(client):
    """
    Test that calendar and admin reports do NOT count auto-checked-out rows as present,
    and DO count them as Absent.
    """
    emp_token, emp_admin = login(client, "employee@kyktechnologies.com", "Emp@12345")
    hr_token, hr_admin = login(client, "hr.manager@kyktechnologies.com", "Hr@12345")

    all_att = [r for r in db.read("attendance") if r.get("adminId") != emp_admin["id"]]
    db.write("attendance", all_att)

    now = _now_local()
    old_checkin = now - _dt.timedelta(hours=14)
    old_date = old_checkin.strftime("%Y-%m-%d")

    db.insert("attendance", {
        "adminId": emp_admin["id"],
        "adminName": emp_admin.get("name", "Ananya Rao"),
        "adminEmail": emp_admin.get("email", "employee@kyktechnologies.com"),
        "adminRole": "employee",
        "shift": "morning",
        "date": old_date,
        "checkIn": old_checkin.isoformat(),
        "checkOut": None,
        "breaks": [],
        "onBreak": False,
        "workedSeconds": 0,
        "dayStatus": None,
    })

    # Trigger employee calendar
    cal_res = client.get(f"/api/attendance/calendar?year={now.year}&month={now.month}", headers={"Authorization": f"Bearer {emp_token}"})
    assert cal_res.status_code == 200
    cal_data = cal_res.get_json()
    summary = cal_data["summary"]

    # Absent must be >= 1, fullDays must not count the absent row
    assert summary["absentDays"] >= 1
    assert summary["fullDays"] == 0
    assert summary["totalHours"] == 0

    # Check HR admin attendance register
    admin_res = client.get(f"/api/admin/attendance?year={now.year}&month={now.month}&userId={emp_admin['id']}", headers={"Authorization": f"Bearer {hr_token}"})
    assert admin_res.status_code == 200
    admin_summary = admin_res.get_json()["summary"]
    assert admin_summary["absent"] >= 1
    assert admin_summary["present"] == 0
