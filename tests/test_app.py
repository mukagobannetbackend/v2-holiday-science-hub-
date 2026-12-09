import io
import app as app_module
from pathlib import Path
import pytest
from app import create_app
from app.db import get_db, now, seed_subscription_plans
from werkzeug.security import generate_password_hash
import json
@pytest.fixture()
def app(tmp_path):
    return create_app({'TESTING':True,'SECRET_KEY':'test','DATABASE_PATH':str(tmp_path/'hub.db'),'UPLOAD_DIR':str(tmp_path/'uploads'),'SEED_DEMO_DATA':True,'WTF_CSRF_ENABLED':False})
@pytest.fixture()
def client(app): return app.test_client()
def login(client,email,password): return client.post('/login',data={'organisation_code':'HOLIDAYSCIENCE','email':email,'password':password},follow_redirects=True)

def test_landing_and_student_login(client):
    assert client.get('/').status_code==200
    response=login(client,'student@holidayhub.local','Student@123')
    assert response.status_code==200
    assert b'Your learning desk' in response.data
    assert b'S2' in response.data

def test_pending_student_cannot_login(client):
    response=client.post('/login',data={'organisation_code':'HOLIDAYSCIENCE','email':'pending@holidayhub.local','password':'Pending@123'},follow_redirects=True)
    assert b'Sign-in failed' in response.data

def test_student_cannot_open_admin_and_class_scope_is_server_enforced(client):
    login(client,'student@holidayhub.local','Student@123')
    assert client.get('/students').status_code==403
    assert client.get('/timetable').status_code==200
    # S4 lesson/resource IDs are denied even if manually requested.
    with client.application.app_context():
        db=get_db(); db.execute("INSERT INTO resources(title,description,filename,level,class_id,subject_id,topic,uploaded_by,created_at) VALUES('S4 note','','nope.pdf','O-Level',4,1,'Cells',1,'2026-11-07T00:00Z')"); db.commit(); rid=db.execute('SELECT last_insert_rowid()').fetchone()[0]
    assert client.get(f'/resource/{rid}/view').status_code==403
    assert client.get(f'/resource/{rid}/reader').status_code==403

def test_admin_approves_payment_and_audit_exists(client):
    login(client,'admin@holidayhub.local','Admin@123')
    assert b'PENDING PAYMENTS' in client.get('/dashboard').data
    response=client.post('/students/4/approve',follow_redirects=True)
    assert response.status_code==200
    with client.application.app_context():
        assert get_db().execute("SELECT status FROM payments WHERE student_id=4").fetchone()[0]=='Approved/Paid'
        assert get_db().execute("SELECT COUNT(*) FROM audit_logs WHERE action='payment_approved'").fetchone()[0]==1

def test_download_request_requires_admin_approval(client):
    login(client,'student@holidayhub.local','Student@123')
    with client.application.app_context():
        db=get_db(); Path(client.application.config['UPLOAD_DIR']).mkdir(parents=True, exist_ok=True); (Path(client.application.config['UPLOAD_DIR'])/'nope.pdf').write_bytes(b'%PDF-1.4\\n% test PDF\\n'); db.execute("INSERT INTO resources(title,description,filename,level,class_id,subject_id,topic,uploaded_by,created_at) VALUES('S2 note','','nope.pdf','O-Level',2,1,'Cells',1,'2026-11-07T00:00Z')"); db.commit(); rid=db.execute('SELECT last_insert_rowid()').fetchone()[0]
    view_response=client.get(f'/resource/{rid}/view')
    assert view_response.status_code==200
    assert view_response.mimetype=='application/pdf'
    assert 'inline' in view_response.headers.get('Content-Disposition','').lower()
    assert 'S2 note.pdf' in view_response.headers.get('Content-Disposition','')
    reader_response=client.get(f'/resource/{rid}/reader')
    assert reader_response.status_code==200
    assert b'Reading mode' in reader_response.data
    assert b'id="pdf-canvas"' in reader_response.data
    assert b'pdfjsLib.getDocument' in reader_response.data
    assert client.get('/static/pdfjs/pdf.min.js').status_code == 200
    assert client.get('/static/pdfjs/pdf.worker.min.js').status_code == 200
    assert b'S2 note' in reader_response.data
    response=client.post('/library',data={'resource_id':rid,'reason':'revision'},follow_redirects=True)
    assert b'Download request sent' in response.data
    assert client.get(f'/resource/{rid}/download').status_code==403
    client.get('/logout'); login(client,'admin@holidayhub.local','Admin@123')
    req=None
    with client.application.app_context(): req=get_db().execute('SELECT id FROM download_requests ORDER BY id DESC LIMIT 1').fetchone()[0]
    client.post(f'/downloads/{req}/approve')
    client.get('/logout'); login(client,'student@holidayhub.local','Student@123')
    download_response=client.get(f'/resource/{rid}/download')
    assert download_response.status_code==200
    assert download_response.mimetype=='application/pdf'
    disposition=download_response.headers.get('Content-Disposition','')
    assert 'attachment' in disposition.lower()
    assert 'S2_note.pdf' in disposition


@pytest.mark.parametrize("extension", [".docx", ".ppt", ".pptx"])
def test_office_resources_use_reader_without_unlocking_download(
    client, app, monkeypatch, extension
):
    upload_dir = Path(app.config["UPLOAD_DIR"])
    upload_dir.mkdir(parents=True, exist_ok=True)

    filename = f"sample{extension}"
    original_content = b"Original Office document"
    (upload_dir / filename).write_bytes(original_content)

    with app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO resources
            (title, description, filename, level, class_id, subject_id,
             topic, uploaded_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("Office resource", "", filename, "O-Level", 2, 1,
             "Revision", 1, now())
        )
        db.commit()
        resource_id = db.execute(
            "SELECT id FROM resources WHERE filename=? ORDER BY id DESC LIMIT 1",
            (filename,)
        ).fetchone()["id"]

    def fake_libreoffice(args, **kwargs):
        output_dir = Path(args[args.index("--outdir") + 1])
        source = Path(args[-1])
        (output_dir / f"{source.stem}.pdf").write_bytes(
            b"%PDF-1.4\nConverted Office document"
        )

        class Result:
            returncode = 0
            stdout = ""
            stderr = ""

        return Result()

    monkeypatch.setattr(app_module.subprocess, "run", fake_libreoffice)

    login(client, "student@holidayhub.local", "Student@123")

    reader = client.get(f"/resource/{resource_id}/reader")
    assert reader.status_code == 200
    assert b'id="pdf-canvas"' in reader.data
    assert f"/resource/{resource_id}/view".encode() in reader.data

    preview = client.get(f"/resource/{resource_id}/view")
    assert preview.status_code == 200
    assert preview.mimetype == "application/pdf"
    assert b"Converted Office document" in preview.data

    # Reading must not grant permission to download the original.
    assert client.get(f"/resource/{resource_id}/download").status_code == 403
    assert (upload_dir / filename).read_bytes() == original_content


@pytest.mark.parametrize("extension", [".docx", ".ppt", ".pptx"])
def test_cloudinary_office_upload_preview_and_download_permissions(
    client, app, monkeypatch, extension
):
    monkeypatch.setenv("CLOUDINARY_CLOUD_NAME", "demo")
    monkeypatch.setenv("CLOUDINARY_API_KEY", "123")
    monkeypatch.setenv("CLOUDINARY_API_SECRET", "test")
    app_module.cloudinary.config(
        cloud_name="demo", api_key="123", api_secret="test", secure=True
    )

    original_content = b"Cloudinary Office original"
    upload_calls = {}

    def fake_upload(stream, **kwargs):
        upload_calls.update(kwargs)
        assert stream.read() == original_content
        return {"public_id": kwargs["public_id"]}

    monkeypatch.setattr(app_module.cloudinary.uploader, "upload", fake_upload)

    login(client, "admin@holidayhub.local", "Admin@123")
    response = client.post(
        "/library",
        data={
            "title": "Cloud Office lesson",
            "level": "O-Level",
            "class_id": "2",
            "subject_id": "1",
            "topic": "Revision",
            "description": "Cloudinary Office test",
            "file": (io.BytesIO(original_content), f"lesson{extension}"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Resource uploaded." in response.data
    assert upload_calls["resource_type"] == "raw"
    assert upload_calls["type"] == "authenticated"
    assert upload_calls["overwrite"] is False
    assert upload_calls["public_id"].endswith(extension)

    with app.app_context():
        resource = get_db().execute(
            "SELECT * FROM resources WHERE title=? ORDER BY id DESC LIMIT 1",
            ("Cloud Office lesson",),
        ).fetchone()
        assert resource is not None
        resource_id = resource["id"]
        assert resource["filename"] == "cld_raw_" + upload_calls["public_id"]

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, limit=-1):
            return original_content[:limit]

    requested_urls = []

    def fake_urlopen(url, timeout=0):
        requested_urls.append(url)
        assert timeout == 30
        return FakeResponse()

    monkeypatch.setattr(app_module.urllib.request, "urlopen", fake_urlopen)

    def fake_libreoffice(args, **kwargs):
        source = Path(args[-1])
        output_dir = Path(args[args.index("--outdir") + 1])
        (output_dir / f"{source.stem}.pdf").write_bytes(
            b"%PDF-1.4\nConverted Cloudinary Office document"
        )

        class Result:
            returncode = 0
            stdout = ""
            stderr = ""

        return Result()

    monkeypatch.setattr(app_module.subprocess, "run", fake_libreoffice)

    client.get("/logout")
    login(client, "student@holidayhub.local", "Student@123")

    reader = client.get(f"/resource/{resource_id}/reader")
    assert reader.status_code == 200
    assert f"/resource/{resource_id}/view".encode() in reader.data

    preview = client.get(f"/resource/{resource_id}/view")
    assert preview.status_code == 200
    assert preview.mimetype == "application/pdf"
    assert b"Converted Cloudinary Office document" in preview.data
    assert requested_urls
    assert "raw/download" in requested_urls[0]

    # Reading does not unlock the original Office download.
    assert client.get(f"/resource/{resource_id}/download").status_code == 403

    client.post(
        "/library",
        data={"resource_id": str(resource_id), "reason": "Offline study"},
        follow_redirects=True,
    )

    client.get("/logout")
    login(client, "admin@holidayhub.local", "Admin@123")
    with app.app_context():
        request_id = get_db().execute(
            "SELECT id FROM download_requests WHERE resource_id=? "
            "ORDER BY id DESC LIMIT 1",
            (resource_id,),
        ).fetchone()["id"]

    client.post(f"/downloads/{request_id}/approve")

    client.get("/logout")
    login(client, "student@holidayhub.local", "Student@123")
    download = client.get(f"/resource/{resource_id}/download")

    assert download.status_code == 302
    assert "raw/download" in download.headers["Location"]
    assert "attachment=1" in download.headers["Location"]

def test_written_test_draft_and_submission_lock(client):
    login(client,'student@holidayhub.local','Student@123')
    response=client.get('/tests'); assert b'Cell structure' in response.data
    response=client.post('/test/1',data={'answer_1':'Membrane answer','answer_2':'Osmosis answer','answer_3':'Difference','action':'draft'},follow_redirects=True)
    assert b'Draft' in response.data
    response=client.post('/test/1',data={'answer_1':'Membrane answer','answer_2':'Osmosis answer','answer_3':'Difference','action':'submit'},follow_redirects=True)
    assert b'Submitted' in response.data
    response=client.post('/test/1',data={'answer_1':'Changed','action':'draft'},follow_redirects=True)
    assert b'already submitted' in response.data


@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("handwritten.pdf", b"%PDF-1.4\n% test PDF\n"),
        ("handwritten.png", b"\x89PNG\r\n\x1a\n" + b"test image data"),
        ("handwritten.jpg", b"\xff\xd8\xff" + b"test image data"),
    ],
)
def test_student_can_upload_valid_script_files(client, filename, content):
    login(client, "student@holidayhub.local", "Student@123")

    response = client.post(
        "/test/1",
        data={
            "action": "draft",
            "script_file": (io.BytesIO(content), filename),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )

    assert response.status_code == 200

    with client.application.app_context():
        db = get_db()
        rows = db.execute(
            "SELECT uploaded_file FROM answers WHERE submission_id=("
            "SELECT id FROM submissions WHERE test_id=1 LIMIT 1)"
        ).fetchall()

        assert rows
        saved_names = {row["uploaded_file"] for row in rows}
        assert len(saved_names) == 1
        saved_name = saved_names.pop()
        assert saved_name
        saved_path = Path(client.application.config["UPLOAD_DIR"]) / saved_name
        assert saved_path.exists()
        assert saved_path.read_bytes() == content


def test_student_upload_rejects_invalid_pdf_signature(client):
    login(client, "student@holidayhub.local", "Student@123")

    response = client.post(
        "/test/1",
        data={
            "action": "draft",
            "script_file": (io.BytesIO(b"not a real PDF"), "fake.pdf"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )

    assert b"The uploaded PDF file is invalid." in response.data

    with client.application.app_context():
        db = get_db()
        assert db.execute(
            "SELECT COUNT(*) FROM submissions WHERE test_id=1"
        ).fetchone()[0] == 0


def test_student_draft_without_new_file_preserves_existing_upload(client):
    login(client, "student@holidayhub.local", "Student@123")

    client.post(
        "/test/1",
        data={
            "action": "draft",
            "script_file": (
                io.BytesIO(b"%PDF-1.4\n% original script\n"),
                "original.pdf",
            ),
        },
        content_type="multipart/form-data",
    )

    with client.application.app_context():
        db = get_db()
        original_name = db.execute(
            "SELECT uploaded_file FROM answers "
            "WHERE uploaded_file IS NOT NULL LIMIT 1"
        ).fetchone()["uploaded_file"]

    response = client.post(
        "/test/1",
        data={"action": "draft", "answer_1": "Updated typed answer"},
        follow_redirects=True,
    )
    assert response.status_code == 200

    with client.application.app_context():
        db = get_db()
        saved_name = db.execute(
            "SELECT uploaded_file FROM answers "
            "WHERE uploaded_file IS NOT NULL LIMIT 1"
        ).fetchone()["uploaded_file"]
        assert saved_name == original_name
        assert (
            Path(client.application.config["UPLOAD_DIR"]) / saved_name
        ).exists()


def test_submitted_script_upload_cannot_be_replaced(client):
    login(client, "student@holidayhub.local", "Student@123")

    client.post(
        "/test/1",
        data={
            "action": "submit",
            "script_file": (
                io.BytesIO(b"%PDF-1.4\n% submitted script\n"),
                "submitted.pdf",
            ),
        },
        content_type="multipart/form-data",
    )

    with client.application.app_context():
        db = get_db()
        original_name = db.execute(
            "SELECT uploaded_file FROM answers "
            "WHERE uploaded_file IS NOT NULL LIMIT 1"
        ).fetchone()["uploaded_file"]

    response = client.post(
        "/test/1",
        data={
            "action": "draft",
            "script_file": (
                io.BytesIO(b"%PDF-1.4\n% replacement script\n"),
                "replacement.pdf",
            ),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )

    assert b"already submitted and locked" in response.data

    with client.application.app_context():
        db = get_db()
        saved_name = db.execute(
            "SELECT uploaded_file FROM answers "
            "WHERE uploaded_file IS NOT NULL LIMIT 1"
        ).fetchone()["uploaded_file"]
        assert saved_name == original_name

def test_teacher_marks_and_releases(client):
    login(client,'student@holidayhub.local','Student@123')
    client.post('/test/1',data={'answer_1':'a','answer_2':'b','answer_3':'c','action':'submit'})
    client.get('/logout'); login(client,'teacher@holidayhub.local','Teacher@123')
    response=client.get('/marking'); assert b'Approved Student' in response.data
    with client.application.app_context(): sid=get_db().execute('SELECT id FROM submissions LIMIT 1').fetchone()[0]
    response=client.post(f'/mark/{sid}',data={'mark_1':'5','mark_2':'4','mark_3':'5','comment_1':'Good','comment_2':'Clear','comment_3':'Well done'},follow_redirects=True)
    assert b'Marks saved' in response.data



def test_teacher_saves_digital_annotations_without_releasing_results(
    client, app
):
    with app.app_context():
        db = get_db()
        questions = db.execute(
            "SELECT id FROM questions WHERE test_id=1 ORDER BY question_number"
        ).fetchall()
        assert questions

        question_ids = [q["id"] for q in questions]

        student = db.execute(
            "SELECT id, organisation_id FROM users WHERE email=?",
            ("student@holidayhub.local",)
        ).fetchone()
        assert student

    login(client, "student@holidayhub.local", "Student@123")

    submission_data = {"action": "submit"}
    for question_id in question_ids:
        submission_data[f"answer_{question_id}"] = "Student answer"

    client.post("/test/1", data=submission_data)

    with app.app_context():
        db = get_db()
        submission = db.execute(
            """
            SELECT id FROM submissions
            WHERE test_id=1 AND student_id=?
            ORDER BY id DESC LIMIT 1
            """,
            (student["id"],)
        ).fetchone()
        assert submission

        answer = db.execute(
            """
            SELECT id FROM answers
            WHERE submission_id=? AND question_id=?
            """,
            (submission["id"], question_ids[0])
        ).fetchone()
        assert answer

        db.execute(
            """
            INSERT INTO answer_drawings
            (answer_id, organisation_id, storage_key,
             original_filename, page_number, uploaded_by, created_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (
                answer["id"],
                student["organisation_id"],
                "cld_assessment_org_1/answer_drawings/annotation-test.png",
                "annotation-test.png",
                student["id"],
                now()
            )
        )
        db.commit()
        submission_id = submission["id"]

    client.get("/logout")
    login(client, "teacher@holidayhub.local", "Teacher@123")

    annotation = {
        "type": "tick",
        "x": 0.2,
        "y": 0.3,
        "x2": 0.4,
        "y2": 0.5
    }

    form_data = {
        "action": "save",
        "annotations_payload": json.dumps({
            f"{question_ids[0]}:1": [annotation]
        })
    }

    for question_id in question_ids:
        form_data[f"mark_{question_id}"] = "0"

    response = client.post(
        f"/mark/{submission_id}",
        data=form_data,
        follow_redirects=True
    )

    assert b"Marks saved without releasing" in response.data

    with app.app_context():
        db = get_db()
        saved = db.execute(
            """
            SELECT annotations_json, updated_by, organisation_id
            FROM answer_annotations
            WHERE submission_id=? AND question_id=? AND page_number=1
            """,
            (submission_id, question_ids[0])
        ).fetchone()

        assert saved
        assert json.loads(saved["annotations_json"]) == [annotation]
        assert saved["updated_by"] is not None
        assert saved["organisation_id"] == student["organisation_id"]

        release = db.execute(
            "SELECT submission_id FROM submission_releases WHERE submission_id=?",
            (submission_id,)
        ).fetchone()
        assert release is None

    reopened_response = client.get(f"/mark/{submission_id}")
    assert reopened_response.status_code == 200
    assert b'"x": 0.2' in reopened_response.data

    invalid_form_data = dict(form_data)
    invalid_form_data["annotations_payload"] = json.dumps({
        f"{question_ids[0]}:2": [annotation]
    })

    invalid_response = client.post(
        f"/mark/{submission_id}",
        data=invalid_form_data,
        follow_redirects=True
    )

    assert invalid_response.status_code == 200
    assert b"Annotation does not match an uploaded answer image" in invalid_response.data

    with app.app_context():
        invalid_saved = get_db().execute(
            """
            SELECT id FROM answer_annotations
            WHERE submission_id=? AND question_id=? AND page_number=2
            """,
            (submission_id, question_ids[0])
        ).fetchone()

        assert invalid_saved is None

def registration_data(**overrides):
    data = {
        'full_name': 'Test Student',
        'email': 'newstudent@example.com',
        'phone': '0700000000',
        'class_id': '2',
        'admission_no': 'TEST-2026-001',
        'guardian_contact': '0711111111',
        'amount': '50000',
        'reference': 'TEST-PAY-001',
        'temporary_password': 'TempPass123!'
    }
    data.update(overrides)
    return data


def test_admin_registers_student_and_student_completes_first_login(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    response = client.post(
        '/students/register',
        data=registration_data(),
        follow_redirects=True
    )
    assert response.status_code == 200
    assert b'Student registered' in response.data

    with client.application.app_context():
        student = get_db().execute(
            "SELECT * FROM users WHERE email = ?",
            ('newstudent@example.com',)
        ).fetchone()

        assert student is not None
        student_id = student['id']
        assert student['role'] == 'student'
        assert student['is_active'] == 0
        assert student['must_change_password'] == 0

        payment = get_db().execute(
            "SELECT * FROM payments WHERE student_id = ?",
            (student_id,)
        ).fetchone()

        assert payment['status'] == 'Pending'
        assert payment['amount'] == 50000
        assert payment['reference'] == 'TEST-PAY-001'

    # A separate browser session cannot log in before payment approval.
    student_client = client.application.test_client()
    response = login(
        student_client,
        'newstudent@example.com',
        'TempPass123!'
    )
    assert b'Sign-in failed' in response.data

    # The administrator approves the student's pending payment.
    response = client.post(
        f'/students/{student_id}/approve',
        follow_redirects=True
    )
    assert response.status_code == 200
    assert b'Payment approved' in response.data

    with client.application.app_context():
        student = get_db().execute(
            "SELECT * FROM users WHERE id = ?",
            (student_id,)
        ).fetchone()

        payment = get_db().execute(
            "SELECT * FROM payments WHERE student_id = ?",
            (student_id,)
        ).fetchone()

        assert student['is_active'] == 1
        assert student['must_change_password'] == 1
        assert payment['status'] == 'Approved/Paid'

    # After approval, the student can log in but must change the password.
    response = login(
        student_client,
        'newstudent@example.com',
        'TempPass123!'
    )
    assert b'Choose a new password' in response.data

    response = student_client.post(
        '/change-password',
        data={
            'password': 'NewSecurePass456!',
            'confirm': 'NewSecurePass456!'
        },
        follow_redirects=True
    )
    assert response.status_code == 200
    assert b'Password updated' in response.data

    student_client.get('/logout')

    response = login(
        student_client,
        'newstudent@example.com',
        'NewSecurePass456!'
    )
    assert response.status_code == 200
    assert b'Your learning desk' in response.data

    with client.application.app_context():
        student = get_db().execute(
            "SELECT must_change_password FROM users WHERE id = ?",
            (student_id,)
        ).fetchone()
        assert student['must_change_password'] == 0


def test_registration_rejects_duplicate_details_and_invalid_class(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    response = client.post(
        '/students/register',
        data=registration_data(),
        follow_redirects=True
    )
    assert b'Student registered' in response.data

    # Duplicate email.
    response = client.post(
        '/students/register',
        data=registration_data(
            admission_no='TEST-2026-002',
            reference='TEST-PAY-002'
        ),
        follow_redirects=True
    )
    assert b'already registered' in response.data

    # Duplicate admission number.
    response = client.post(
        '/students/register',
        data=registration_data(
            email='anotherstudent@example.com',
            admission_no='TEST-2026-001',
            reference='TEST-PAY-003'
        ),
        follow_redirects=True
    )
    assert b'admission number is already in use' in response.data

    # Duplicate payment reference.
    response = client.post(
        '/students/register',
        data=registration_data(
            email='thirdstudent@example.com',
            admission_no='TEST-2026-003',
            reference='TEST-PAY-001'
        ),
        follow_redirects=True
    )
    assert b'payment reference is already recorded' in response.data

    # Invalid class.
    response = client.post(
        '/students/register',
        data=registration_data(
            email='fourthstudent@example.com',
            admission_no='TEST-2026-004',
            reference='TEST-PAY-004',
            class_id='99999'
        ),
        follow_redirects=True
    )
    assert b'Select a valid class' in response.data

    with client.application.app_context():
        count = get_db().execute(
            "SELECT COUNT(*) FROM users WHERE role='student' AND email LIKE '%@example.com'"
        ).fetchone()[0]
        assert count == 1


def test_student_cannot_register_other_students(client):
    login(client, 'student@holidayhub.local', 'Student@123')

    response = client.post(
        '/students/register',
        data=registration_data(),
        follow_redirects=True
    )

    assert response.status_code == 403

    with client.application.app_context():
        student = get_db().execute(
            "SELECT id FROM users WHERE email = ?",
            ('newstudent@example.com',)
        ).fetchone()
        assert student is None



def test_teacher_cannot_access_admin_only_pages(client):
    login(client, 'teacher@holidayhub.local', 'Teacher@123')

    for path in ['/students', '/audit', '/admin/staff', '/export/students.csv']:
        response = client.get(path)
        assert response.status_code == 403, f"Teacher unexpectedly accessed {path}"


def test_teacher_can_access_teaching_pages(client):
    login(client, 'teacher@holidayhub.local', 'Teacher@123')

    for path in ['/library', '/timetable', '/tests', '/marking', '/videos']:
        response = client.get(path)
        assert response.status_code == 200, f"Teacher could not access {path}"


def test_admin_can_access_admin_and_teaching_pages(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    for path in [
        '/students', '/audit', '/admin/staff', '/export/students.csv',
        '/library', '/timetable', '/tests', '/marking', '/videos'
    ]:
        response = client.get(path)
        assert response.status_code == 200, f"Admin could not access {path}"


def test_teacher_dashboard_hides_admin_navigation(client):
    login(client, 'teacher@holidayhub.local', 'Teacher@123')
    response = client.get('/dashboard')

    assert response.status_code == 200
    assert b'href="/students"' not in response.data
    assert b'href="/admin/staff"' not in response.data
    assert b'href="/audit"' not in response.data


def test_marked_test_zip_download_permissions_and_contents(client, monkeypatch):
    import zipfile
    from datetime import datetime, timezone, timedelta

    class FakeImageResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, limit=-1):
            content = bytes([137, 80, 78, 71, 13, 10, 26, 10]) + b"mock-answer-image"
            return content[:limit]

    monkeypatch.setattr(
        app_module.cloudinary.utils,
        "private_download_url",
        lambda *args, **kwargs: "https://cloudinary.test/signed-image"
    )
    monkeypatch.setattr(
        app_module.urllib.request,
        "urlopen",
        lambda url, timeout=30: FakeImageResponse()
    )

    # Student submits the test normally.
    login(client, 'student@holidayhub.local', 'Student@123')

    with client.application.app_context():
        db = get_db()
        questions = db.execute(
            "SELECT id FROM questions WHERE test_id=1 ORDER BY question_number"
        ).fetchall()
        question_ids = [q['id'] for q in questions]

    assert len(question_ids) > 0

    answers_data = {'action': 'submit'}
    for qid in question_ids:
        answers_data[f'answer_{qid}'] = '<script>student answer</script>'

    response = client.post('/test/1', data=answers_data, follow_redirects=True)
    assert response.status_code == 200

    with client.application.app_context():
        db = get_db()
        submission = db.execute(
            "SELECT id FROM submissions WHERE test_id=1 AND student_id=("
            "SELECT id FROM users WHERE email='student@holidayhub.local')"
        ).fetchone()
        assert submission is not None
        submission_id = submission['id']
        student = db.execute(
            "SELECT id, organisation_id FROM users WHERE email=?",
            ("student@holidayhub.local",)
        ).fetchone()
        teacher = db.execute(
            "SELECT id FROM users WHERE email=?",
            ("teacher@holidayhub.local",)
        ).fetchone()
        answer = db.execute(
            "SELECT id FROM answers WHERE submission_id=? AND question_id=?",
            (submission_id, question_ids[0])
        ).fetchone()

        script_name = "zip-test-script.pdf"
        script_path = Path(client.application.config["UPLOAD_DIR"]) / script_name
        script_path.write_bytes(b"%PDF-1.4 original student script")

        db.execute(
            "UPDATE answers SET uploaded_file=? WHERE id=? AND organisation_id=?",
            (script_name, answer["id"], student["organisation_id"])
        )
        db.execute(
            """
            INSERT INTO answer_drawings
            (answer_id, organisation_id, storage_key,
             original_filename, page_number, uploaded_by, created_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (
                answer["id"], student["organisation_id"],
                "cld_assessment_org_1/answer_drawings/zip-test.png",
                "zip-test.png", student["id"], now()
            )
        )
        db.execute(
            """
            INSERT INTO answer_annotations
            (submission_id, question_id, page_number,
             annotations_json, updated_by, updated_at, organisation_id)
            VALUES (?, ?, 1, ?, ?, ?, ?)
            """,
            (
                submission_id, question_ids[0],
                json.dumps([{"type": "tick", "x": 0.2, "y": 0.3}]),
                teacher["id"], now(), student["organisation_id"]
            )
        )
        db.commit()

    # Teacher marks the script and uploads the original PDF guide.
    teacher_client = client.application.test_client()
    login(teacher_client, 'teacher@holidayhub.local', 'Teacher@123')

    marking_data = {}
    for qid in question_ids:
        marking_data[f'mark_{qid}'] = '5'
        marking_data[f'comment_{qid}'] = 'Good work from the student.'

    marking_data['action'] = 'release'
    marking_data['marking_guide'] = (
        io.BytesIO(b'%PDF-1.4\n% test marking guide'),
        'marking_guide.pdf'
    )

    response = teacher_client.post(
        f'/mark/{submission_id}',
        data=marking_data,
        content_type='multipart/form-data',
        follow_redirects=True
    )
    assert response.status_code == 200

    with client.application.app_context():
        db = get_db()
        guide = db.execute(
            "SELECT * FROM test_marking_guides WHERE test_id=1"
        ).fetchone()
        assert guide is not None

        marked = db.execute(
            "SELECT COUNT(*) FROM marks WHERE submission_id=?",
            (submission_id,)
        ).fetchone()[0]
        assert marked == len(question_ids)

        released = db.execute(
            "SELECT submission_id FROM submission_releases WHERE submission_id=?",
            (submission_id,)
        ).fetchone()
        assert released is not None

    # Student can download their own marked test immediately after release.
    client.post('/logout')
    login(client, 'student@holidayhub.local', 'Student@123')

    with client.application.app_context():
        db = get_db()
        request_count_before = db.execute(
            "SELECT COUNT(*) FROM test_download_requests"
        ).fetchone()[0]
        student_id = db.execute(
            "SELECT id FROM users WHERE email='student@holidayhub.local'"
        ).fetchone()['id']
        admin_id = db.execute(
            "SELECT id FROM users WHERE email='admin@holidayhub.local'"
        ).fetchone()['id']

    # The retired request endpoint must not create a new request.
    response = client.post(
        f'/test-submission/{submission_id}/download-request',
        data={'reason': 'I want to keep my marked work.'},
        follow_redirects=True
    )
    assert response.status_code == 200

    with client.application.app_context():
        request_count_after = get_db().execute(
            "SELECT COUNT(*) FROM test_download_requests"
        ).fetchone()[0]
        assert request_count_after == request_count_before

    # Student downloads the ZIP without admin approval.
    student_download = client.get(
        f'/test-submission/{submission_id}/download'
    )
    assert student_download.status_code == 200
    assert student_download.mimetype == 'application/zip'

    with zipfile.ZipFile(io.BytesIO(student_download.data)) as archive:
        names = set(archive.namelist())
        assert {
            'marked_test_report.html',
            'marking_guide.pdf',
            'student_answers_and_marks.json',
            'teacher_annotations.json'
        }.issubset(names)

        answers_export = json.loads(
            archive.read('student_answers_and_marks.json')
        )
        assert answers_export[0]['answer'] == '<script>student answer</script>'
        assert answers_export[0]['teacher_comment'] == 'Good work from the student.'

        annotations_export = json.loads(
            archive.read('teacher_annotations.json')
        )
        assert isinstance(annotations_export, list)
        assert annotations_export[0]['annotations'][0]['type'] == 'tick'

        script_entry = 'student_script/zip-test-script.pdf'
        assert script_entry in names
        assert archive.read(script_entry).startswith(b'%PDF-1.4 original')

        image_entries = [
            name for name in names
            if name.startswith('answer_images/question_')
        ]
        assert len(image_entries) == 1
        assert archive.read(image_entries[0]).startswith(
            bytes([137, 80, 78, 71, 13, 10, 26, 10])
        )

        report = archive.read('marked_test_report.html').decode('utf-8')
        assert '&lt;script&gt;student answer&lt;/script&gt;' in report
        assert 'Good work from the student.' in report
        assert 'Marked Test Report' in report
        assert archive.read('marking_guide.pdf').startswith(b'%PDF-1.4')

    # A student must not download another user's marked submission.
    with client.application.app_context():
        db = get_db()
        db.execute(
            "UPDATE submissions SET student_id=? WHERE id=?",
            (admin_id, submission_id)
        )
        db.commit()

    assert client.get(
        f'/test-submission/{submission_id}/download'
    ).status_code == 403

    # Restore the original submission owner.
    with client.application.app_context():
        db = get_db()
        db.execute(
            "UPDATE submissions SET student_id=? WHERE id=?",
            (student_id, submission_id)
        )
        db.commit()

    # Teacher and administrator can download directly.
    teacher_download = teacher_client.get(
        f'/test-submission/{submission_id}/download'
    )
    assert teacher_download.status_code == 200
    assert teacher_download.mimetype == 'application/zip'

    admin_client = client.application.test_client()
    login(admin_client, 'admin@holidayhub.local', 'Admin@123')

    admin_download = admin_client.get(
        f'/test-submission/{submission_id}/download'
    )
    assert admin_download.status_code == 200
    assert admin_download.mimetype == 'application/zip'



def test_marked_results_release_is_individual_per_student(app):
    student_a = app.test_client()
    student_b = app.test_client()
    teacher = app.test_client()

    # Create a second approved student in the same class.
    with app.app_context():
        db = get_db()
        existing_student = db.execute(
            "SELECT class_id, organisation_id FROM student_profiles "
            "WHERE user_id=(SELECT id FROM users "
            "WHERE email='student@holidayhub.local')"
        ).fetchone()
        admin_id = db.execute(
            "SELECT id FROM users WHERE email='admin@holidayhub.local'"
        ).fetchone()['id']

        cursor = db.execute(
            """
            INSERT INTO users (
                full_name, email, phone, password_hash, role,
                is_active, must_change_password, created_at, organisation_id
            )
            VALUES (?, ?, ?, ?, 'student', 1, 0, ? , ?)
            """,
            (
                'Second Approved Student',
                'student2@holidayhub.local',
                '0700000099',
                generate_password_hash('Student2@123'),
                now(),
                existing_student['organisation_id']
            )
        )
        student_b_id = cursor.lastrowid

        db.execute(
            """
            INSERT INTO student_profiles (user_id, class_id, organisation_id)
            VALUES (?, ?, ?)
            """,
            (
                student_b_id,
                existing_student['class_id'],
                existing_student['organisation_id']
            )
        )

        db.execute(
            """
            INSERT INTO payments (
                student_id, amount, currency, reference,
                status, verified_by, verified_at, organisation_id
            )
            VALUES (?, 50000, 'UGX', ?, 'Approved/Paid', ?, ?, ?)
            """,
            (
                student_b_id, 'TEST-STUDENT-2', admin_id, now(),
                existing_student['organisation_id']
            )
        )
        db.commit()

        questions = db.execute(
            "SELECT id FROM questions WHERE test_id=1 ORDER BY question_number"
        ).fetchall()
        question_ids = [q['id'] for q in questions]

    assert question_ids

    # Both students submit the same test through the normal student page.
    for client, email, password in (
        (student_a, 'student@holidayhub.local', 'Student@123'),
        (student_b, 'student2@holidayhub.local', 'Student2@123')
    ):
        login(client, email, password)
        answers = {'action': 'submit'}
        for qid in question_ids:
            answers[f'answer_{qid}'] = 'My submitted answer'

        response = client.post(
            '/test/1', data=answers, follow_redirects=True
        )
        assert response.status_code == 200

    with app.app_context():
        db = get_db()
        submission_a = db.execute(
            """
            SELECT id FROM submissions
            WHERE test_id=1 AND student_id=(
                SELECT id FROM users WHERE email='student@holidayhub.local'
            )
            """
        ).fetchone()['id']

        submission_b = db.execute(
            """
            SELECT id FROM submissions
            WHERE test_id=1 AND student_id=?
            """,
            (student_b_id,)
        ).fetchone()['id']

        teacher_id = db.execute(
            "SELECT id FROM users WHERE email='teacher@holidayhub.local'"
        ).fetchone()['id']

    # Teacher marks and releases Student A's result only.
    login(teacher, 'teacher@holidayhub.local', 'Teacher@123')

    marks_data = {}
    for qid in question_ids:
        marks_data[f'mark_{qid}'] = '5'
        marks_data[f'comment_{qid}'] = 'Good work.'

    marks_data['action'] = 'release'
    marks_data['marking_guide'] = (
        io.BytesIO(b'%PDF-1.4\n% test guide'),
        'marking_guide.pdf'
    )

    response = teacher.post(
        f'/mark/{submission_a}',
        data=marks_data,
        content_type='multipart/form-data',
        follow_redirects=True
    )
    assert response.status_code == 200

    # Student B is also fully marked, but has not been individually released.
    with app.app_context():
        db = get_db()
        for qid in question_ids:
            db.execute(
                """
                INSERT INTO marks (
                    submission_id, question_id, marks_awarded,
                    teacher_comment, marked_by, released_at
                )
                VALUES (?, ?, 5, 'Awaiting release', ?, ?)
                """,
                (submission_b, qid, teacher_id, now())
            )
        db.commit()

        marked_count = db.execute(
            "SELECT COUNT(*) FROM marks WHERE submission_id=?",
            (submission_b,)
        ).fetchone()[0]
        release_b = db.execute(
            "SELECT submission_id FROM submission_releases "
            "WHERE submission_id=?",
            (submission_b,)
        ).fetchone()

        assert marked_count == len(question_ids)
        assert release_b is None

    # Student A can download; Student B cannot download A's released result
    # or their own fully marked but unreleased result.
    assert student_a.get(
        f'/test-submission/{submission_a}/download'
    ).status_code == 200

    assert student_b.get(
        f'/test-submission/{submission_b}/download'
    ).status_code == 403

    # Released-results pages enforce ownership and individual release.
    released_page_a = student_a.get(
        f'/released-results/{submission_a}'
    )
    assert released_page_a.status_code == 200
    assert (
        f'/test-submission/{submission_a}/download'.encode()
        in released_page_a.data
    )
    assert student_b.get(
        f'/released-results/{submission_a}'
    ).status_code == 403
    assert student_b.get(
        f'/released-results/{submission_b}'
    ).status_code == 403

    # The dashboard shows only individually released results.
    dashboard_a = student_a.get('/dashboard')
    dashboard_b = student_b.get('/dashboard')

    assert dashboard_a.status_code == 200
    assert dashboard_b.status_code == 200
    assert (
        f'/released-results/{submission_a}'.encode()
        in dashboard_a.data
    )
    assert (
        f'/released-results/{submission_a}'.encode()
        not in dashboard_b.data
    )
    assert (
        f'/released-results/{submission_b}'.encode()
        not in dashboard_b.data
    )

    # Teacher releases Student B's own result using a fresh form.
    marks_data_b = {}
    for qid in question_ids:
        marks_data_b[f'mark_{qid}'] = '5'
        marks_data_b[f'comment_{qid}'] = 'Good work.'

    marks_data_b['action'] = 'release'
    response = teacher.post(
        f'/mark/{submission_b}',
        data=marks_data_b,
        follow_redirects=True
    )
    assert response.status_code == 200

    with app.app_context():
        release_b = get_db().execute(
            "SELECT submission_id FROM submission_releases "
            "WHERE submission_id=?",
            (submission_b,)
        ).fetchone()
        assert release_b is not None

    # Student B can now download without admin approval.
    assert student_b.get(
        f'/test-submission/{submission_b}/download'
    ).status_code == 200
    assert student_b.get(
        f'/released-results/{submission_b}'
    ).status_code == 200

    dashboard_b = student_b.get('/dashboard')
    assert dashboard_b.status_code == 200
    assert (
        f'/released-results/{submission_b}'.encode()
        in dashboard_b.data
    )
    assert (
        f'/released-results/{submission_a}'.encode()
        not in dashboard_b.data
    )


def test_second_student_device_takes_over_and_first_can_login_again(app):
    device_a = app.test_client()
    device_b = app.test_client()

    # Device A logs in first.
    response_a = login(
        device_a, 'student@holidayhub.local', 'Student@123'
    )
    assert response_a.status_code == 200
    assert device_a.get('/timetable').status_code == 200

    # Device B logs in using the same student account.
    response_b = login(
        device_b, 'student@holidayhub.local', 'Student@123'
    )
    assert response_b.status_code == 200
    assert device_b.get('/timetable').status_code == 200

    # Device A must now be asked to sign in again.
    response_a = device_a.get('/timetable')
    assert response_a.status_code == 302
    assert '/login' in response_a.headers['Location']

    # Logging out from Device A must not remove Device B's session.
    device_a.get('/logout')
    assert device_b.get('/timetable').status_code == 200

    # Device A can log in again and take over normally.
    response_a = login(
        device_a, 'student@holidayhub.local', 'Student@123'
    )
    assert response_a.status_code == 200
    assert device_a.get('/timetable').status_code == 200

    # Device B is now the old device.
    response_b = device_b.get('/timetable')
    assert response_b.status_code == 302
    assert '/login' in response_b.headers['Location']


def test_bulk_suspend_updates_selected_students_and_audits_each(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    with client.application.app_context():
        db = get_db()
        student_ids = [
            db.execute(
                "SELECT id FROM users WHERE email=?",
                (email,)
            ).fetchone()['id']
            for email in (
                'student@holidayhub.local',
                'pending@holidayhub.local'
            )
        ]

    response = client.post(
        '/students/bulk-action',
        data={
            'action': 'suspend',
            'student_ids': [str(value) for value in student_ids]
        },
        follow_redirects=True
    )
    assert response.status_code == 200

    with client.application.app_context():
        db = get_db()
        for student_id in student_ids:
            account = db.execute(
                "SELECT is_active FROM users WHERE id=?",
                (student_id,)
            ).fetchone()
            assert account['is_active'] == 0

        audit_count = db.execute(
            """
            SELECT COUNT(*) FROM audit_logs
            WHERE action='account_suspended'
              AND details='Performed through bulk student management.'
            """
        ).fetchone()[0]
        assert audit_count == 2


def test_bulk_restore_only_reactivates_students_with_approved_payment(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    with client.application.app_context():
        db = get_db()
        approved_id = db.execute(
            "SELECT id FROM users WHERE email='student@holidayhub.local'"
        ).fetchone()['id']
        pending_id = db.execute(
            "SELECT id FROM users WHERE email='pending@holidayhub.local'"
        ).fetchone()['id']

        db.execute(
            "UPDATE users SET is_active=0 WHERE id IN (?, ?)",
            (approved_id, pending_id)
        )
        db.commit()

    response = client.post(
        '/students/bulk-action',
        data={
            'action': 'restore',
            'student_ids': [str(approved_id), str(pending_id)]
        },
        follow_redirects=True
    )
    assert response.status_code == 200
    assert b'1 student account(s) restored' in response.data
    assert b'1 account(s) were not restored' in response.data

    with client.application.app_context():
        db = get_db()
        approved = db.execute(
            "SELECT is_active FROM users WHERE id=?",
            (approved_id,)
        ).fetchone()
        pending = db.execute(
            "SELECT is_active FROM users WHERE id=?",
            (pending_id,)
        ).fetchone()

        assert approved['is_active'] == 1
        assert pending['is_active'] == 0


def test_bulk_hide_and_show_do_not_change_account_status(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    with client.application.app_context():
        db = get_db()
        student_id = db.execute(
            "SELECT id FROM users WHERE email='student@holidayhub.local'"
        ).fetchone()['id']

        db.execute(
            "UPDATE users SET is_active=0 WHERE id=?",
            (student_id,)
        )
        db.commit()

    hidden_response = client.post(
        '/students/bulk-action',
        data={'action': 'hide', 'student_ids': str(student_id)},
        follow_redirects=True
    )
    assert hidden_response.status_code == 200

    with client.application.app_context():
        db = get_db()
        account = db.execute(
            "SELECT is_active, is_hidden FROM users WHERE id=?",
            (student_id,)
        ).fetchone()
        assert account['is_active'] == 0
        assert account['is_hidden'] == 1

    shown_response = client.post(
        '/students/bulk-action',
        data={'action': 'show', 'student_ids': str(student_id)},
        follow_redirects=True
    )
    assert shown_response.status_code == 200

    with client.application.app_context():
        account = get_db().execute(
            "SELECT is_active, is_hidden FROM users WHERE id=?",
            (student_id,)
        ).fetchone()
        assert account['is_active'] == 0
        assert account['is_hidden'] == 0


def test_bulk_action_invalid_selection_makes_no_partial_changes(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    with client.application.app_context():
        student_id = get_db().execute(
            "SELECT id FROM users WHERE email='student@holidayhub.local'"
        ).fetchone()['id']

    response = client.post(
        '/students/bulk-action',
        data={
            'action': 'suspend',
            'student_ids': [str(student_id), '999999']
        },
        follow_redirects=True
    )
    assert response.status_code == 200
    assert b'No changes were made' in response.data

    with client.application.app_context():
        account = get_db().execute(
            "SELECT is_active FROM users WHERE id=?",
            (student_id,)
        ).fetchone()
        assert account['is_active'] == 1


def test_non_admin_cannot_use_bulk_student_management(client):
    login(client, 'student@holidayhub.local', 'Student@123')

    response = client.post(
        '/students/bulk-action',
        data={'action': 'suspend', 'student_ids': '4'}
    )
    assert response.status_code == 403

# ---------------------------------------------------------------------
# Bulk learning-resource permission regression tests
# ---------------------------------------------------------------------

def _add_permission_test_resource(client, title, filename, class_id=2):
    upload_dir = Path(client.application.config['UPLOAD_DIR'])
    upload_dir.mkdir(parents=True, exist_ok=True)
    (upload_dir / filename).write_bytes(b'%PDF-1.4\n% permission test PDF\n')

    with client.application.app_context():
        db = get_db()
        class_row = db.execute("SELECT organisation_id FROM classes WHERE id=?", (class_id,)).fetchone()
        assert class_row is not None
        organisation_id = class_row["organisation_id"]
        db.execute(
            """
            INSERT INTO resources
            (title, description, filename, level, class_id,
             subject_id, topic, uploaded_by, created_at, organisation_id)
            VALUES (?, '', ?, 'O-Level', ?, 1, 'Cells', 1, ?, ?)
            """,
            (title, filename, class_id, now(), organisation_id)
        )
        db.commit()
        return db.execute(
            "SELECT id FROM resources WHERE filename=?",
            (filename,)
        ).fetchone()['id']


def _add_second_s2_permission_test_student(client):
    with client.application.app_context():
        db = get_db()
        class_row = db.execute(
            "SELECT organisation_id FROM classes WHERE id=?",
            (2,)
        ).fetchone()
        assert class_row is not None
        organisation_id = class_row['organisation_id']

        db.execute(
            """
            INSERT INTO users
            (full_name, email, phone, password_hash, role,
             is_active, must_change_password, created_at, organisation_id)
            VALUES (?, ?, '', ?, 'student', 1, 0, ?, ?)
            """,
            (
                'Second S2 Student',
                'second-s2-permission-test@holidayhub.local',
                generate_password_hash('SecondStudent@123'),
                now(),
                organisation_id
            )
        )
        student_id = db.execute(
            "SELECT id FROM users WHERE email=?",
            ('second-s2-permission-test@holidayhub.local',)
        ).fetchone()['id']

        db.execute(
            """
            INSERT INTO student_profiles
            (user_id, class_id, admission_no, guardian_contact, organisation_id)
            VALUES (?, 2, ?, '', ?)
            """,
            (student_id, 'HCH-TEST-S2-002', organisation_id)
        )
        db.commit()
        return student_id


def test_bulk_resource_grant_supports_multiple_students_and_resources(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    second_student_id = _add_second_s2_permission_test_student(client)
    resource_one = _add_permission_test_resource(
        client, 'Bulk permission note one', 'bulk-permission-one.pdf'
    )
    resource_two = _add_permission_test_resource(
        client, 'Bulk permission note two', 'bulk-permission-two.pdf'
    )

    with client.application.app_context():
        db = get_db()
        first_student_id = db.execute(
            "SELECT id FROM users WHERE email='student@holidayhub.local'"
        ).fetchone()['id']
        admin_id = db.execute(
            "SELECT id FROM users WHERE email='admin@holidayhub.local'"
        ).fetchone()['id']

    grant_data = {
        'class_id': '2',
        'student_ids': [str(first_student_id), str(second_student_id)],
        'resource_ids': [str(resource_one), str(resource_two)]
    }

    response = client.post(
        '/admin/resource-permissions/grant',
        data=grant_data,
        follow_redirects=True
    )
    assert response.status_code == 200

    with client.application.app_context():
        db = get_db()
        grants = db.execute(
            """
            SELECT student_id, resource_id, granted_by, granted_at
            FROM resource_access_grants
            ORDER BY student_id, resource_id
            """
        ).fetchall()

        assert len(grants) == 4
        assert all(grant['granted_by'] == admin_id for grant in grants)
        assert all(grant['granted_at'] for grant in grants)
        assert {
            (grant['student_id'], grant['resource_id'])
            for grant in grants
        } == {
            (first_student_id, resource_one),
            (first_student_id, resource_two),
            (second_student_id, resource_one),
            (second_student_id, resource_two)
        }

        audit_count = db.execute(
            """
            SELECT COUNT(*) FROM audit_logs
            WHERE action='resource_access_granted'
            """
        ).fetchone()[0]
        assert audit_count == 4

    # Repeating the same grant must not create duplicate active permissions.
    response = client.post(
        '/admin/resource-permissions/grant',
        data=grant_data,
        follow_redirects=True
    )
    assert response.status_code == 200

    with client.application.app_context():
        active_count = get_db().execute(
            """
            SELECT COUNT(*) FROM resource_access_grants
            WHERE revoked_at IS NULL
            """
        ).fetchone()[0]
        assert active_count == 4


def test_revoking_bulk_grant_preserves_individual_download_approval(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')
    resource_id = _add_permission_test_resource(
        client, 'Independent approval note', 'individual-approval-note.pdf'
    )

    client.get('/logout')
    login(client, 'student@holidayhub.local', 'Student@123')

    request_response = client.post(
        '/library',
        data={
            'resource_id': str(resource_id),
            'reason': 'Revision'
        },
        follow_redirects=True
    )
    assert b'Download request sent' in request_response.data

    client.get('/logout')
    login(client, 'admin@holidayhub.local', 'Admin@123')

    with client.application.app_context():
        db = get_db()
        request_id = db.execute(
            """
            SELECT id FROM download_requests
            WHERE resource_id=?
            ORDER BY id DESC LIMIT 1
            """,
            (resource_id,)
        ).fetchone()['id']

    approval_response = client.post(
        f'/downloads/{request_id}/approve',
        follow_redirects=True
    )
    assert approval_response.status_code == 200

    with client.application.app_context():
        student_id = get_db().execute(
            "SELECT id FROM users WHERE email='student@holidayhub.local'"
        ).fetchone()['id']

    grant_response = client.post(
        '/admin/resource-permissions/grant',
        data={
            'class_id': '2',
            'student_ids': str(student_id),
            'resource_ids': str(resource_id)
        },
        follow_redirects=True
    )
    assert grant_response.status_code == 200

    with client.application.app_context():
        grant_id = get_db().execute(
            """
            SELECT id FROM resource_access_grants
            WHERE resource_id=? AND revoked_at IS NULL
            """,
            (resource_id,)
        ).fetchone()['id']

    revoke_response = client.post(
        '/admin/resource-permissions/revoke',
        data={
            'class_id': '2',
            'grant_ids': str(grant_id)
        },
        follow_redirects=True
    )
    assert revoke_response.status_code == 200

    with client.application.app_context():
        revoked = get_db().execute(
            """
            SELECT revoked_by, revoked_at
            FROM resource_access_grants WHERE id=?
            """,
            (grant_id,)
        ).fetchone()
        assert revoked['revoked_by'] is not None
        assert revoked['revoked_at']

        individual_approval = get_db().execute(
            """
            SELECT status, expires_at FROM download_requests
            WHERE id=?
            """,
            (request_id,)
        ).fetchone()
        assert individual_approval['status'] == 'Approved'
        assert individual_approval['expires_at']

    client.get('/logout')
    login(client, 'student@holidayhub.local', 'Student@123')

    # The independent individual approval must still permit downloading.
    assert client.get(
        f'/resource/{resource_id}/download'
    ).status_code == 200

    # Online reading must remain available too.
    assert client.get(
        f'/resource/{resource_id}/reader'
    ).status_code == 200


def test_bulk_resource_grant_rejects_mixed_class_selection_without_partial_changes(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    resource_id = _add_permission_test_resource(
        client, 'S2 class restriction note', 's2-class-restriction.pdf'
    )

    with client.application.app_context():
        db = get_db()
        s2_student_id = db.execute(
            "SELECT id FROM users WHERE email='student@holidayhub.local'"
        ).fetchone()['id']
        s4_student_id = db.execute(
            "SELECT id FROM users WHERE email='pending@holidayhub.local'"
        ).fetchone()['id']

    response = client.post(
        '/admin/resource-permissions/grant',
        data={
            'class_id': '2',
            'student_ids': [str(s2_student_id), str(s4_student_id)],
            'resource_ids': str(resource_id)
        },
        follow_redirects=True
    )
    assert response.status_code == 200
    assert b'No permissions were changed' in response.data

    with client.application.app_context():
        count = get_db().execute(
            """
            SELECT COUNT(*) FROM resource_access_grants
            WHERE resource_id=?
            """,
            (resource_id,)
        ).fetchone()[0]
        assert count == 0


def test_student_cannot_open_or_submit_bulk_resource_permissions(client):
    login(client, 'student@holidayhub.local', 'Student@123')

    assert client.get('/admin/resource-permissions').status_code == 403

    response = client.post(
        '/admin/resource-permissions/grant',
        data={
            'class_id': '2',
            'student_ids': '2',
            'resource_ids': '1'
        }
    )
    assert response.status_code == 403



def test_staff_photo_cloudinary_upload_display_and_delete(client, app, monkeypatch):
    import cloudinary.uploader
    import cloudinary.utils

    monkeypatch.setenv("CLOUDINARY_CLOUD_NAME", "test-cloud")
    monkeypatch.setenv("CLOUDINARY_API_KEY", "test-key")
    monkeypatch.setenv("CLOUDINARY_API_SECRET", "test-secret")

    uploaded = {}
    deleted = {}

    def fake_upload(stream, **kwargs):
        uploaded.update(kwargs)
        return {"public_id": kwargs["public_id"]}

    def fake_destroy(public_id, **kwargs):
        deleted["public_id"] = public_id
        return {"result": "ok"}

    monkeypatch.setattr(cloudinary.uploader, "upload", fake_upload)
    monkeypatch.setattr(cloudinary.uploader, "destroy", fake_destroy)
    monkeypatch.setattr(
        cloudinary.utils,
        "cloudinary_url",
        lambda public_id, **kwargs: (
            "https://res.cloudinary.com/test-cloud/image/upload/" + public_id,
            {}
        )
    )

    login(client, "admin@holidayhub.local", "Admin@123")

    response = client.post(
        "/admin/staff/new",
        data={
            "full_name": "Cloudinary Photo Test",
            "job_title": "Test Teacher",
            "photo": (io.BytesIO(b"test image data"), "portrait.png"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 302
    assert uploaded.get("resource_type") == "image"

    with app.app_context():
        profile = get_db().execute(
            "SELECT id, photo_filename FROM staff_profiles WHERE full_name = ?",
            ("Cloudinary Photo Test",),
        ).fetchone()

    assert profile is not None
    assert profile["photo_filename"].startswith("cld_hsh_staff_")

    photo_response = client.get(
        "/staff-photo/" + profile["photo_filename"]
    )
    assert photo_response.status_code == 302
    assert "res.cloudinary.com" in photo_response.location

    delete_response = client.post(
        f"/admin/staff/{profile['id']}/delete"
    )
    assert delete_response.status_code == 302
    assert deleted["public_id"] == profile["photo_filename"][4:]


def test_library_pdf_cloudinary_upload_and_access(client, monkeypatch):
    import cloudinary.uploader
    import cloudinary.utils

    monkeypatch.setenv("CLOUDINARY_CLOUD_NAME", "test-cloud")
    monkeypatch.setenv("CLOUDINARY_API_KEY", "test-key")
    monkeypatch.setenv("CLOUDINARY_API_SECRET", "test-secret")

    uploaded = {}
    signed = []

    def fake_upload(stream, **kwargs):
        uploaded.update(kwargs)
        return {"public_id": kwargs["public_id"]}

    def fake_private_download(public_id, file_format, **kwargs):
        signed.append((public_id, file_format, kwargs))
        return "https://api.cloudinary.com/test-signed-pdf"

    monkeypatch.setattr(cloudinary.uploader, "upload", fake_upload)
    monkeypatch.setattr(cloudinary.utils, "private_download_url", fake_private_download)

    login(client, "admin@holidayhub.local", "Admin@123")
    response = client.post(
        "/library",
        data={
            "title": "Cloudinary PDF Test",
            "level": "O-Level",
            "class_id": "2",
            "subject_id": "1",
            "topic": "Testing",
            "description": "PDF storage test",
            "file": (io.BytesIO(b"%PDF-1.4 test document"), "test.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert uploaded["resource_type"] == "image"
    assert uploaded["type"] == "authenticated"
    assert uploaded["format"] == "pdf"

    with client.application.app_context():
        resource = get_db().execute(
            "SELECT * FROM resources WHERE title=?",
            ("Cloudinary PDF Test",),
        ).fetchone()

    assert resource is not None
    assert resource["filename"].startswith("cld_pdf_")

    view = client.get(f"/resource/{resource['id']}/view")
    assert view.status_code == 302
    assert view.location == "https://api.cloudinary.com/test-signed-pdf"
    assert signed[-1][2]["attachment"] is False

    download = client.get(f"/resource/{resource['id']}/download")
    assert download.status_code == 302
    assert download.location == "https://api.cloudinary.com/test-signed-pdf"
    assert signed[-1][2]["attachment"] is True


def test_template_context_only_exposes_current_organisation_data(client, app):
    with app.app_context():
        db = get_db()

        db.execute(
            """
            INSERT INTO organisations
                (name, code, status, contact_name, contact_email, created_at)
            VALUES (?, ?, 'active', ?, ?, ?)
            """,
            (
                "Other Science Hub",
                "OTHERSCIENCE",
                "Other Contact",
                "other@example.com",
                now(),
            ),
        )

        other_org = db.execute(
            "SELECT id FROM organisations WHERE code=?",
            ("OTHERSCIENCE",),
        ).fetchone()

        other_org_id = other_org["id"]

        db.execute(
            """
            INSERT INTO classes (level, name, organisation_id)
            VALUES (?, ?, ?)
            """,
            ("O-Level", "Other Tenant Class", other_org_id),
        )

        db.execute(
            """
            INSERT INTO subjects (name, organisation_id)
            VALUES (?, ?)
            """,
            ("Other Tenant Subject", other_org_id),
        )

        db.commit()

    login(client, "admin@holidayhub.local", "Admin@123")

    response = client.get("/tests")

    assert response.status_code == 200
    assert b"Other Tenant Class" not in response.data
    assert b"Other Tenant Subject" not in response.data
    assert b"S1" in response.data
    assert b"Biology" in response.data


def test_teacher_can_configure_paper_upload_per_question(client):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    with client.application.app_context():
        db = get_db()
        class_id = db.execute(
            "SELECT id FROM classes ORDER BY id LIMIT 1"
        ).fetchone()['id']
        subject_id = db.execute(
            "SELECT id FROM subjects ORDER BY id LIMIT 1"
        ).fetchone()['id']

    response = client.post('/tests', data={
        'title': 'Paper upload permissions regression test',
        'class_id': str(class_id),
        'subject_id': str(subject_id),
        'topic': 'Paper uploads',
        'opens_at': '2026-12-01T08:00',
        'closes_at': '2026-12-02T08:00',
        'max_marks': '15',
        'instructions': 'Answer all questions.',
        'question_1': 'Question one',
        'question_2': 'Question two',
        'question_3': 'Question three',
        'allow_paper_upload_2': 'on',
        'allow_paper_upload_3': 'on',
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b'Written test created' in response.data

    with client.application.app_context():
        db = get_db()
        test_id = db.execute(
            "SELECT id FROM tests WHERE title=?",
            ('Paper upload permissions regression test',)
        ).fetchone()['id']

        questions = db.execute(
            """
            SELECT question_number, allow_drawing, allow_paper_upload
            FROM questions
            WHERE test_id=?
            ORDER BY question_number
            """,
            (test_id,)
        ).fetchall()

        actual = {
            q['question_number']: (
                q['allow_drawing'],
                q['allow_paper_upload']
            )
            for q in questions
        }

        assert actual == {
            1: (0, 0),
            2: (0, 1),
            3: (0, 1),
        }


def test_assessment_image_access_enforces_student_ownership(
    client, app, monkeypatch
):
    monkeypatch.setattr(
        app_module.cloudinary.utils,
        "private_download_url",
        lambda *args, **kwargs: "https://example.test/private-image"
    )

    with app.app_context():
        db = get_db()

        student = db.execute(
            "SELECT id, organisation_id FROM users "
            "WHERE email=?",
            ("student@holidayhub.local",)
        ).fetchone()

        admin = db.execute(
            "SELECT id FROM users WHERE email=?",
            ("admin@holidayhub.local",)
        ).fetchone()

        test = db.execute(
            "SELECT id FROM tests ORDER BY id LIMIT 1"
        ).fetchone()

        question = db.execute(
            "SELECT id FROM questions WHERE test_id=? "
            "ORDER BY question_number LIMIT 1",
            (test["id"],)
        ).fetchone()

        assert student and admin and test and question

        organisation_id = student["organisation_id"]

        reference = db.execute(
            """
            INSERT INTO question_reference_images
            (question_id, organisation_id, storage_key,
             original_filename, uploaded_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                question["id"], organisation_id,
                "cld_assessment_org_1/question_references/reference.png",
                "reference.png", admin["id"], now()
            )
        )

        own_submission = db.execute(
            """
            INSERT INTO submissions
            (test_id, student_id, status, updated_at, organisation_id)
            VALUES (?, ?, 'Draft', ?, ?)
            """,
            (test["id"], student["id"], now(), organisation_id)
        )

        own_answer = db.execute(
            """
            INSERT INTO answers
            (submission_id, question_id, answer_text, organisation_id)
            VALUES (?, ?, '', ?)
            """,
            (own_submission.lastrowid, question["id"], organisation_id)
        )

        own_drawing = db.execute(
            """
            INSERT INTO answer_drawings
            (answer_id, organisation_id, storage_key,
             original_filename, page_number, uploaded_by, created_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (
                own_answer.lastrowid, organisation_id,
                "cld_assessment_org_1/answer_drawings/own.png",
                "own.png", student["id"], now()
            )
        )

        other_submission = db.execute(
            """
            INSERT INTO submissions
            (test_id, student_id, status, updated_at, organisation_id)
            VALUES (?, ?, 'Draft', ?, ?)
            """,
            (test["id"], admin["id"], now(), organisation_id)
        )

        other_answer = db.execute(
            """
            INSERT INTO answers
            (submission_id, question_id, answer_text, organisation_id)
            VALUES (?, ?, '', ?)
            """,
            (other_submission.lastrowid, question["id"], organisation_id)
        )

        other_drawing = db.execute(
            """
            INSERT INTO answer_drawings
            (answer_id, organisation_id, storage_key,
             original_filename, page_number, uploaded_by, created_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (
                other_answer.lastrowid, organisation_id,
                "cld_assessment_org_1/answer_drawings/other.png",
                "other.png", admin["id"], now()
            )
        )

        db.commit()

        reference_id = reference.lastrowid
        own_drawing_id = own_drawing.lastrowid
        other_drawing_id = other_drawing.lastrowid

    login(client, "student@holidayhub.local", "Student@123")

    reference_response = client.get(
        f"/assessment-image/reference/{reference_id}"
    )
    assert reference_response.status_code == 302

    own_response = client.get(
        f"/assessment-image/drawing/{own_drawing_id}"
    )
    assert own_response.status_code == 302

    other_response = client.get(
        f"/assessment-image/drawing/{other_drawing_id}"
    )
    assert other_response.status_code == 403

def test_audit_and_student_export_are_scoped_to_current_organisation(client, app):
    with app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO organisations
                (name, code, status, contact_name, contact_email, created_at)
            VALUES (?, ?, 'active', ?, ?, ?)
            """,
            (
                "Other Science Hub",
                "OTHERSCIENCE",
                "Other Contact",
                "other@example.com",
                now(),
            ),
        )
        other_org_id = db.execute(
            "SELECT id FROM organisations WHERE code=?",
            ("OTHERSCIENCE",),
        ).fetchone()["id"]

        class_cursor = db.execute(
            """
            INSERT INTO classes (level, name, organisation_id)
            VALUES (?, ?, ?)
            """,
            ("O-Level", "Other Tenant Class", other_org_id),
        )
        other_class_id = class_cursor.lastrowid

        student_cursor = db.execute(
            """
            INSERT INTO users
                (full_name, email, phone, password_hash, role,
                 is_active, must_change_password, created_at, organisation_id)
            VALUES (?, ?, '', ?, 'student', 1, 0, ?, ?)
            """,
            (
                "Other Tenant Student",
                "private-other-tenant@example.com",
                generate_password_hash("OtherStudent@123"),
                now(),
                other_org_id,
            ),
        )
        other_student_id = student_cursor.lastrowid

        db.execute(
            """
            INSERT INTO student_profiles
                (user_id, class_id, admission_no, guardian_contact, organisation_id)
            VALUES (?, ?, ?, '', ?)
            """,
            (
                other_student_id,
                other_class_id,
                "OTHER-001",
                other_org_id,
            ),
        )
        db.execute(
            """
            INSERT INTO payments
                (student_id, amount, currency, reference, status,
                 verified_by, verified_at, organisation_id)
            VALUES (?, 50000, 'UGX', ?, 'Approved/Paid', NULL, ?, ?)
            """,
            (
                other_student_id,
                "OTHER-TENANT-PAYMENT",
                now(),
                other_org_id,
            ),
        )
        db.execute(
            """
            INSERT INTO audit_logs
                (actor_id, action, target_type, target_id, details,
                 created_at, organisation_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                other_student_id,
                "other_tenant_private_action",
                "student",
                str(other_student_id),
                "OTHER_TENANT_AUDIT_SECRET",
                now(),
                other_org_id,
            ),
        )

        own_admin_id = db.execute(
            "SELECT id FROM users WHERE email=?",
            ("admin@holidayhub.local",),
        ).fetchone()["id"]
        own_org_id = db.execute(
            "SELECT organisation_id FROM users WHERE id=?",
            (own_admin_id,),
        ).fetchone()["organisation_id"]
        db.execute(
            """
            INSERT INTO audit_logs
                (actor_id, action, target_type, target_id, details,
                 created_at, organisation_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                own_admin_id,
                "own_tenant_visible_action",
                "organisation",
                str(own_org_id),
                "OWN_TENANT_AUDIT_MARKER",
                now(),
                own_org_id,
            ),
        )
        db.commit()

    login(client, "admin@holidayhub.local", "Admin@123")

    audit_response = client.get("/audit")
    assert audit_response.status_code == 200
    assert b"OWN_TENANT_AUDIT_MARKER" in audit_response.data
    assert b"OTHER_TENANT_AUDIT_SECRET" not in audit_response.data
    assert b"other_tenant_private_action" not in audit_response.data

    export_response = client.get("/export/students.csv")
    assert export_response.status_code == 200
    assert export_response.mimetype == "text/csv"
    assert b"private-other-tenant@example.com" not in export_response.data
    assert b"student@holidayhub.local" in export_response.data


def test_organisation_registration_creates_pending_org_and_inactive_owner(client, app):
    response = client.post('/register', data={
        'organisation_name': 'Kabale Science Academy',
        'contact_name': 'Test Owner',
        'email': 'owner@example.com',
        'phone': '0700000000'
    })

    assert response.status_code == 200
    assert b'REGISTRATION RECEIVED' in response.data
    assert b'ORG-' in response.data

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT * FROM organisations WHERE contact_email=?",
            ('owner@example.com',)
        ).fetchone()

        assert organisation is not None
        assert organisation['name'] == 'Kabale Science Academy'
        assert organisation['status'] == 'pending'

        owner = db.execute(
            """
            SELECT * FROM users
            WHERE organisation_id=? AND email=?
            """,
            (organisation['id'], 'owner@example.com')
        ).fetchone()

        assert owner is not None
        assert owner['role'] == 'admin'
        assert owner['is_active'] == 0

        relationship = db.execute(
            """
            SELECT * FROM organisation_owners
            WHERE organisation_id=? AND user_id=?
            """,
            (organisation['id'], owner['id'])
        ).fetchone()

        assert relationship is not None


def test_new_organisation_owner_cannot_login_before_activation(client):
    response = client.post('/register', data={
        'organisation_name': 'Pending Academy',
        'contact_name': 'Pending Owner',
        'email': 'pendingowner@example.com'
    })

    assert response.status_code == 200

    with client.application.app_context():
        organisation = get_db().execute(
            "SELECT code FROM organisations WHERE contact_email=?",
            ('pendingowner@example.com',)
        ).fetchone()

    login_response = client.post('/login', data={
        'organisation_code': organisation['code'],
        'email': 'pendingowner@example.com',
        'password': 'AnyPassword123!'
    }, follow_redirects=True)

    assert b'Sign-in failed' in login_response.data


def test_registration_rejects_invalid_email_without_creating_organisation(
    client, app
):
    response = client.post('/register', data={
        'organisation_name': 'Invalid Email Academy',
        'contact_name': 'Test Owner',
        'email': 'not-an-email'
    })

    assert response.status_code == 200
    assert b'valid email address' in response.data

    with app.app_context():
        count = get_db().execute(
            "SELECT COUNT(*) FROM organisations WHERE name=?",
            ('Invalid Email Academy',)
        ).fetchone()[0]

    assert count == 0


def test_same_email_can_register_separate_organisations(client, app):
    registration_data = {
        'contact_name': 'Shared Email Owner',
        'email': 'shared@example.com'
    }

    first = client.post('/register', data={
        **registration_data,
        'organisation_name': 'First Independent Academy'
    })
    second = client.post('/register', data={
        **registration_data,
        'organisation_name': 'Second Independent Academy'
    })

    assert first.status_code == 200
    assert second.status_code == 200

    with app.app_context():
        db = get_db()
        organisations = db.execute(
            "SELECT id, code FROM organisations WHERE contact_email=?",
            ('shared@example.com',)
        ).fetchall()

        assert len(organisations) == 2
        assert organisations[0]['code'] != organisations[1]['code']

        owners = db.execute(
            """
            SELECT organisation_id, email, is_active
            FROM users
            WHERE email=?
            """,
            ('shared@example.com',)
        ).fetchall()

        assert len(owners) == 2
        assert owners[0]['organisation_id'] != owners[1]['organisation_id']
        assert all(owner['is_active'] == 0 for owner in owners)


def test_registration_does_not_change_existing_holiday_science_tenant(client, app):
    with app.app_context():
        db = get_db()
        original = db.execute(
            "SELECT id, status FROM organisations WHERE code='HOLIDAYSCIENCE'"
        ).fetchone()

    response = client.post('/register', data={
        'organisation_name': 'Another Independent School',
        'contact_name': 'New Owner',
        'email': 'newowner@example.com'
    })

    assert response.status_code == 200

    with app.app_context():
        db = get_db()
        unchanged = db.execute(
            "SELECT id, status FROM organisations WHERE code='HOLIDAYSCIENCE'"
        ).fetchone()

        assert unchanged['id'] == original['id']
        assert unchanged['status'] == original['status']

        existing_admin = db.execute(
            """
            SELECT id, is_active FROM users
            WHERE organisation_id=? AND email='admin@holidayhub.local'
            """,
            (original['id'],)
        ).fetchone()

        assert existing_admin is not None
        assert existing_admin['is_active'] == 1


def test_subscription_plan_seeder_is_idempotent(app):
    expected = {
        "Starter (Quarterly)": (125000, "quarterly"),
        "Starter (Annual)": (500000, "annual"),
        "Professional (Quarterly)": (250000, "quarterly"),
        "Professional (Annual)": (1000000, "annual"),
        "Premium (Quarterly)": (500000, "quarterly"),
        "Premium (Annual)": (2000000, "annual"),
    }

    with app.app_context():
        db = get_db()

        rows = db.execute(
            """
            SELECT name, amount, currency, billing_interval,
                   max_students, max_staff, storage_limit_mb, is_active
            FROM subscription_plans
            ORDER BY name
            """
        ).fetchall()

        assert len(rows) == 6

        for plan in rows:
            amount, interval = expected[plan["name"]]
            assert float(plan["amount"]) == amount
            assert plan["currency"] == "UGX"
            assert plan["billing_interval"] == interval
            assert plan["max_students"] is None
            assert plan["max_staff"] is None
            assert plan["storage_limit_mb"] is None
            assert plan["is_active"] == 1

        # Simulate a Platform Super Admin editing a plan.
        db.execute(
            """
            UPDATE subscription_plans
            SET amount = 135000, is_active = 0
            WHERE name = ?
            """,
            ("Starter (Quarterly)",),
        )
        db.commit()

        # Running the seeder again must not overwrite those changes.
        seed_subscription_plans(db)

        edited = db.execute(
            """
            SELECT amount, is_active
            FROM subscription_plans
            WHERE name = ?
            """,
            ("Starter (Quarterly)",),
        ).fetchone()

        assert float(edited["amount"]) == 135000
        assert edited["is_active"] == 0

        total = db.execute(
            "SELECT COUNT(*) AS total FROM subscription_plans"
        ).fetchone()["total"]
        assert total == 6


def test_organisation_billing_is_admin_only(client):
    # Anonymous visitors must authenticate first.
    response = client.get('/billing')
    assert response.status_code in (302, 401, 403)

    # Teachers and students must not access organisation billing.
    login(client, 'teacher@holidayhub.local', 'Teacher@123')
    assert client.get('/billing').status_code == 403

    client.get('/logout')
    login(client, 'student@holidayhub.local', 'Student@123')
    assert client.get('/billing').status_code == 403

    # The organisation administrator can view the billing page.
    client.get('/logout')
    login(client, 'admin@holidayhub.local', 'Admin@123')
    response = client.get('/billing')

    assert response.status_code == 200
    assert b'Subscription & Billing' in response.data
    assert b'Available subscription plans' in response.data
    assert b'Subscription payment history' in response.data


def test_organisation_billing_page_is_read_only(client, app):
    login(client, 'admin@holidayhub.local', 'Admin@123')

    with app.app_context():
        db = get_db()
        before_subscriptions = db.execute(
            "SELECT COUNT(*) FROM subscriptions"
        ).fetchone()[0]
        before_subscription_payments = db.execute(
            "SELECT COUNT(*) FROM subscription_payments"
        ).fetchone()[0]
        before_student_payments = db.execute(
            "SELECT COUNT(*) FROM payments"
        ).fetchone()[0]

    response = client.get('/billing')
    assert response.status_code == 200

    with app.app_context():
        db = get_db()
        assert db.execute(
            "SELECT COUNT(*) FROM subscriptions"
        ).fetchone()[0] == before_subscriptions
        assert db.execute(
            "SELECT COUNT(*) FROM subscription_payments"
        ).fetchone()[0] == before_subscription_payments
        assert db.execute(
            "SELECT COUNT(*) FROM payments"
        ).fetchone()[0] == before_student_payments


def test_organisation_billing_hides_other_tenant_subscriptions_and_payments(
    client, app
):
    with app.app_context():
        db = get_db()

        db.execute(
            """
            INSERT INTO organisations
                (name, code, status, contact_name, contact_email, created_at)
            VALUES (?, ?, 'active', ?, ?, ?)
            """,
            (
                "Private Billing Test Academy",
                "PRIVATEBILLING",
                "Private Contact",
                "private-billing@example.com",
                now(),
            ),
        )
        other_org_id = db.execute(
            "SELECT id FROM organisations WHERE code=?",
            ("PRIVATEBILLING",),
        ).fetchone()["id"]

        plan = db.execute(
            "SELECT id FROM subscription_plans WHERE is_active=1 LIMIT 1"
        ).fetchone()
        assert plan is not None

        subscription_cursor = db.execute(
            """
            INSERT INTO subscriptions
                (organisation_id, plan_id, status, created_at, updated_at,
                 plan_name_snapshot, amount_snapshot, currency_snapshot,
                 billing_interval_snapshot, discount_amount_snapshot,
                 final_amount_snapshot)
            VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                other_org_id,
                plan["id"],
                now(),
                now(),
                "PRIVATE TENANT SUBSCRIPTION MARKER",
                999999,
                "UGX",
                "annual",
                0,
                999999,
            ),
        )
        subscription_id = subscription_cursor.lastrowid

        db.execute(
            """
            INSERT INTO subscription_payments
                (organisation_id, subscription_id, amount, currency,
                 payment_method, provider, reference, status, submitted_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                other_org_id,
                subscription_id,
                999999,
                "UGX",
                "manual",
                "test",
                "PRIVATE-TENANT-PAYMENT-MARKER",
                now(),
            ),
        )
        db.commit()

    login(client, "admin@holidayhub.local", "Admin@123")
    response = client.get("/billing")

    assert response.status_code == 200
    assert b"PRIVATE TENANT SUBSCRIPTION MARKER" not in response.data
    assert b"PRIVATE-TENANT-PAYMENT-MARKER" not in response.data
    assert b"Private Billing Test Academy" not in response.data


def test_tenant_subscription_submission_uses_server_plan_price_and_snapshots(
    client, app
):
    login(client, "admin@holidayhub.local", "Admin@123")

    with app.app_context():
        db = get_db()
        plan = db.execute("""
            SELECT id, name, amount, currency, billing_interval
            FROM subscription_plans
            WHERE is_active = 1
            ORDER BY id
            LIMIT 1
        """).fetchone()
        assert plan is not None

        organisation_id = db.execute(
            "SELECT organisation_id FROM users WHERE email=?",
            ("admin@holidayhub.local",),
        ).fetchone()["organisation_id"]

        student_payments_before = db.execute(
            "SELECT COUNT(*) FROM payments"
        ).fetchone()[0]

    response = client.post("/billing/subscribe", data={
        "plan_id": str(plan["id"]),
        "provider": "MTN Mobile Money",
        "reference": "TENANT-SUBMISSION-TEST-001",
        "amount": "1",
        "currency": "USD",
    })

    assert response.status_code == 302
    assert response.location.endswith("/billing")

    with app.app_context():
        db = get_db()
        subscription = db.execute("""
            SELECT *
            FROM subscriptions
            WHERE organisation_id = ?
            ORDER BY id DESC
            LIMIT 1
        """, (organisation_id,)).fetchone()

        assert subscription is not None
        assert subscription["status"] == "pending"
        assert subscription["plan_name_snapshot"] == plan["name"]
        assert float(subscription["amount_snapshot"]) == float(plan["amount"])
        assert subscription["currency_snapshot"] == plan["currency"]
        assert subscription["billing_interval_snapshot"] == plan["billing_interval"]
        assert float(subscription["discount_amount_snapshot"]) == 0
        assert float(subscription["final_amount_snapshot"]) == float(plan["amount"])
        assert subscription["starts_at"] is None
        assert subscription["ends_at"] is None

        payment = db.execute("""
            SELECT *
            FROM subscription_payments
            WHERE reference = ?
        """, ("TENANT-SUBMISSION-TEST-001",)).fetchone()

        assert payment is not None
        assert payment["organisation_id"] == organisation_id
        assert payment["subscription_id"] == subscription["id"]
        assert float(payment["amount"]) == float(plan["amount"])
        assert payment["currency"] == plan["currency"]
        assert payment["provider"] == "MTN Mobile Money"
        assert payment["status"] == "pending"

        assert db.execute(
            "SELECT COUNT(*) FROM payments"
        ).fetchone()[0] == student_payments_before

        assert db.execute("""
            SELECT COUNT(*) FROM audit_logs
            WHERE action = 'subscription_payment_submitted'
              AND organisation_id = ?
        """, (organisation_id,)).fetchone()[0] == 1


def test_tenant_subscription_submission_rejects_inactive_plan(client, app):
    login(client, "admin@holidayhub.local", "Admin@123")

    with app.app_context():
        db = get_db()
        plan = db.execute(
            "SELECT id FROM subscription_plans WHERE is_active=1 LIMIT 1"
        ).fetchone()
        assert plan is not None
        db.execute(
            "UPDATE subscription_plans SET is_active=0 WHERE id=?",
            (plan["id"],),
        )
        db.commit()

        before_subscriptions = db.execute(
            "SELECT COUNT(*) FROM subscriptions"
        ).fetchone()[0]
        before_payments = db.execute(
            "SELECT COUNT(*) FROM subscription_payments"
        ).fetchone()[0]

    response = client.post("/billing/subscribe", data={
        "plan_id": str(plan["id"]),
        "provider": "Test provider",
        "reference": "INACTIVE-PLAN-TEST-001",
    })

    assert response.status_code == 302

    with app.app_context():
        db = get_db()
        assert db.execute(
            "SELECT COUNT(*) FROM subscriptions"
        ).fetchone()[0] == before_subscriptions
        assert db.execute(
            "SELECT COUNT(*) FROM subscription_payments"
        ).fetchone()[0] == before_payments


def test_tenant_subscription_submission_rejects_duplicate_reference(
    client, app
):
    login(client, "admin@holidayhub.local", "Admin@123")

    with app.app_context():
        plan = get_db().execute(
            "SELECT id FROM subscription_plans WHERE is_active=1 LIMIT 1"
        ).fetchone()
        assert plan is not None

    data = {
        "plan_id": str(plan["id"]),
        "provider": "Test provider",
        "reference": "DUPLICATE-SUBSCRIPTION-REFERENCE",
    }

    first = client.post("/billing/subscribe", data=data)
    assert first.status_code == 302

    with app.app_context():
        db = get_db()
        before_subscriptions = db.execute(
            "SELECT COUNT(*) FROM subscriptions"
        ).fetchone()[0]
        before_payments = db.execute(
            "SELECT COUNT(*) FROM subscription_payments"
        ).fetchone()[0]

    second = client.post("/billing/subscribe", data=data)
    assert second.status_code == 302

    with app.app_context():
        db = get_db()
        assert db.execute(
            "SELECT COUNT(*) FROM subscriptions"
        ).fetchone()[0] == before_subscriptions
        assert db.execute(
            "SELECT COUNT(*) FROM subscription_payments"
        ).fetchone()[0] == before_payments


def test_non_admin_cannot_submit_subscription_payment(client, app):
    login(client, "teacher@holidayhub.local", "Teacher@123")

    with app.app_context():
        db = get_db()
        before = db.execute(
            "SELECT COUNT(*) FROM subscription_payments"
        ).fetchone()[0]
        plan = db.execute(
            "SELECT id FROM subscription_plans WHERE is_active=1 LIMIT 1"
        ).fetchone()

    response = client.post("/billing/subscribe", data={
        "plan_id": str(plan["id"]),
        "provider": "Test provider",
        "reference": "TEACHER-SUBMISSION-TEST",
    })

    assert response.status_code == 403

    with app.app_context():
        assert get_db().execute(
            "SELECT COUNT(*) FROM subscription_payments"
        ).fetchone()[0] == before
