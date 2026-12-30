import os
import re
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "db.sqlite")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

DEPARTMENTS = ["CSE", "ISE", "ECE", "EEE", "ME", "CV"]
SEMESTERS = list(range(1, 9))
GENDERS = ["Male", "Female", "Other"]
PER_PAGE = 8


# ---------------- Database ----------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DATABASE)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin', 'student'))
        );
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usn TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            gender TEXT NOT NULL,
            department TEXT NOT NULL,
            semester INTEGER NOT NULL CHECK (semester BETWEEN 1 AND 8),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # Seed only on the very first run
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        db.executemany(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            [("admin", generate_password_hash("admin123"), "admin"),
             ("student", generate_password_hash("student123"), "student")],
        )
        names = ["Aarav Sharma", "Diya Patil", "Rohan Kulkarni", "Sneha Desai",
                 "Kiran Naik", "Priya Hegde", "Arjun Rao", "Meghana Joshi",
                 "Rahul Shetty", "Ananya Iyer", "Vikram Gowda", "Pooja Kamat",
                 "Nikhil Bhat", "Shreya Pai", "Aditya Jadhav", "Kavya Nair",
                 "Suraj Pawar", "Neha Gokhale", "Manoj Hiremath", "Isha Kale"]
        rows = []
        for i, name in enumerate(names, start=1):
            dept = DEPARTMENTS[i % len(DEPARTMENTS)]
            rows.append((
                f"1XX23{dept[:2]}{i:03d}", name,
                name.lower().replace(" ", ".") + "@college.edu",
                f"90000000{i:02d}",
                "Female" if i % 2 == 0 else "Male",
                dept, (i % 8) + 1,
            ))
        db.executemany(
            """INSERT INTO students
               (usn, name, email, phone, gender, department, semester)
               VALUES (?, ?, ?, ?, ?, ?, ?)""", rows)
    db.commit()
    db.close()


# ---------------- Security helpers ----------------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf")
        sent = request.form.get("_csrf", "")
        if not token or not secrets.compare_digest(token.encode(), sent.encode()):
            abort(400, "Invalid or expired form. Reload the page and try again.")


@app.context_processor
def inject_globals():
    return {"csrf_token": csrf_token, "DEPARTMENTS": DEPARTMENTS,
            "SEMESTERS": SEMESTERS, "GENDERS": GENDERS}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Only administrators can do that.", "danger")
            return redirect(url_for("view_students"))
        return view(*args, **kwargs)
    return wrapped


# ---------------- Student helpers ----------------
def read_student_form():
    data = {key: request.form.get(key, "").strip() for key in
            ("usn", "name", "email", "phone", "gender", "department", "semester")}
    data["usn"] = data["usn"].upper()

    errors = []
    if not re.fullmatch(r"[A-Z0-9]{5,15}", data["usn"]):
        errors.append("USN must be 5-15 letters or digits.")
    if not re.fullmatch(r"[A-Za-z][A-Za-z .'-]{1,79}", data["name"]):
        errors.append("Enter a valid name.")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", data["email"]):
        errors.append("Enter a valid email address.")
    if not re.fullmatch(r"[0-9]{10}", data["phone"]):
        errors.append("Phone number must be 10 digits.")
    if data["gender"] not in GENDERS:
        errors.append("Select a gender.")
    if data["department"] not in DEPARTMENTS:
        errors.append("Select a department.")
    if data["semester"] not in [str(s) for s in SEMESTERS]:
        errors.append("Select a semester.")
    return data, errors


def get_student_or_404(student_id):
    row = get_db().execute("SELECT * FROM students WHERE id = ?",
                           (student_id,)).fetchone()
    if row is None:
        abort(404)
    return dict(row)


# ---------------- Routes ----------------
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("home"))
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE username = ?",
                                (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.update(user_id=user["id"], username=user["username"],
                           role=user["role"])
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("home"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/home")
@login_required
def home():
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    recent = db.execute(
        "SELECT * FROM students ORDER BY id DESC LIMIT 5").fetchall()
    return render_template("home.html", total=total, recent=recent)


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students").fetchone()[0]

    dept_counts = dict.fromkeys(DEPARTMENTS, 0)
    sem_counts = dict.fromkeys(SEMESTERS, 0)
    matrix = {s: dict.fromkeys(DEPARTMENTS, 0) for s in SEMESTERS}
    for row in db.execute("""SELECT semester, department, COUNT(*) AS n
                             FROM students GROUP BY semester, department"""):
        dept_counts[row["department"]] += row["n"]
        sem_counts[row["semester"]] += row["n"]
        matrix[row["semester"]][row["department"]] = row["n"]

    genders = dict.fromkeys(GENDERS, 0)
    for row in db.execute(
            "SELECT gender, COUNT(*) AS n FROM students GROUP BY gender"):
        genders[row["gender"]] = row["n"]

    return render_template(
        "dashboard.html", total=total, dept_counts=dept_counts,
        sem_counts=sem_counts, matrix=matrix, genders=genders,
        active_depts=sum(1 for n in dept_counts.values() if n),
        active_sems=sum(1 for n in sem_counts.values() if n))


@app.route("/students")
@login_required
def view_students():
    q = request.args.get("q", "").strip()
    department = request.args.get("department", "")
    semester = request.args.get("semester", "")
    page = max(request.args.get("page", 1, type=int), 1)

    clauses, params = [], []
    if q:
        safe = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append("(name LIKE ? ESCAPE '\\' OR usn LIKE ? ESCAPE '\\')")
        params += [f"%{safe}%", f"%{safe}%"]
    if department in DEPARTMENTS:
        clauses.append("department = ?")
        params.append(department)
    if semester in [str(s) for s in SEMESTERS]:
        clauses.append("semester = ?")
        params.append(int(semester))
    where = " WHERE " + " AND ".join(clauses) if clauses else ""

    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students" + where,
                       params).fetchone()[0]
    pages = max((total + PER_PAGE - 1) // PER_PAGE, 1)
    page = min(page, pages)
    offset = (page - 1) * PER_PAGE
    students = db.execute(
        "SELECT * FROM students" + where + " ORDER BY usn LIMIT ? OFFSET ?",
        params + [PER_PAGE, offset]).fetchall()

    return render_template(
        "view.html", students=students, total=total, page=page, pages=pages,
        offset=offset,
        filters={"q": q, "department": department, "semester": semester})


@app.route("/students/add", methods=["GET", "POST"])
@admin_required
def add_student():
    student = {}
    if request.method == "POST":
        student, errors = read_student_form()
        if not errors:
            try:
                db = get_db()
                db.execute(
                    """INSERT INTO students
                       (usn, name, email, phone, gender, department, semester)
                       VALUES (:usn, :name, :email, :phone, :gender,
                               :department, :semester)""", student)
                db.commit()
                flash("Student added successfully.", "success")
                return redirect(url_for("view_students"))
            except sqlite3.IntegrityError:
                errors.append("A student with this USN already exists.")
        for error in errors:
            flash(error, "danger")
    return render_template("add.html", student=student)


@app.route("/students/<int:student_id>/update", methods=["GET", "POST"])
@admin_required
def update_student(student_id):
    student = get_student_or_404(student_id)
    if request.method == "POST":
        student, errors = read_student_form()
        if not errors:
            try:
                db = get_db()
                db.execute(
                    """UPDATE students SET usn=:usn, name=:name, email=:email,
                       phone=:phone, gender=:gender, department=:department,
                       semester=:semester WHERE id=:id""",
                    {**student, "id": student_id})
                db.commit()
                flash("Student updated successfully.", "success")
                return redirect(url_for("view_students"))
            except sqlite3.IntegrityError:
                errors.append("A student with this USN already exists.")
        for error in errors:
            flash(error, "danger")
    return render_template("update.html", student=student)


@app.route("/students/<int:student_id>/delete", methods=["GET", "POST"])
@admin_required
def delete_student(student_id):
    student = get_student_or_404(student_id)
    if request.method == "POST":
        db = get_db()
        db.execute("DELETE FROM students WHERE id = ?", (student_id,))
        db.commit()
        flash(f"{student['name']} was deleted.", "success")
        return redirect(url_for("view_students"))
    return render_template("delete.html", student=student)


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")