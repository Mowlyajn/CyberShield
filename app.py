from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import sqlite3, os, csv, json, socket, ipaddress, datetime, io
from urllib.parse import urlparse
import requests
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "cybershield.db")
UPLOAD_DIR = os.path.join(APP_DIR, "uploads")
REPORT_DIR = os.path.join(APP_DIR, "reports")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(REPORT_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("CYBERSHIELD_SECRET", "change-this-secret-key-for-local-demo")
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024
ALLOWED_EXTENSIONS = {"csv", "json"}

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scans (
          id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, scan_type TEXT NOT NULL,
          status TEXT NOT NULL, findings_count INTEGER DEFAULT 0, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS vulnerabilities (
          id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER,
          title TEXT NOT NULL, target TEXT NOT NULL, description TEXT NOT NULL,
          severity TEXT NOT NULL, cvss REAL, cve TEXT, remediation TEXT NOT NULL,
          created_at TEXT NOT NULL, FOREIGN KEY(scan_id) REFERENCES scans(id)
        );
        CREATE TABLE IF NOT EXISTS security_logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, source_ip TEXT,
          username TEXT, event_type TEXT NOT NULL, description TEXT NOT NULL,
          severity TEXT NOT NULL, status TEXT NOT NULL, log_source TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS threat_alerts (
          id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT NOT NULL, source_ip TEXT,
          username TEXT, event_count INTEGER NOT NULL, severity TEXT NOT NULL,
          rule TEXT NOT NULL, evidence TEXT NOT NULL, recommended_action TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'Open', created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incidents (
          id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER, title TEXT NOT NULL,
          severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open',
          created_at TEXT NOT NULL, FOREIGN KEY(alert_id) REFERENCES threat_alerts(id)
        );
        CREATE TABLE IF NOT EXISTS response_actions (
          id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER,
          action TEXT NOT NULL, result TEXT NOT NULL, created_at TEXT NOT NULL,
          FOREIGN KEY(incident_id) REFERENCES incidents(id)
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, action TEXT NOT NULL,
          details TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS blocked_ips (
          id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT UNIQUE NOT NULL,
          reason TEXT NOT NULL, created_at TEXT NOT NULL
        );
        """)
        count = con.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
        if count == 0:
            now = datetime.datetime.now().isoformat(timespec="seconds")
            sample_vulns = [
                ("Missing Content-Security-Policy header","demo-web","A sample web endpoint does not provide a Content-Security-Policy header.","Medium",5.3,"DEMO-CVE-001","Configure a suitable Content-Security-Policy header."),
                ("Missing X-Frame-Options header","demo-web","A sample web endpoint does not provide clickjacking protection header.","Low",3.1,"DEMO-CVE-002","Set X-Frame-Options or frame-ancestors in CSP."),
                ("Outdated sample component","training-app","Demonstration dataset entry for a hypothetical outdated component.","High",8.1,"DEMO-CVE-003","Update the component and verify vendor security advisories.")
            ]
            con.executemany("""INSERT INTO vulnerabilities(scan_id,title,target,description,severity,cvss,cve,remediation,created_at)
                VALUES(NULL,?,?,?,?,?,?,?,?)""", [(t,tar,d,s,c,cve,r,now) for t,tar,d,s,c,cve,r in sample_vulns])
        if con.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0] == 0:
            now = datetime.datetime.now().isoformat(timespec="seconds")
            logs = [
                (now,"192.0.2.10","alice","login_success","User login successful","Low","Success","Demo Auth"),
                (now,"198.51.100.23","admin","login_failed","Invalid password attempt","Medium","Failed","Demo Auth"),
                (now,"198.51.100.23","admin","login_failed","Invalid password attempt","Medium","Failed","Demo Auth"),
                (now,"198.51.100.23","admin","login_failed","Invalid password attempt","High","Failed","Demo Auth"),
                (now,"203.0.113.8","bob","file_access","Sensitive demo file access","Medium","Review","Demo App"),
                (now,"192.0.2.12","carol","login_success","User login successful","Low","Success","Demo Auth"),
            ]
            con.executemany("""INSERT INTO security_logs(timestamp,source_ip,username,event_type,description,severity,status,log_source)
                VALUES(?,?,?,?,?,?,?,?)""", logs)
        if con.execute("SELECT COUNT(*) FROM cve_dummy").fetchone()[0] if table_exists(con,"cve_dummy") else False:
            pass

def table_exists(con, name):
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None

def audit(action, details):
    with db() as con:
        con.execute("INSERT INTO audit_logs(username,action,details,created_at) VALUES(?,?,?,?)",
                    (session.get("username","anonymous"), action, details, datetime.datetime.now().isoformat(timespec="seconds")))

def login_required(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.context_processor
def inject_globals():
    return {"current_year": datetime.datetime.now().year}

@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        if len(username) < 3 or len(password) < 8:
            flash("Username must be at least 3 characters and password at least 8 characters.", "danger")
        else:
            try:
                with db() as con:
                    con.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                                (username, generate_password_hash(password), datetime.datetime.now().isoformat(timespec="seconds")))
                flash("Registration successful. Please log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username already exists.", "danger")
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            audit("Login", "Successful login")
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")

@app.route("/logout")
def logout():
    audit("Logout", "User logged out")
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    with db() as con:
        vulns = con.execute("SELECT severity, COUNT(*) n FROM vulnerabilities GROUP BY severity").fetchall()
        log_count = con.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0]
        alerts = con.execute("SELECT COUNT(*) FROM threat_alerts WHERE status='Open'").fetchone()[0]
        incidents = con.execute("SELECT COUNT(*) FROM incidents WHERE status='Open'").fetchone()[0]
        recent_scans = con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 5").fetchall()
        recent_logs = con.execute("SELECT * FROM security_logs ORDER BY id DESC LIMIT 6").fetchall()
        vuln_total = con.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
    sev = {r["severity"]:r["n"] for r in vulns}
    return render_template("dashboard.html", vuln_total=vuln_total, sev=sev, log_count=log_count,
                           alerts=alerts, incidents=incidents, recent_scans=recent_scans, recent_logs=recent_logs)

def safe_target(raw):
    raw = raw.strip()
    if not raw:
        raise ValueError("Enter a target.")
    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    host = parsed.hostname
    if not host:
        raise ValueError("Invalid hostname or URL.")
    if host.lower() in {"localhost"}:
        return parsed.geturl()
    try:
        ip = ipaddress.ip_address(host)
        if not (ip.is_private or ip.is_loopback):
            raise ValueError("Only localhost or private/loopback IP addresses are allowed in this demo.")
    except ValueError as e:
        if "Only localhost" in str(e):
            raise
        # Hostname is accepted only for localhost-like test environments.
        if host.lower() not in {"host.docker.internal"}:
            raise ValueError("For safety, use localhost or a private/loopback IP address.")
    return parsed.geturl()

@app.route("/scanner", methods=["GET","POST"])
@login_required
def scanner():
    results = []
    if request.method == "POST":
        target_input = request.form.get("target","")
        try:
            target = safe_target(target_input)
            findings = []
            try:
                resp = requests.get(target, timeout=4, allow_redirects=False, verify=True)
                headers = resp.headers
                checks = [
                    ("Content-Security-Policy","Missing Content-Security-Policy header","Medium",5.3,"Add a policy that limits trusted content sources."),
                    ("X-Frame-Options","Missing X-Frame-Options header","Low",3.1,"Set X-Frame-Options or CSP frame-ancestors."),
                    ("X-Content-Type-Options","Missing X-Content-Type-Options header","Low",3.1,"Set X-Content-Type-Options: nosniff."),
                    ("Strict-Transport-Security","Missing HSTS header","Medium",5.0,"For HTTPS sites, configure an appropriate HSTS policy.")
                ]
                for header, title, severity, cvss, remediation in checks:
                    if header not in headers and (header != "Strict-Transport-Security" or target.startswith("https://")):
                        findings.append((title,target,f"HTTP response did not include {header}.",severity,cvss,None,remediation))
                if target.startswith("http://"):
                    findings.append(("HTTP without TLS",target,"Target was requested over unencrypted HTTP.", "Medium",5.0,None,"Use HTTPS and redirect HTTP traffic to HTTPS."))
            except requests.RequestException as exc:
                findings.append(("Target not reachable",target,f"Connection check failed: {str(exc)[:180]}","Informational",0.0,None,"Confirm the target is running and reachable; no exploit attempt was made."))
            now = datetime.datetime.now().isoformat(timespec="seconds")
            with db() as con:
                cur = con.execute("INSERT INTO scans(target,scan_type,status,findings_count,created_at) VALUES(?,?,?,?,?)",
                                  (target,"Safe HTTP header assessment","Completed",len(findings),now))
                scan_id = cur.lastrowid
                for item in findings:
                    con.execute("""INSERT INTO vulnerabilities(scan_id,title,target,description,severity,cvss,cve,remediation,created_at)
                                   VALUES(?,?,?,?,?,?,?,?,?)""", (scan_id,*item,now))
            audit("Vulnerability scan", f"Safe assessment of {target}: {len(findings)} findings")
            results = findings
            flash(f"Assessment completed. {len(findings)} finding(s) recorded.", "success")
        except ValueError as e:
            flash(str(e), "danger")
    with db() as con:
        scans = con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 15").fetchall()
    return render_template("scanner.html", results=results, scans=scans)

@app.route("/vulnerabilities")
@login_required
def vulnerabilities():
    q = request.args.get("q","").strip()
    severity = request.args.get("severity","")
    sql = "SELECT * FROM vulnerabilities WHERE (title LIKE ? OR cve LIKE ? OR target LIKE ?)"
    params = [f"%{q}%",f"%{q}%",f"%{q}%"]
    if severity:
        sql += " AND severity=?"; params.append(severity)
    sql += " ORDER BY CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5 END, id DESC"
    with db() as con:
        rows = con.execute(sql, params).fetchall()
    return render_template("vulnerabilities.html", rows=rows, q=q, severity=severity)

@app.route("/cve")
@login_required
def cve():
    records = [
        ("DEMO-CVE-001","Missing Content-Security-Policy header","5.3","Medium","Demo web application","Add a suitable CSP header."),
        ("DEMO-CVE-002","Missing clickjacking protection header","3.1","Low","Demo web application","Set X-Frame-Options or CSP frame-ancestors."),
        ("DEMO-CVE-003","Hypothetical outdated component","8.1","High","Training application","Update the component and review vendor advisories.")
    ]
    q = request.args.get("q","").lower()
    sev = request.args.get("severity","")
    records = [r for r in records if (not q or q in " ".join(r).lower()) and (not sev or r[3] == sev)]
    return render_template("cve.html", records=records, q=q, severity=sev)

@app.route("/siem", methods=["GET","POST"])
@login_required
def siem():
    message = None
    if request.method == "POST":
        f = request.files.get("logfile")
        if not f or not f.filename:
            flash("Choose a CSV or JSON log file.", "danger")
        elif "." not in f.filename or f.filename.rsplit(".",1)[1].lower() not in ALLOWED_EXTENSIONS:
            flash("Only CSV and JSON files are supported.", "danger")
        else:
            try:
                name = secure_filename(f.filename)
                raw = f.read().decode("utf-8-sig")
                records = json.loads(raw) if name.lower().endswith(".json") else list(csv.DictReader(io.StringIO(raw)))
                if isinstance(records, dict): records = records.get("logs", [])
                if not isinstance(records, list): raise ValueError("JSON must contain a list of log objects.")
                inserted = 0
                with db() as con:
                    for r in records[:5000]:
                        if not isinstance(r, dict): continue
                        timestamp = str(r.get("timestamp") or datetime.datetime.now().isoformat(timespec="seconds"))
                        source_ip = str(r.get("source_ip") or r.get("ip") or "Unknown")[:100]
                        username = str(r.get("username") or "Unknown")[:100]
                        event_type = str(r.get("event_type") or r.get("event") or "other")[:100]
                        description = str(r.get("description") or r.get("message") or event_type)[:500]
                        severity = str(r.get("severity") or "Low")[:30]
                        status = str(r.get("status") or "Logged")[:50]
                        log_source = str(r.get("log_source") or r.get("source") or name)[:100]
                        con.execute("""INSERT INTO security_logs(timestamp,source_ip,username,event_type,description,severity,status,log_source)
                            VALUES(?,?,?,?,?,?,?,?)""",(timestamp,source_ip,username,event_type,description,severity,status,log_source))
                        inserted += 1
                audit("Log import", f"Imported {inserted} records from {name}")
                flash(f"Imported {inserted} log record(s).", "success")
            except Exception as e:
                flash(f"Could not import file: {str(e)[:200]}", "danger")
    q = request.args.get("q","")
    sev = request.args.get("severity","")
    with db() as con:
        sql = "SELECT * FROM security_logs WHERE (source_ip LIKE ? OR username LIKE ? OR event_type LIKE ? OR description LIKE ?)"
        params = [f"%{q}%"]*4
        if sev: sql += " AND severity=?"; params.append(sev)
        sql += " ORDER BY id DESC LIMIT 250"
        logs = con.execute(sql,params).fetchall()
    return render_template("siem.html", logs=logs, q=q, severity=sev)

@app.route("/threats")
@login_required
def threats():
    with db() as con:
        failed = con.execute("""SELECT source_ip, username, COUNT(*) n FROM security_logs
            WHERE lower(event_type) LIKE '%login%fail%' OR lower(status) LIKE '%fail%'
            GROUP BY source_ip, username HAVING COUNT(*) >= 3""").fetchall()
        existing = { (r["source_ip"],r["username"],r["rule"]) for r in con.execute("SELECT source_ip,username,rule FROM threat_alerts").fetchall() }
        for row in failed:
            key=(row["source_ip"],row["username"],"3+ failed login events")
            if key not in existing:
                now=datetime.datetime.now().isoformat(timespec="seconds")
                con.execute("""INSERT INTO threat_alerts(category,source_ip,username,event_count,severity,rule,evidence,recommended_action,status,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?)""",("Repeated failed logins",row["source_ip"],row["username"],row["n"],"High",
                    key[2],f"{row['n']} failed login events from {row['source_ip']} for user {row['username']}",
                    "Investigate source; consider simulated block or account lockout.","Open",now))
        alerts=con.execute("SELECT * FROM threat_alerts ORDER BY id DESC").fetchall()
    return render_template("threats.html", alerts=alerts)

@app.route("/threat/<int:alert_id>/<action>", methods=["POST"])
@login_required
def threat_action(alert_id, action):
    if action not in {"confirmed","false_positive","resolved","incident"}:
        flash("Unknown action.", "danger"); return redirect(url_for("threats"))
    with db() as con:
        alert=con.execute("SELECT * FROM threat_alerts WHERE id=?",(alert_id,)).fetchone()
        if not alert: flash("Alert not found.", "danger")
        elif action == "incident":
            con.execute("INSERT INTO incidents(alert_id,title,severity,status,created_at) VALUES(?,?,?,?,?)",
                        (alert_id,alert["category"],alert["severity"],"Open",datetime.datetime.now().isoformat(timespec="seconds")))
            con.execute("UPDATE threat_alerts SET status='Incident created' WHERE id=?",(alert_id,))
            flash("Incident created.", "success")
        else:
            status={"confirmed":"Confirmed threat","false_positive":"False positive","resolved":"Resolved"}[action]
            con.execute("UPDATE threat_alerts SET status=? WHERE id=?",(status,alert_id))
            flash(f"Alert marked: {status}.", "success")
    audit("Threat alert action", f"Alert {alert_id}: {action}")
    return redirect(url_for("threats"))

@app.route("/incidents")
@login_required
def incidents():
    with db() as con:
        rows=con.execute("""SELECT incidents.*, threat_alerts.source_ip, threat_alerts.evidence
            FROM incidents LEFT JOIN threat_alerts ON incidents.alert_id=threat_alerts.id ORDER BY incidents.id DESC""").fetchall()
        actions=con.execute("SELECT * FROM response_actions ORDER BY id DESC LIMIT 30").fetchall()
    return render_template("incidents.html", rows=rows, actions=actions)

@app.route("/incident/<int:incident_id>/<action>", methods=["POST"])
@login_required
def incident_action(incident_id, action):
    allowed={"simulate_lockout":"Simulated account lockout","simulate_block":"Simulated IP blocklist entry","resolve":"Incident resolved"}
    if action not in allowed:
        flash("Unknown response action.", "danger"); return redirect(url_for("incidents"))
    with db() as con:
        incident=con.execute("SELECT * FROM incidents WHERE id=?",(incident_id,)).fetchone()
        if not incident:
            flash("Incident not found.", "danger")
        else:
            result=allowed[action]
            if action=="simulate_block":
                alert=con.execute("SELECT source_ip FROM threat_alerts WHERE id=?",(incident["alert_id"],)).fetchone()
                ip=alert["source_ip"] if alert else "Unknown"
                if ip and ip!="Unknown":
                    con.execute("INSERT OR IGNORE INTO blocked_ips(ip,reason,created_at) VALUES(?,?,?)",
                                (ip,f"Simulated response to incident {incident_id}",datetime.datetime.now().isoformat(timespec="seconds")))
                result += " (simulation only; no firewall changed)"
            if action=="simulate_lockout":
                result += " (simulation only; no real account was disabled)"
            con.execute("INSERT INTO response_actions(incident_id,action,result,created_at) VALUES(?,?,?,?)",
                        (incident_id,allowed[action],result,datetime.datetime.now().isoformat(timespec="seconds")))
            if action=="resolve":
                con.execute("UPDATE incidents SET status='Resolved' WHERE id=?",(incident_id,))
            flash(result, "success")
    audit("SOAR action", f"Incident {incident_id}: {action}")
    return redirect(url_for("incidents"))

@app.route("/reports")
@login_required
def reports():
    with db() as con:
        scans=con.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
        incidents_count=con.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        vuln_count=con.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
        log_count=con.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0]
    return render_template("reports.html", scans=scans, incidents_count=incidents_count, vuln_count=vuln_count, log_count=log_count)

@app.route("/reports/pdf")
@login_required
def report_pdf():
    path=os.path.join(REPORT_DIR,"CyberShield_Assessment_Report.pdf")
    with db() as con:
        vulns=con.execute("SELECT title,target,severity,cvss,cve,remediation FROM vulnerabilities ORDER BY id DESC LIMIT 100").fetchall()
        alerts=con.execute("SELECT category,source_ip,severity,status FROM threat_alerts ORDER BY id DESC LIMIT 50").fetchall()
        counts=con.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0]
    doc=SimpleDocTemplate(path,pagesize=A4,rightMargin=35,leftMargin=35,topMargin=35,bottomMargin=35)
    styles=getSampleStyleSheet(); story=[Paragraph("CyberShield Security Assessment Report",styles["Title"]),
        Paragraph(f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",styles["Normal"]),
        Spacer(1,12),Paragraph("Summary",styles["Heading2"]),
        Paragraph(f"Vulnerability records: {len(vulns)} | Security log records: {counts} | Threat alerts: {len(alerts)}",styles["Normal"]),
        Spacer(1,12),Paragraph("Vulnerability Findings",styles["Heading2"])]
    data=[["Finding","Target","Severity","CVSS","Reference"]]
    for r in vulns: data.append([r["title"][:35],r["target"][:25],r["severity"],str(r["cvss"] or "N/A"),r["cve"] or "N/A"])
    t=Table(data,repeatRows=1,colWidths=[150,95,60,45,100])
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#10243b")),("TEXTCOLOR",(0,0),(-1,0),colors.white),
                           ("GRID",(0,0),(-1,-1),0.4,colors.grey),("FONTSIZE",(0,0),(-1,-1),7),("VALIGN",(0,0),(-1,-1),"TOP")]))
    story.append(t); story += [Spacer(1,12),Paragraph("Threat Alerts",styles["Heading2"])]
    data=[["Threat","Source IP","Severity","Status"]]+[[r["category"],r["source_ip"] or "N/A",r["severity"],r["status"]] for r in alerts]
    t=Table(data,repeatRows=1,colWidths=[170,100,70,100])
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#10243b")),("TEXTCOLOR",(0,0),(-1,0),colors.white),
                           ("GRID",(0,0),(-1,-1),0.4,colors.grey),("FONTSIZE",(0,0),(-1,-1),8)]))
    story.append(t); story.append(Spacer(1,10))
    story.append(Paragraph("Note: This report is generated by a student demonstration tool. Sample findings are illustrative; safe checks only were performed.",styles["Italic"]))
    doc.build(story)
    audit("PDF report", "Generated assessment report")
    return send_file(path,as_attachment=True,download_name="CyberShield_Assessment_Report.pdf")

@app.route("/audit")
@login_required
def audit_page():
    with db() as con:
        rows=con.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200").fetchall()
        blocked=con.execute("SELECT * FROM blocked_ips ORDER BY id DESC").fetchall()
    return render_template("audit.html", rows=rows, blocked=blocked)

@app.route("/settings")
@login_required
def settings():
    return render_template("settings.html")

@app.errorhandler(413)
def too_large(e):
    flash("Upload too large. Maximum supported file size is 3 MB.", "danger")
    return redirect(url_for("siem"))

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
