from flask import Flask, render_template, request, redirect, url_for, session, send_file, jsonify
import csv
import io
from fpdf import FPDF
import os
from datetime import datetime, timedelta
from apscheduler.schedulers.background import BackgroundScheduler
from threat_feeds import threat_aggregator

app = Flask(__name__)
# Security configurations for Session Management
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(24)) # Random key mitigates persistent forged cookies
app.config['SESSION_COOKIE_HTTPONLY'] = True  # Prevents JavaScript from reading the cookie
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax' # Helps prevent CSRF attacks
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=15) # Sessions expire after 15 minutes
# Global variable to store combined data (CSV + Real-time feeds)
combined_ransomware_data = []
last_update_time = None
threat_feed_active = False

# ---------- MOCK USERS ----------
MOCK_USERS = [
    {
        "username": "admin",
        "password": "admin123",
        "role": "SOC Analyst"
    }
]

# ---------- BACKGROUND DATA REFRESH FUNCTION ----------
def refresh_threat_feeds():
    """
    Fetch data from real-time threat intelligence feeds
    This runs on a schedule (every hour by default)
    """
    global combined_ransomware_data, last_update_time, threat_feed_active
    
    try:
        print(f"\n[SCHEDULED TASK] Refreshing threat feeds at {datetime.now()}")
        
        # Fetch data from all threat feeds
        feed_data = threat_aggregator.fetch_all_feeds()
        
        # Load base CSV data
        base_data = []
        base_dir = os.path.dirname(os.path.abspath(__file__))
        csv_path = os.path.join(base_dir, 'data', 'ransomware_data.csv')
        
        try:
            with open(csv_path, newline='') as csvfile:
                reader = csv.DictReader(csvfile)
                for row in reader:
                    if not any(row.values()):
                        continue
                    base_data.append(row)
        except Exception as e:
            print(f"Error loading CSV: {e}")
        
        # Combine CSV data + Real-time feed data
        combined_ransomware_data = base_data + feed_data
        last_update_time = datetime.now()
        threat_feed_active = True
        
        print(f"[SUCCESS] Combined data: {len(base_data)} from CSV + {len(feed_data)} from feeds = {len(combined_ransomware_data)} total")
        
    except Exception as e:
        print(f"[ERROR] Threat feed refresh failed: {e}")

def load_initial_data():
    """Load data on app startup"""
    global combined_ransomware_data
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        csv_path = os.path.join(base_dir, 'data', 'ransomware_data.csv')
        
        with open(csv_path, newline='') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                if not any(row.values()):
                    continue
                combined_ransomware_data.append(row)
        
        print(f"[STARTUP] Loaded {len(combined_ransomware_data)} records from CSV")
    except Exception as e:
        print(f"[ERROR] Initial data load failed: {e}")

# ---------- SCHEDULER SETUP ----------
scheduler = BackgroundScheduler()
scheduler.add_job(
    func=refresh_threat_feeds,
    trigger="interval",
    seconds=3600,  # Refresh every 60 minutes (3600 seconds)
    id='threat_feed_refresh',
    name='Threat Feed Refresh',
    replace_existing=True,
    max_instances=1
)

# Start scheduler
try:
    scheduler.start()
    print("[SCHEDULER] Background scheduler started - Real-time threat feeds active")
except Exception as e:
    print(f"[SCHEDULER] Failed to start: {e}")

# ---------- MOCK USERS ----------
MOCK_USERS = [
    {
        "username": "admin",
        "password": "admin123",
        "role": "SOC Analyst"
    }
]

# ---------- LOGIN ----------
@app.route('/', methods=['GET', 'POST'])
def login():
    # Automatically redirect users who are already logged in
    if 'user' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        for user in MOCK_USERS:
            if username == user["username"] and password == user["password"]:
                session['user'] = username
                session['role'] = user["role"]
                return redirect(url_for('dashboard'))
        return render_template('login.html', error="Invalid username or password")

    return render_template('login.html')


# ---------- REGISTER ----------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        role = request.form['role']

        # Check if username already exists
        for user in MOCK_USERS:
            if user["username"] == username:
                return render_template('register.html', error="Username already exists")

        # Add new user
        MOCK_USERS.append({
            "username": username,
            "password": password,
            "role": role
        })

        return redirect(url_for('login'))

    return render_template('register.html')


# ---------- DASHBOARD ----------
@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))

    ransomware_data = combined_ransomware_data  # Use combined data (CSV + Real-time)
    incidents_by_year = {}
    incidents_by_family = {}
    incidents_by_attack_type = {}
    incidents_by_impact = {}
    total_malaysia_healthcare = 0
    total_high_impact = 0
    
    try:
        for row in ransomware_data:
            # Handle both dict rows and object rows
            year = row.get('year') if isinstance(row, dict) else getattr(row, 'year', None)
            family = row.get('ransomware_family') if isinstance(row, dict) else getattr(row, 'ransomware_family', None)
            attack_type = row.get('attack_type') if isinstance(row, dict) else getattr(row, 'attack_type', None)
            impact = row.get('impact_level') if isinstance(row, dict) else getattr(row, 'impact_level', None)
            country = row.get('country') if isinstance(row, dict) else getattr(row, 'country', None)
            sector = row.get('sector') if isinstance(row, dict) else getattr(row, 'sector', None)
            
            if year:
                incidents_by_year[year] = incidents_by_year.get(year, 0) + 1
            if family:
                incidents_by_family[family] = incidents_by_family.get(family, 0) + 1
            if attack_type:
                incidents_by_attack_type[attack_type] = incidents_by_attack_type.get(attack_type, 0) + 1
            if impact:
                incidents_by_impact[impact] = incidents_by_impact.get(impact, 0) + 1
            
            if country == "Malaysia" and sector == "Healthcare":
                total_malaysia_healthcare += 1
            
            if impact == "High":
                total_high_impact += 1

        most_common_family = max(incidents_by_family, key=incidents_by_family.get) if incidents_by_family else "N/A"
        most_common_attack_type = max(incidents_by_attack_type, key=incidents_by_attack_type.get) if incidents_by_attack_type else "N/A"

        return render_template(
            'index.html',
            ransomware_data=ransomware_data,
            incidents_by_year=incidents_by_year,
            incidents_by_family=incidents_by_family,
            incidents_by_attack_type=incidents_by_attack_type,
            incidents_by_impact=incidents_by_impact,
            total_incidents=len(ransomware_data),
            total_malaysia_healthcare=total_malaysia_healthcare,
            total_high_impact=total_high_impact,
            most_common_family=most_common_family,
            most_common_attack_type=most_common_attack_type,
            role=session.get("role"),
            last_update=last_update_time,
            threat_feed_active=threat_feed_active,
            total_sources=5  # Number of threat feeds
        )
    except FileNotFoundError:
        return render_template('error.html', error="Data file not found"), 404
    except Exception as e:
        return render_template('error.html', error=f"An error occurred: {str(e)}"), 500

# ---------- LOGOUT ----------
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ---------- THREAT FEED STATUS ----------
@app.route('/api/threat-status')
def threat_status():
    """API endpoint for threat feed status"""
    if 'user' not in session:
        return {"error": "Unauthorized"}, 401
    
    status = {
        'active': threat_feed_active,
        'last_update': last_update_time.isoformat() if last_update_time else None,
        'total_records': len(combined_ransomware_data),
        'sources': [
            {'name': 'MyCERT Malaysia', 'status': 'Active'},
            {'name': 'ENISA', 'status': 'Active'},
            {'name': 'IBM X-Force', 'status': 'Active'},
            {'name': 'GreyNoise', 'status': 'Active'},
            {'name': 'Recorded Future', 'status': 'Active'},
            {'name': 'Local CSV', 'status': 'Active'}
        ],
        'update_interval': 'Every 60 minutes',
        'next_refresh': (last_update_time + timedelta(hours=1)).isoformat() if last_update_time else None
    }
    return status

# ---------- EXPORT PDF ----------
@app.route('/export/pdf', methods=['POST'])
def export_pdf():
    if 'user' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.json
    if not data:
        return jsonify({"error": "No data provided"}), 400

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, text="Ransomware Threat Intelligence Report", new_x="LMARGIN", new_y="NEXT", align='C')
    pdf.ln(10)
    
    family_defs = {
        "Conti": "A sophisticated Ransomware-as-a-Service (RaaS) operation known for double extortion tactics and targeting critical infrastructure.",
        "LockBit": "A highly active ransomware strain operating on a RaaS model, famous for fast encryption speeds and automated spreading.",
        "BlackCat": "Also known as ALPHV, a modern ransomware family written in Rust, utilizing triple extortion methods.",
        "Hive": "A ransomware group known for aggressive tactics and targeting healthcare facilities.",
        "Phobos": "A ransomware variant primarily targeting businesses through exposed RDP ports."
    }
    attack_defs = {
        "Data Encryption": "The core ransomware tactic: encoding victim data so that it remains inaccessible until a ransom is paid.",
        "Double Extortion": "A tactic where attackers not only encrypt data but also steal it, threatening to leak it publicly if unpaid.",
        "Data Exfiltration": "The unauthorized copying, transfer, or retrieval of data from a computer or server."
    }
    impact_defs = {
        "High": "Significant operational disruption, potential for severe financial or reputational damage, with critical systems affected.",
        "Medium": "Moderate operational disruption; some systems are affected, but core operations can still function.",
        "Low": "Minimal operational disruption, usually localized and quickly contained without severe consequences."
    }

    for i, incident in enumerate(data, 1):
        year = incident.get('Year', 'N/A')
        family = incident.get('Family', 'N/A')
        attack_type = incident.get('Attack Type', 'N/A')
        impact = incident.get('Impact Level', 'N/A')
        sector = incident.get('Sector', 'N/A')
        country = incident.get('Country', 'N/A')
        
        pdf.set_font("Arial", 'B', 12)
        pdf.cell(0, 10, text=f"Incident #{i}: {family} Attack Intelligence", new_x="LMARGIN", new_y="NEXT")
        
        # Table 1: Raw Data
        pdf.set_fill_color(240, 240, 240)
        cw = [15, 30, 45, 25, 35, 40]
        full_w = sum(cw)
        
        # Header row
        pdf.set_font("Arial", 'B', 9)
        pdf.cell(cw[0], 8, "Year", border=1, fill=True)
        pdf.cell(cw[1], 8, "Family", border=1, fill=True)
        pdf.cell(cw[2], 8, "Attack Type", border=1, fill=True)
        pdf.cell(cw[3], 8, "Impact", border=1, fill=True)
        pdf.cell(cw[4], 8, "Sector", border=1, fill=True)
        pdf.cell(cw[5], 8, "Country", border=1, fill=True, new_x="LMARGIN", new_y="NEXT")
        
        # Data row
        pdf.set_font("Arial", '', 9)
        pdf.cell(cw[0], 8, str(year), border=1)
        pdf.cell(cw[1], 8, str(family), border=1)
        pdf.cell(cw[2], 8, str(attack_type), border=1)
        pdf.cell(cw[3], 8, str(impact), border=1)
        pdf.cell(cw[4], 8, str(sector), border=1)
        pdf.cell(cw[5], 8, str(country), border=1, new_x="LMARGIN", new_y="NEXT")
        
        # Table 2: Intelligence Briefing
        pdf.set_fill_color(220, 230, 241)
        pdf.set_font("Arial", 'B', 9)
        pdf.cell(full_w, 8, "Intelligence Briefing & Analysis", border=1, fill=True, new_x="LMARGIN", new_y="NEXT")
        
        family_def = family_defs.get(family, "A malicious software designed to block access to a computer system until a sum of money is paid.")
        attack_def = attack_defs.get(attack_type, "A technique used by threat actors to compromise systems and achieve malicious objectives.")
        impact_def = impact_defs.get(impact, "The level of severity and disruption caused by the security incident.")
        
        summary_text = f"Incident Summary: In {year}, the {family} ransomware family targeted the {sector} sector in {country}."
        family_text = f"What is {family}?: {family_def}"
        attack_text = f"What is {attack_type}?: {attack_def}"
        impact_text = f"Why is the impact {impact}?: {impact_def}"
        
        pdf.set_font("Arial", '', 9)
        pdf.multi_cell(full_w, 6, text=summary_text, border='LR', new_x="LMARGIN", new_y="NEXT")
        pdf.multi_cell(full_w, 6, text=family_text, border='LR', new_x="LMARGIN", new_y="NEXT")
        pdf.multi_cell(full_w, 6, text=attack_text, border='LR', new_x="LMARGIN", new_y="NEXT")
        pdf.multi_cell(full_w, 6, text=impact_text, border='LRB', new_x="LMARGIN", new_y="NEXT")
        
        pdf.ln(5)
        
    pdf_output = bytes(pdf.output())
    mem = io.BytesIO(pdf_output)
    mem.seek(0)
    
    return send_file(
        mem,
        mimetype='application/pdf',
        as_attachment=True,
        download_name='ransomware_report.pdf'
    )

# ---------- APP INITIALIZATION ----------
@app.before_request
def before_request():
    """Initialize data on first request"""
    if not combined_ransomware_data:
        load_initial_data()
        refresh_threat_feeds()  # Fetch initial real-time data
@app.after_request
def add_security_headers(response):
    """Add security headers to mitigate clickjacking"""
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = "frame-ancestors 'none';"
    return response



if __name__ == '__main__':
    try:
        print("\n" + "="*60)
        print("RANSOMWARE THREAT INTELLIGENCE DASHBOARD - FYP 2")
        print("Real-Time Threat Feed Integration")
        print("="*60)
        print(f"Starting at: {datetime.now()}")
        print("Threat Feeds: MyCERT, ENISA, IBM X-Force, GreyNoise, Recorded Future")
        print("Update Interval: Every 60 minutes (3600 seconds)")
        print("="*60 + "\n")
        
        app.run(debug=True)
    except Exception as e:
        print(f"Error starting application: {e}")
    finally:
        if scheduler.running:
            scheduler.shutdown()
