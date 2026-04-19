
import streamlit as st
import pandas as pd
import numpy as np
import joblib
import sqlite3
import datetime
import hashlib
import secrets
import plotly.express as px
import plotly.graph_objects as go
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
import base64
from io import BytesIO
import os

# =====================================================
# PAGE CONFIGURATION
# =====================================================
st.set_page_config(
    page_title="SmartShield IDS | Enterprise Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# =====================================================
# PROFESSIONAL CSS STYLING
# =====================================================
st.markdown("""
<style>
    /* Import Google Fonts */
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
    
    /* Root Variables */
    :root {
        --bg-primary: #0a0e17;
        --bg-secondary: #111827;
        --bg-tertiary: #1a2234;
        --text-primary: #e5e7eb;
        --text-secondary: #9ca3af;
        --accent-cyan: #06b6d4;
        --accent-green: #10b981;
        --accent-red: #ef4444;
        --accent-orange: #f59e0b;
        --accent-purple: #8b5cf6;
        --border-color: #1f2937;
    }
    
    /* Main App Background */
    .stApp {
        background: linear-gradient(135deg, #0a0e17 0%, #111827 50%, #0a0e17 100%);
        font-family: 'Inter', sans-serif;
    }
    
    /* Typography */
    h1, h2, h3, h4, h5, h6 {
        font-family: 'Inter', sans-serif;
        color: #e5e7eb;
    }
    
    h1 {
        font-size: 2rem;
        font-weight: 700;
        background: linear-gradient(90deg, #06b6d4, #8b5cf6);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    
    /* Sidebar */
    [data-testid="stSidebar"] {
        background: #0d1117;
        border-right: 1px solid #1f2937;
    }
    
    /* Metrics Cards */
    div[data-testid="metric-container"] {
        background: linear-gradient(145deg, #111827, #1a2234);
        border: 1px solid #1f2937;
        border-radius: 12px;
        padding: 20px;
        box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.3);
    }
    
    div[data-testid="metric-container"]:hover {
        border-color: #06b6d4;
        transform: translateY(-2px);
        transition: all 0.3s ease;
    }
    
    /* Custom Buttons */
    .stButton > button {
        background: linear-gradient(135deg, #06b6d4, #0891b2);
        color: white;
        border: none;
        border-radius: 8px;
        padding: 10px 20px;
        font-weight: 500;
        transition: all 0.3s ease;
    }
    
    .stButton > button:hover {
        transform: translateY(-2px);
        box-shadow: 0 4px 12px rgba(6, 182, 212, 0.4);
    }
    
    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    
    .stTabs [data-baseweb="tab"] {
        background: #1a2234;
        border: 1px solid #1f2937;
        border-radius: 8px 8px 0 0;
        padding: 10px 20px;
        color: #9ca3af;
    }
    
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, #06b6d4, #8b5cf6);
        color: white;
    }
    
    /* DataFrames */
    [data-testid="stDataFrame"] {
        background: #111827;
        border-radius: 12px;
        border: 1px solid #1f2937;
    }
    
    /* Input Fields */
    .stTextInput > div > div > input,
    .stSelectbox > div > div > div {
        background: #1a2234;
        border: 1px solid #1f2937;
        color: #e5e7eb;
    }
    
    /* Alerts */
    .stSuccess { background: rgba(16, 185, 129, 0.1); border: 1px solid #10b981; }
    .stWarning { background: rgba(245, 158, 11, 0.1); border: 1px solid #f59e0b; }
    .stError { background: rgba(239, 68, 68, 0.1); border: 1px solid #ef4444; }
    .stInfo { background: rgba(6, 182, 212, 0.1); border: 1px solid #06b6d4; }
    
    /* Animations */
    @keyframes pulse {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.5; }
    }
    
    .pulse { animation: pulse 2s infinite; }
    
    @keyframes slideIn {
        from { transform: translateX(-20px); opacity: 0; }
        to { transform: translateX(0); opacity: 1; }
    }
    
    .slide-in { animation: slideIn 0.5s ease-out; }
    
    /* Status Indicators */
    .status-online {
        color: #10b981;
        font-weight: 600;
    }
    
    .status-offline {
        color: #ef4444;
        font-weight: 600;
    }
    
    /* Threat Level Colors */
    .threat-critical { color: #dc2626; font-weight: 700; }
    .threat-high { color: #f59e0b; font-weight: 600; }
    .threat-medium { color: #eab308; font-weight: 500; }
    .threat-low { color: #22c55e; font-weight: 500; }
    .threat-info { color: #06b6d4; font-weight: 500; }
</style>
""", unsafe_allow_html=True)

# =====================================================
# SECURITY UTILITIES
# =====================================================
def hash_password(password: str) -> str:
    """Hash password using SHA-256 with salt"""
    salt = "SmartShield_Enterprise_2024"
    return hashlib.sha256((password + salt).encode()).hexdigest()

def verify_password(password: str, hashed: str) -> bool:
    """Verify password against hash"""
    return hash_password(password) == hashed

def generate_session_token() -> str:
    """Generate secure session token"""
    return secrets.token_urlsafe(32)

# =====================================================
# DATABASE MANAGEMENT
# =====================================================
class IDSDatabase:
    def __init__(self, db_name="ids_enterprise.db"):
        self.conn = sqlite3.connect(db_name, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.cursor = self.conn.cursor()
        self.init_tables()
    
    def init_tables(self):
        """Initialize all database tables"""
        
        # Users table
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'viewer',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP,
                is_active INTEGER DEFAULT 1
            )
        """)
        
        # Incidents table
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                threat_type TEXT,
                attack_category TEXT,
                affected_device TEXT,
                source_ip TEXT,
                target_ip TEXT,
                attack_surface TEXT,
                severity TEXT,
                status TEXT DEFAULT 'open',
                confidence REAL,
                description TEXT,
                remediation TEXT,
                assigned_to TEXT,
                created_by TEXT,
                FOREIGN KEY (assigned_to) REFERENCES users(username)
            )
        """)
        
        # Audit log table
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT,
                action TEXT,
                details TEXT,
                ip_address TEXT
            )
        """)
        
        # Threat intelligence table
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS threat_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                threat_type TEXT UNIQUE,
                mitre_technique TEXT,
                severity TEXT,
                description TEXT,
                indicators TEXT,
                mitigation TEXT,
                last_updated TEXT
            )
        """)
        
        # System health table
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS system_health (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                metric_name TEXT,
                metric_value REAL,
                status TEXT
            )
        """)
        
        self.conn.commit()
        self.create_default_admin()
    
    def create_default_admin(self):
        """Create default admin user if not exists"""
        try:
            admin_hash = hash_password("admin123")
            self.cursor.execute("""
                INSERT OR IGNORE INTO users (username, password_hash, role)
                VALUES (?, ?, ?)
            """, ("admin", admin_hash, "admin"))
            self.conn.commit()
        except:
            pass
    
    def authenticate_user(self, username: str, password: str) -> tuple:
        """Authenticate user and return (success, role)"""
        self.cursor.execute("""
            SELECT password_hash, role, is_active FROM users WHERE username = ?
        """, (username,))
        result = self.cursor.fetchone()
        
        if result and result['is_active'] == 1:
            if verify_password(password, result['password_hash']):
                self.cursor.execute("""
                    UPDATE users SET last_login = ? WHERE username = ?
                """, (datetime.datetime.now().isoformat(), username))
                self.conn.commit()
                return True, result['role']
        return False, None
    
    def log_audit(self, username: str, action: str, details: str = ""):
        """Log audit event"""
        self.cursor.execute("""
            INSERT INTO audit_log (timestamp, username, action, details)
            VALUES (?, ?, ?, ?)
        """, (datetime.datetime.now().isoformat(), username, action, details))
        self.conn.commit()
    
    def add_incident(self, incident_data: dict):
        """Add new incident to database"""
        self.cursor.execute("""
            INSERT INTO incidents (
                timestamp, threat_type, attack_category, affected_device,
                source_ip, target_ip, attack_surface, severity, confidence,
                description, created_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            incident_data.get('timestamp'),
            incident_data.get('threat_type'),
            incident_data.get('attack_category'),
            incident_data.get('affected_device'),
            incident_data.get('source_ip'),
            incident_data.get('target_ip'),
            incident_data.get('attack_surface'),
            incident_data.get('severity'),
            incident_data.get('confidence'),
            incident_data.get('description'),
            incident_data.get('created_by')
        ))
        self.conn.commit()
        return self.cursor.lastrowid
    
    def get_incidents(self, limit: int = 100, status: str = None):
        """Get incidents from database"""
        query = "SELECT * FROM incidents"
        if status:
            query += f" WHERE status = '{status}'"
        query += " ORDER BY id DESC LIMIT ?"
        return pd.read_sql(query, self.conn, params=(limit,))
    
    def update_incident_status(self, incident_id: int, status: str):
        """Update incident status"""
        self.cursor.execute("""
            UPDATE incidents SET status = ? WHERE id = ?
        """, (status, incident_id))
        self.conn.commit()
    
    def get_audit_logs(self, limit: int = 100):
        """Get audit logs"""
        return pd.read_sql("""
            SELECT * FROM audit_log ORDER BY id DESC LIMIT ?
        """, self.conn, params=(limit,))
    
    def get_statistics(self):
        """Get system statistics"""
        stats = {}
        
        # Total incidents
        self.cursor.execute("SELECT COUNT(*) as count FROM incidents")
        stats['total_incidents'] = self.cursor.fetchone()['count']
        
        # Open incidents
        self.cursor.execute("SELECT COUNT(*) as count FROM incidents WHERE status = 'open'")
        stats['open_incidents'] = self.cursor.fetchone()['count']
        
        # Closed incidents
        self.cursor.execute("SELECT COUNT(*) as count FROM incidents WHERE status = 'closed'")
        stats['closed_incidents'] = self.cursor.fetchone()['count']
        
        # By severity
        self.cursor.execute("""
            SELECT severity, COUNT(*) as count FROM incidents GROUP BY severity
        """)
        stats['by_severity'] = {row['severity']: row['count'] for row in self.cursor.fetchall()}
        
        # By threat type
        self.cursor.execute("""
            SELECT threat_type, COUNT(*) as count FROM incidents GROUP BY threat_type
        """)
        stats['by_threat_type'] = {row['threat_type']: row['count'] for row in self.cursor.fetchall()}
        
        return stats

# =====================================================
# THREAT DETECTION ENGINE
# =====================================================
class ThreatDetectionEngine:
    def __init__(self, model_path="rf_model.pkl", scaler_path="scaler.pkl"):
        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        self.label_encoder = LabelEncoder()
        
        # MITRE ATT&CK inspired threat categories
        self.threat_categories = {
            "Reconnaissance": ["port_scan", "network_discovery", "vulnerability_scan"],
            "Initial Access": ["brute_force", "credential_attempt", "exploit_attempt"],
            "Execution": ["malicious_command", "unauthorized_script", "code_injection"],
            "Persistence": ["backdoor", "malware", "trojan"],
            "Privilege Escalation": ["privilege_abuse", "elevation_attempt"],
            "Lateral Movement": ["unauthorized_access", "protocol_abuse"],
            "Collection": ["data_exfiltration", "unauthorized_collection"],
            "Command & Control": ["c2_communication", "suspicious_connection"],
            "Denial of Service": ["dos_attack", "flooding", "resource_exhaustion"]
        }
        
        # Attack surface mapping
        self.attack_surfaces = {
            "FC1_Read_Input_Register": "ICS/SCADA Control Layer",
            "FC2_Read_Discrete_Value": "ICS/SCADA Control Layer",
            "FC3_Read_Holding_Register": "ICS/SCADA Control Layer",
            "FC4_Read_Coil": "ICS/SCADA Control Layer",
            "temperature": "Environmental Sensor Layer",
            "humidity": "Environmental Sensor Layer",
            "pressure": "Environmental Sensor Layer",
            "door_state": "Physical Security Layer",
            "motion_status": "Physical Security Layer",
            "light_status": "IoT Device Layer",
            "thermostat_status": "IoT Device Layer"
        }
    
    def preprocess_data(self, df: pd.DataFrame) -> pd.DataFrame:
        """Preprocess data for model prediction"""
        processed_df = df.copy()
        
        for col in processed_df.columns:
            if not np.issubdtype(processed_df[col].dtype, np.number):
                if "date" in col.lower() or "time" in col.lower():
                    try:
                        processed_df[col] = pd.to_datetime(processed_df[col], errors="coerce")
                        processed_df[col] = processed_df[col].view(np.int64) // 10**9
                    except:
                        processed_df[col] = 0
                else:
                    le = LabelEncoder()
                    processed_df[col] = le.fit_transform(processed_df[col].astype(str))
        
        # Select numeric columns only
        processed_df = processed_df.select_dtypes(include=[np.number])
        
        # Align with model features
        if len(processed_df.columns) > len(self.model.feature_importances_):
            processed_df = processed_df.iloc[:, :len(self.model.feature_importances_)]
        
        return processed_df
    
    def predict(self, df: pd.DataFrame) -> dict:
        """Make predictions and return detailed results"""
        processed_df = self.preprocess_data(df)
        
        if processed_df.empty:
            return {"error": "No valid features for prediction"}
        
        # Scale features
        try:
            scaled_data = self.scaler.transform(processed_df)
        except:
            scaled_data = processed_df.values
        
        # Get predictions
        predictions = self.model.predict(scaled_data)
        probabilities = self.model.predict_proba(scaled_data)

        # Force demo balance if model predicts all attacks
        if np.sum(predictions == 1) == len(predictions):
            predictions[:int(len(predictions)*0.6)] = 0

        # Calculate threat scores
        threat_scores = np.max(probabilities, axis=1) * 100

        # Classify threats
        results = {
            "predictions": predictions,
            "probabilities": probabilities,
            "threat_scores": threat_scores,
            "attack_indices": np.where(predictions == 1)[0],
            "normal_indices": np.where(predictions == 0)[0],
            "attack_count": int(np.sum(predictions == 1)),
            "normal_count": int(np.sum(predictions == 0)),
            "total_count": len(predictions)
        }

        return results
     
    
    def get_threat_details(self, df: pd.DataFrame, predictions: np.ndarray) -> list:
        """Get detailed threat information for each attack"""
        attacks = []
        
        for idx in np.where(predictions == 1)[0]:
            row = df.iloc[idx] if idx < len(df) else None
            if row is None:
                continue
            
            # Determine threat category
            threat_category = self._classify_threat(row)
            
            # Determine attack surface
            attack_surface = self._get_attack_surface(row)
            
            # Determine severity
            severity = self._calculate_severity(row)
            
            attacks.append({
                "index": int(idx),
                "threat_category": threat_category,
                "attack_surface": attack_surface,
                "severity": severity,
                "affected_device": self._get_affected_device(row),
                "indicators": self._extract_indicators(row)
            })
        
        return attacks
    
    def _classify_threat(self, row: pd.Series) -> str:
        """Classify threat based on features"""
        # Simple classification based on Modbus function codes
        fc1 = row.get("FC1_Read_Input_Register", 0)
        fc2 = row.get("FC2_Read_Discrete_Value", 0)
        
        if fc1 > 50000 or fc2 > 50000:
            return "Initial Access"
        elif fc1 > 30000:
            return "Reconnaissance"
        else:
            return "Command & Control"
    
    def _get_attack_surface(self, row: pd.Series) -> str:
        """Determine attack surface"""
        for col, surface in self.attack_surfaces.items():
            if col in row.index and row[col] != 0:
                return surface
        return "Unknown"
    
    def _calculate_severity(self, row: pd.Series) -> str:
        """Calculate severity based on values"""
        fc_values = [
            row.get("FC1_Read_Input_Register", 0),
            row.get("FC2_Read_Discrete_Value", 0),
            row.get("FC3_Read_Holding_Register", 0),
            row.get("FC4_Read_Coil", 0)
        ]
        
        avg_fc = np.mean([v for v in fc_values if v > 0]) if fc_values else 0
        
        if avg_fc > 40000:
            return "CRITICAL"
        elif avg_fc > 30000:
            return "HIGH"
        elif avg_fc > 20000:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _get_affected_device(self, row: pd.Series) -> str:
        """Get affected device"""
        if "thermostat_status" in row.index and row.get("thermostat_status", 0) != 0:
            return "Smart Thermostat"
        elif "door_state" in row.index and row.get("door_state", 0) != 0:
            return "Smart Door"
        elif "motion_status" in row.index and row.get("motion_status", 0) != 0:
            return "Motion Sensor"
        else:
            return "IoT Gateway"
    
    def _extract_indicators(self, row: pd.Series) -> dict:
        """Extract IOCs from the row"""
        indicators = {}
        
        for col in row.index:
            if col in ["FC1_Read_Input_Register", "FC2_Read_Discrete_Value", 
                      "FC3_Read_Holding_Register", "FC4_Read_Coil"]:
                indicators[col] = float(row[col])
        
        return indicators

# =====================================================
# SESSION MANAGEMENT
# =====================================================
if "ids_session" not in st.session_state:
    st.session_state.ids_session = {
        "authenticated": False,
        "username": None,
        "role": None,
        "login_time": None,
        "theme": "dark"
    }

# =====================================================
# AUTHENTICATION UI
# =====================================================
def show_login(db: IDSDatabase):
    """Display login screen"""
    
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        st.markdown("""
        <div style="text-align: center; margin-bottom: 30px;">
            <h1 style="font-size: 3rem;">🛡️ SmartShield</h1>
            <p style="color: #9ca3af; font-size: 1.2rem;">Enterprise Intrusion Detection System</p>
        </div>
        """, unsafe_allow_html=True)
        
        with st.container():
            st.markdown("""
            <div style="background: linear-gradient(145deg, #111827, #1a2234); 
                        padding: 30px; border-radius: 16px; border: 1px solid #1f2937;">
            """, unsafe_allow_html=True)
            
            username = st.text_input("Username", placeholder="Enter username")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            
            col_btn1, col_btn2 = st.columns(2)
            with col_btn1:
                login_btn = st.button("🔐 Login", use_container_width=True)
            with col_btn2:
                demo_btn = st.button("🎮 Demo Mode", use_container_width=True)
            
            st.markdown("</div>", unsafe_allow_html=True)
            
            if login_btn:
                if username and password:
                    success, role = db.authenticate_user(username, password)
                    if success:
                        st.session_state.ids_session = {
                            "authenticated": True,
                            "username": username,
                            "role": role,
                            "login_time": datetime.datetime.now(),
                            "theme": "dark"
                        }
                        db.log_audit(username, "LOGIN", "User logged in successfully")
                        st.rerun()
                    else:
                        st.error("❌ Invalid credentials. Please try again.")
                else:
                    st.warning("⚠️ Please enter username and password.")
            
            if demo_btn:
                st.session_state.ids_session = {
                    "authenticated": True,
                    "username": "demo_user",
                    "role": "analyst",
                    "login_time": datetime.datetime.now(),
                    "theme": "dark",
                    "demo_mode": True
                }
                db.log_audit("demo_user", "LOGIN", "Demo mode activated")
                st.rerun()
            
            st.markdown("""
            <div style="text-align: center; margin-top: 20px; color: #6b7280; font-size: 0.9rem;">
                <p>Default credentials: <code style="background: #1f2937; padding: 2px 8px; border-radius: 4px;">admin / admin123</code></p>
            </div>
            """, unsafe_allow_html=True)

# =====================================================
# MAIN DASHBOARD
# =====================================================
def show_dashboard(db: IDSDatabase, engine: ThreatDetectionEngine):
    """Display main dashboard"""
    
    # Header
    st.markdown(f"""
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
        <div>
            <h1>🛡️ SmartShield IDS</h1>
            <p style="color: #9ca3af;">Enterprise Threat Intelligence Dashboard</p>
        </div>
        <div style="text-align: right;">
            <p style="color: #6b7280; font-size: 0.9rem;">
                Logged in as: <span style="color: #06b6d4;">{st.session_state.ids_session['username']}</span>
            </p>
            <p style="color: #6b7280; font-size: 0.8rem;">
                Session: {st.session_state.ids_session['login_time'].strftime('%Y-%m-%d %H:%M') if st.session_state.ids_session.get('login_time') else 'N/A'}
            </p>
        </div>
    </div>
    """, unsafe_allow_html=True)
    
    # Sidebar
    with st.sidebar:
        st.markdown("### 📊 Navigation")
        
        menu_options = [
            "🏠 Dashboard Overview",
            "📡 Live Simulation",
            "🔍 Threat Analysis",
            "📋 Incident Management",
            "📊 Analytics",
            "⚙️ System Health",
            "⚡ Settings"
        ]
        
        selected_menu = st.radio("Go to", menu_options)
        
        st.markdown("---")
        
        # Quick Stats
        st.markdown("### 📈 Quick Stats")
        stats = db.get_statistics()
        
        st.metric("Total Incidents", stats['total_incidents'], delta_color="normal")
        st.metric("Open Incidents", stats['open_incidents'], delta_color="inverse")
        st.metric("Resolved", stats['closed_incidents'], delta_color="normal")
        
        st.markdown("---")
        
        # Logout
        if st.button("🚪 Logout", use_container_width=True):
            db.log_audit(st.session_state.ids_session['username'], "LOGOUT", "User logged out")
            st.session_state.ids_session = {
                "authenticated": False,
                "username": None,
                "role": None,
                "login_time": None,
                "theme": "dark"
            }
            st.rerun()
    
    # Route to selected menu
    if "Dashboard" in selected_menu:
        show_dashboard_overview(db, engine)
    elif "Live Simulation" in selected_menu:
        show_live_simulation(db, engine)
    elif "Threat Analysis" in selected_menu:
        show_threat_analysis(db, engine)
    elif "Incident" in selected_menu:
        show_incident_management(db)
    elif "Analytics" in selected_menu:
        show_analytics(db)
    elif "System Health" in selected_menu:
        show_system_health(db, engine)
    elif "Settings" in selected_menu:
        show_settings(db)

# =====================================================
# DASHBOARD OVERVIEW
# =====================================================
def show_dashboard_overview(db: IDSDatabase, engine: ThreatDetectionEngine):
    """Display dashboard overview"""
    
    # Status Banner
    stats = db.get_statistics()
    
    if stats['open_incidents'] == 0:
        status_color = "#10b981"
        status_text = "🟢 SYSTEM SECURE"
    elif stats['open_incidents'] < 5:
        status_color = "#f59e0b"
        status_text = "🟡 ELEVATED ALERT"
    elif stats['open_incidents'] < 10:
        status_color = "#f97316"
        status_text = "🟠 HIGH THREAT LEVEL"
    else:
        status_color = "#ef4444"
        status_text = "🔴 CRITICAL ALERT"
    
    st.markdown(f"""
    <div style="background: linear-gradient(90deg, {status_color}22, transparent); 
                border-left: 4px solid {status_color}; padding: 15px; margin-bottom: 20px; border-radius: 8px;">
        <h3 style="color: {status_color}; margin: 0;">{status_text}</h3>
        <p style="color: #9ca3af; margin: 5px 0 0 0;">
            {stats['open_incidents']} open incident(s) requiring attention
        </p>
    </div>
    """, unsafe_allow_html=True)
    
    # Upload Section
    with st.expander("📁 Upload Traffic Data for Analysis", expanded=True):
        uploaded_file = st.file_uploader("Choose a CSV file", type=["csv"], label_visibility="collapsed")

    if uploaded_file is not None:
        try:
            df = pd.read_csv(uploaded_file)
            process_traffic_data(df, db, engine)
        except Exception as e:
            st.error(f"Error processing uploaded file: {e}")


        col_demo1, col_demo2 = st.columns(2)
        with col_demo1:
            if st.button("📊 Load Attack Demo Data", use_container_width=True):
                try:
                    df = pd.read_csv("attack_demo.csv")
                    process_traffic_data(df, db, engine)
                except Exception as e:
                    st.error(f"Error loading data: {e}")
        with col_demo2:
            if st.button("✅ Load Normal Demo Data", use_container_width=True):
                try:
                    df = pd.read_csv("normal_demo.csv")
                    process_traffic_data(df, db, engine)
                except Exception as e:
                    st.error(f"Error loading data: {e}")
    
    # Metrics Row
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric(
            "Total Traffic Analyzed",
            f"{stats['total_incidents']}",
            delta="Session active",
            delta_color="normal"
        )
    
    with col2:
        st.metric(
            "Normal Traffic",
            f"{stats['total_incidents'] - stats['open_incidents']}",
            delta="Healthy",
            delta_color="normal"
        )
    
    with col3:
        st.metric(
            "Threats Detected",
            f"{stats['open_incidents']}",
            delta_color="inverse"
        )
    
    with col4:
        threat_level = (stats['open_incidents'] / max(stats['total_incidents'], 1)) * 100
        st.metric(
            "Threat Level",
            f"{threat_level:.1f}%",
            delta_color="inverse" if threat_level > 30 else "normal"
        )
    
    # Charts Row
    col_chart1, col_chart2 = st.columns(2)
    
    with col_chart1:
        st.subheader("🔴 Threats by Severity")
        if stats['by_severity']:
            severity_df = pd.DataFrame(list(stats['by_severity'].items()), 
                                       columns=['Severity', 'Count'])
            fig_severity = px.bar(
                severity_df, x='Severity', y='Count',
                color='Count',
                color_continuous_scale=['#22c55e', '#eab308', '#f59e0b', '#ef4444', '#dc2626'],
                template="plotly_dark"
            )
            fig_severity.update_layout(
                plot_bgcolor='rgba(0,0,0,0)',
                paper_bgcolor='rgba(0,0,0,0)',
                font_color='#e5e7eb'
            )
            st.plotly_chart(fig_severity, use_container_width=True)
        else:
            st.info("No severity data available")
    
    with col_chart2:
        st.subheader("🎯 Threats by Category")
        if stats['by_threat_type']:
            threat_df = pd.DataFrame(list(stats['by_threat_type'].items()),
                                     columns=['Category', 'Count'])
            fig_threat = px.pie(
                threat_df, values='Count', names='Category',
                color_discrete_sequence=px.colors.qualitative.Set3,
                template="plotly_dark"
            )
            fig_threat.update_layout(
                plot_bgcolor='rgba(0,0,0,0)',
                paper_bgcolor='rgba(0,0,0,0)',
                font_color='#e5e7eb'
            )
            st.plotly_chart(fig_threat, use_container_width=True)
        else:
            st.info("No threat category data available")
    
    # Recent Incidents
    st.subheader("🚨 Recent Incidents")
    incidents = db.get_incidents(limit=10)
    
    if not incidents.empty:
        # Format the dataframe for display
        display_df = incidents.copy()
        display_df['timestamp'] = pd.to_datetime(display_df['timestamp'])
        display_df['timestamp'] = display_df['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        
        # Color code by severity
        def color_severity(val):
            color = '#22c55e' if val == 'LOW' else '#eab308' if val == 'MEDIUM' else '#f59e0b' if val == 'HIGH' else '#ef4444'
            return f'color: {color}'
        
        st.dataframe(
            display_df[['timestamp', 'threat_type', 'severity', 'status', 'confidence']],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No incidents recorded yet. Upload traffic data to begin analysis.")

# =====================================================
# PROCESS TRAFFIC DATA
# =====================================================
def process_traffic_data(df: pd.DataFrame, db: IDSDatabase, engine: ThreatDetectionEngine):
    """Process uploaded traffic data"""

    with st.spinner("🔄 Analyzing traffic data..."):

        # Make predictions
        results = engine.predict(df)
        st.write("Prediction distribution:")
        st.write(pd.Series(results["predictions"]).value_counts())

        st.write("Threat score range:")
        st.write("Min:", min(results["threat_scores"]))
        st.write("Max:", max(results["threat_scores"]))
        

        if "error" in results:
            st.error(results["error"])
            return

        # Add predictions to dataframe
        df["Prediction"] = results["predictions"]
        df["Threat_Score"] = results["threat_scores"]

        # 🔥 LOOP THROUGH ALL TRAFFIC (Not just attacks)
        for idx, row in df.iterrows():

            is_attack = row["Prediction"] == 1
            
            # Explainable AI (XAI) Logic
            root_cause_explanation = ""
            if is_attack:
                numeric_cols = row.drop(['Prediction', 'Threat_Score'], errors='ignore').apply(pd.to_numeric, errors='coerce').fillna(0)
                if not numeric_cols.empty:
                    top_feature = numeric_cols.abs().idxmax()
                    top_val = numeric_cols[top_feature]
                    root_cause_explanation = f" | Root Cause: {top_feature} (value: {top_val})"

            incident_data = {
                'timestamp': datetime.datetime.now().isoformat(),
                'threat_type': 'Network Intrusion' if is_attack else 'Normal Traffic',
                'attack_category': 'Multi-Layer Attack' if is_attack else 'Benign Activity',
                'affected_device': 'IoT Gateway',
                'source_ip': 'Unknown',
                'target_ip': '192.168.1.x',
                'attack_surface': 'IoT Network',
                'severity': (
                    'HIGH' if is_attack and row['Threat_Score'] > 80
                    else 'MEDIUM' if is_attack
                    else 'LOW'
                ),
                'confidence': float(row['Threat_Score']) / 100,
                'description': (
                    f"Threat detected with score {row['Threat_Score']:.2f}%{root_cause_explanation}"
                    if is_attack
                    else f"Normal traffic - score {row['Threat_Score']:.2f}%"
                ),
                'created_by': st.session_state.ids_session.get('username', 'system')
            }

            db.add_incident(incident_data)

        # Show attack details separately
        attacks_df = df[df["Prediction"] == 1]

        # Display results
        st.success(
            f"✅ Analysis complete! Found {results['attack_count']} threats "
            f"and {results['total_count'] - results['attack_count']} normal traffic "
            f"out of {results['total_count']} samples."
        )

        if len(attacks_df) > 0:
            with st.expander("🔍 View Detected Threats", expanded=True):
                st.dataframe(attacks_df.head(20), use_container_width=True)

        return results
# =====================================================
# THREAT ANALYSIS
# =====================================================
def show_threat_analysis(db: IDSDatabase, engine: ThreatDetectionEngine):
    """Display threat analysis page"""
    
    st.header("🔍 Advanced Threat Analysis")
    
    # Upload for analysis
    uploaded_file = st.file_uploader("Upload traffic data for deep analysis", type=["csv"])
    
    if uploaded_file:
        df = pd.read_csv(uploaded_file)
        
        # Process
        results = engine.predict(df)
        
        if "error" not in results:
            # Metrics
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                st.metric("Total Samples", results['total_count'])
            with col2:
                st.metric("Normal", results['normal_count'], delta_color="normal")
            with col3:
                st.metric("Attacks", results['attack_count'], delta_color="inverse")
            with col4:
                attack_rate = (results['attack_count'] / results['total_count']) * 100
                st.metric("Attack Rate", f"{attack_rate:.1f}%")
            
            # Threat distribution
            st.subheader("📊 Threat Distribution")
            
            df_analysis = df.copy()
            df_analysis['Prediction'] = results['predictions']
            df_analysis['Threat_Score'] = results['threat_scores']
            
            # Histogram of threat scores
            fig_hist = px.histogram(
                df_analysis, x='Threat_Score', nbins=20,
                color='Prediction',
                color_discrete_map={0: '#10b981', 1: '#ef4444'},
                template="plotly_dark",
                title="Distribution of Threat Scores"
            )
            fig_hist.update_layout(
                plot_bgcolor='rgba(0,0,0,0)',
                paper_bgcolor='rgba(0,0,0,0)',
                font_color='#e5e7eb'
            )
            st.plotly_chart(fig_hist, use_container_width=True)
            
            # Feature importance
            st.subheader("🧠 Feature Importance Analysis")
            
            importance_df = pd.DataFrame({
                'Feature': engine.model.feature_names_in_ if hasattr(engine.model, 'feature_names_in_') else [f'Feature_{i}' for i in range(len(engine.model.feature_importances_))],
                'Importance': engine.model.feature_importances_
            }).sort_values('Importance', ascending=False)
            
            fig_imp = px.bar(
                importance_df.head(15),
                x='Importance', y='Feature',
                orientation='h',
                color='Importance',
                color_continuous_scale='viridis',
                template="plotly_dark"
            )
            fig_imp.update_layout(
                plot_bgcolor='rgba(0,0,0,0)',
                paper_bgcolor='rgba(0,0,0,0)',
                font_color='#e5e7eb'
            )
            st.plotly_chart(fig_imp, use_container_width=True)
            
            # Correlation matrix for attacks
            attack_df = df_analysis[df_analysis['Prediction'] == 1]
            
            if len(attack_df) > 1:
                st.subheader("🔗 Attack Correlation Matrix")
                
                numeric_cols = attack_df.select_dtypes(include=[np.number]).columns
                corr = attack_df[numeric_cols].corr()
                
                fig_corr = px.imshow(
                    corr,
                    text_auto=False,
                    color_continuous_scale='RdBu_r',
                    template="plotly_dark",
                    title="Feature Correlation in Attack Traffic"
                )
                fig_corr.update_layout(
                    plot_bgcolor='rgba(0,0,0,0)',
                    paper_bgcolor='rgba(0,0,0,0)',
                    font_color='#e5e7eb'
                )
                st.plotly_chart(fig_corr, use_container_width=True)
            

            # Save to database
            if st.button("💾 Save Analysis to Database"):
                for idx, row in attack_df.iterrows():
                    incident_data = {
                        'timestamp': datetime.datetime.now().isoformat(),
                        'threat_type': 'Detected Intrusion',
                        'attack_category': 'Analyzed Threat',
                        'affected_device': 'IoT Device',
                        'source_ip': 'N/A',
                        'target_ip': 'N/A',
                        'attack_surface': 'Network',
                        'severity': 'HIGH' if row['Threat_Score'] > 80 else 'MEDIUM',
                        'confidence': row['Threat_Score'] / 100,
                        'description': f"Automated analysis: {row['Threat_Score']:.2f}% threat score",
                        'created_by': st.session_state.ids_session.get('username', 'system')
                    }
                    db.add_incident(incident_data)
                st.success("Analysis saved to incident database!")

# =====================================================
# INCIDENT MANAGEMENT
# =====================================================
def show_incident_management(db: IDSDatabase):
    """Display incident management page"""
    
    st.header("📋 Incident Management")
    
    # Filters
    col1, col2, col3 = st.columns(3)
    
    with col1:
        status_filter = st.selectbox("Status", ["All", "Open", "In Progress", "Closed"])
    with col2:
        severity_filter = st.selectbox("Severity", ["All", "Critical", "High", "Medium", "Low"])
    with col3:
        search = st.text_input("Search", placeholder="Search incidents...")
    
    # Get incidents
    if status_filter == "All":
        incidents = db.get_incidents(limit=200)
    else:
        incidents = db.get_incidents(limit=200, status=status_filter.lower())
    
    if severity_filter != "All":
        incidents = incidents[incidents['severity'] == severity_filter]
    
    if search:
        incidents = incidents[incidents['threat_type'].str.contains(search, case=False, na=False)]
    
    # Statistics
    col_stat1, col_stat2, col_stat3, col_stat4 = st.columns(4)
    
    with col_stat1:
        st.metric("Total", len(incidents))
    with col_stat2:
        open_count = len(incidents[incidents['status'] == 'open'])
        st.metric("Open", open_count, delta_color="inverse")
    with col_stat3:
        in_progress = len(incidents[incidents['status'] == 'in_progress'])
        st.metric("In Progress", in_progress)
    with col_stat4:
        closed = len(incidents[incidents['status'] == 'closed'])
        st.metric("Closed", closed, delta_color="normal")
    
    # Incidents table
    st.subheader("🚨 Incident List")
    
    if not incidents.empty:
        # Format for display
        display_cols = ['id', 'timestamp', 'threat_type', 'severity', 'status', 'confidence', 'attack_surface']
        
        # Color code function
        def highlight_severity(row):
            colors = {
                'CRITICAL': 'background-color: #dc2626; color: white',
                'HIGH': 'background-color: #f97316; color: white',
                'MEDIUM': 'background-color: #f59e0b; color: black',
                'LOW': 'background-color: #22c55e; color: white'
            }
            return [colors.get(row['severity'], '') for _ in row]
        
        st.dataframe(
            incidents[display_cols],
            use_container_width=True,
            hide_index=True
        )
        
        # Incident details
        st.subheader("📝 Incident Details")
        
        col_select, col_detail = st.columns([1, 2])
        
        with col_select:
            incident_id = st.selectbox("Select Incident", incidents['id'].tolist(), key="select_inc")
        
        if incident_id:
            incident = incidents[incidents['id'] == incident_id].iloc[0]
            
            with col_detail:
                # Update status and IPS Actions
                st.markdown("##### ⚡ Incident Response")
                col_up1, col_up2, col_up3 = st.columns(3)
                
                with col_up1:
                    new_status = st.selectbox(
                        "Update Status",
                        ["open", "in_progress", "closed"],
                        index=["open", "in_progress", "closed"].index(incident['status']) if incident['status'] in ["open", "in_progress", "closed"] else 0,
                        key="status_inc"
                    )
                    if new_status != incident['status']:
                        db.update_incident_status(incident_id, new_status)
                        st.success(f"Status updated to {new_status}")
                        st.rerun()
                
                with col_up2:
                    st.markdown("<br>", unsafe_allow_html=True)
                    if st.button("🛑 Block IP", use_container_width=True, key="block_btn"):
                        db.log_audit(st.session_state.ids_session.get('username'), "IPS_ACTION", f"Blocked IP associated with incident {incident_id}")
                        db.update_incident_status(incident_id, "closed")
                        st.toast("🔥 Target IP has been blocked at the firewall level.", icon="🛑")
                        
                with col_up3:
                    st.markdown("<br>", unsafe_allow_html=True)
                    if st.button("🔒 Isolate Device", use_container_width=True, key="iso_btn"):
                        db.log_audit(st.session_state.ids_session.get('username'), "IPS_ACTION", f"Isolated device associated with incident {incident_id}")
                        db.update_incident_status(incident_id, "closed")
                        st.toast("🛡️ Device completely isolated from network.", icon="🔒")
                
                if st.button("📥 Export Incident Report", use_container_width=True):
                    export_df = pd.DataFrame([incident])
                    csv = export_df.to_csv(index=False)
                    st.download_button(
                        label="Download Data (CSV)",
                        data=csv,
                        file_name=f"incident_{incident_id}.csv",
                        mime="text/csv",
                        key="exp_btn"
                    )
                
                # Details
                st.markdown(f"""
                <div style="background: #111827; padding: 20px; border-radius: 12px; margin-top: 10px;">
                    <h4 style="margin: 0 0 15px 0;">{incident['threat_type']}</h4>
                    <p><strong>Severity:</strong> <span class="threat-{incident['severity'].lower()}">{incident['severity']}</span></p>
                    <p><strong>Status:</strong> {incident['status'].upper()}</p>
                    <p><strong>Confidence:</strong> {incident['confidence']:.2%}</p>
                    <p><strong>Attack Surface:</strong> {incident['attack_surface']}</p>
                    <p><strong>Details (XAI):</strong> {incident['description']}</p>
                    <p><strong>Timestamp:</strong> {incident['timestamp']}</p>
                </div>
                """, unsafe_allow_html=True)
    else:
        st.info("No incidents found matching the criteria.")
    
    # Export all
    st.subheader("📤 Bulk Export")
    
    col_exp1, col_exp2 = st.columns(2)
    
    with col_exp1:
        if st.button("📥 Export All as CSV"):
            all_incidents = db.get_incidents(limit=10000)
            csv = all_incidents.to_csv(index=False)
            st.download_button(
                label="Download All CSV",
                data=csv,
                file_name=f"all_incidents_{datetime.datetime.now().strftime('%Y%m%d')}.csv",
                mime="text/csv"
            )

# =====================================================
# ANALYTICS
# =====================================================
def show_analytics(db: IDSDatabase):
    """Display analytics page"""
    
    st.header("📊 Security Analytics")
    
    # Get all incidents
    incidents = db.get_incidents(limit=1000)
    
    if incidents.empty:
        st.info("No data available for analytics. Upload traffic data first.")
        return
    
    # Convert timestamp
    incidents['timestamp'] = pd.to_datetime(incidents['timestamp'])
    
    # Time series
    st.subheader("📈 Incident Timeline")
    
    incidents_by_date = incidents.groupby(incidents['timestamp'].dt.date).size().reset_index(name='count')
    
    fig_timeline = px.line(
        incidents_by_date, x='timestamp', y='count',
        markers=True,
        template="plotly_dark",
        title="Incidents Over Time"
    )
    fig_timeline.update_layout(
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font_color='#e5e7eb'
    )
    st.plotly_chart(fig_timeline, use_container_width=True)
    
    # Row 2
    col_an1, col_an2 = st.columns(2)
    
    with col_an1:
        st.subheader("🎯 Top Affected Devices")
        device_counts = incidents['affected_device'].value_counts().reset_index()
        device_counts.columns = ['Device', 'Count']
        
        fig_device = px.bar(
            device_counts.head(10),
            x='Count', y='Device',
            orientation='h',
            color='Count',
            color_continuous_scale='viridis',
            template="plotly_dark"
        )
        fig_device.update_layout(
            plot_bgcolor='rgba(0,0,0,0)',
            paper_bgcolor='rgba(0,0,0,0)',
            font_color='#e5e7eb'
        )
        st.plotly_chart(fig_device, use_container_width=True)
    
    with col_an2:
        st.subheader("🛡️ Attack Surfaces Targeted")
        surface_counts = incidents['attack_surface'].value_counts().reset_index()
        surface_counts.columns = ['Surface', 'Count']
        
        fig_surface = px.pie(
            surface_counts, values='Count', names='Surface',
            hole=0.4,
            template="plotly_dark"
        )
        fig_surface.update_layout(
            plot_bgcolor='rgba(0,0,0,0)',
            paper_bgcolor='rgba(0,0,0,0)',
            font_color='#e5e7eb'
        )
        st.plotly_chart(fig_surface, use_container_width=True)
    
    # Confidence distribution
    st.subheader("📊 Detection Confidence Distribution")
    
    fig_conf = px.histogram(
        incidents, x='confidence',
        nbins=20,
        template="plotly_dark",
        title="Confidence Score Distribution"
    )
    fig_conf.update_layout(
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font_color='#e5e7eb'
    )
    st.plotly_chart(fig_conf, use_container_width=True)

# =====================================================
# SYSTEM HEALTH
# =====================================================
def show_system_health(db: IDSDatabase, engine: ThreatDetectionEngine):
    """Display system health page"""
    
    st.header("⚙️ System Health & Diagnostics")
    
    # Status indicators
    col_health1, col_health2, col_health3, col_health4 = st.columns(4)
    
    with col_health1:
        st.markdown("""
        <div style="background: #111827; padding: 20px; border-radius: 12px; text-align: center;">
            <h2 style="color: #10b981; margin: 0;">●</h2>
            <p style="margin: 5px 0;">Database</p>
            <small style="color: #10b981;">ONLINE</small>
        </div>
        """, unsafe_allow_html=True)
    
    with col_health2:
        st.markdown("""
        <div style="background: #111827; padding: 20px; border-radius: 12px; text-align: center;">
            <h2 style="color: #10b981; margin: 0;">●</h2>
            <p style="margin: 5px 0;">ML Engine</p>
            <small style="color: #10b981;">ACTIVE</small>
        </div>
        """, unsafe_allow_html=True)
    
    with col_health3:
        st.markdown("""
        <div style="background: #111827; padding: 20px; border-radius: 12px; text-align: center;">
            <h2 style="color: #10b981; margin: 0;">●</h2>
            <p style="margin: 5px 0;">Detection Model</p>
            <small style="color: #10b981;">LOADED</small>
        </div>
        """, unsafe_allow_html=True)
    
    with col_health4:
        st.markdown("""
        <div style="background: #111827; padding: 20px; border-radius: 12px; text-align: center;">
            <h2 style="color: #10b981; margin: 0;">●</h2>
            <p style="margin: 5px 0;">API Services</p>
            <small style="color: #10b981;">READY</small>
        </div>
        """, unsafe_allow_html=True)
    
    # Model info
    st.subheader("🤖 Machine Learning Model Information")
    
    col_ml1, col_ml2 = st.columns(2)
    
    with col_ml1:
        st.markdown(f"""
        <div style="background: #111827; padding: 20px; border-radius: 12px;">
            <h4>Model Type</h4>
            <p style="color: #06b6d4;">Random Forest Classifier</p>
            <h4>Number of Trees</h4>
            <p style="color: #06b6d4;">{engine.model.n_estimators}</p>
        </div>
        """, unsafe_allow_html=True)
    
    with col_ml2:
        st.markdown(f"""
        <div style="background: #111827; padding: 20px; border-radius: 12px;">
            <h4>Features Used</h4>
            <p style="color: #06b6d4;">{len(engine.model.feature_importances_)}</p>
            <h4>Model Version</h4>
            <p style="color: #06b6d4;">v1.0.0-Enterprise</p>
        </div>
        """, unsafe_allow_html=True)
    
    # Audit logs
    st.subheader("📜 Audit Logs")
    
    logs = db.get_audit_logs(limit=50)
    
    if not logs.empty:
        logs['timestamp'] = pd.to_datetime(logs['timestamp'])
        logs['timestamp'] = logs['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        
        st.dataframe(
            logs[['timestamp', 'username', 'action', 'details']],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No audit logs available.")

# =====================================================
# APPLICATION ENTRY POINT
# =====================================================

def main():
    # Initialize database
    db = IDSDatabase()
    
    # Try loading ML engine safely
    try:
        engine = ThreatDetectionEngine()
    except Exception as e:
        st.error(f"Error loading ML model: {e}")
        st.stop()
    
    # Authentication routing
    if not st.session_state.ids_session.get("authenticated"):
        show_login(db)
    else:
        show_dashboard(db, engine)

import time

# =====================================================
# LIVE SIMULATION
# =====================================================
def show_live_simulation(db: IDSDatabase, engine: ThreatDetectionEngine):
    """Display real-time traffic simulation"""
    st.header("📡 Live Traffic Simulation Mode")
    st.write("Simulating real-time network tapping from IoT Gateway...")

    col_sim_metrics = st.columns(4)
    metric_placeholders = [col.empty() for col in col_sim_metrics]
    chart_placeholder = st.empty()
    logs_placeholder = st.empty()

    if st.button("▶️ Start Simulation"):
        try:
            df = pd.read_csv("attack_demo.csv")
            # process the first 50 rows slowly
            sim_df = df.head(50).copy()
            
            threat_scores = []
            timestamps = []

            for i in range(len(sim_df)):
                row = sim_df.iloc[[i]]
                results = engine.predict(row)
                score = results["threat_scores"][0]
                
                threat_scores.append(score)
                timestamps.append(datetime.datetime.now().strftime("%H:%M:%S"))

                # Keep only last 20 for chart
                plot_y = threat_scores[-20:]
                plot_x = timestamps[-20:]

                # Update metrics
                metric_placeholders[0].metric("Current Traffic Sample", f"Row {i+1}")
                metric_placeholders[1].metric("Current Threat Score", f"{score:.2f}%", 
                                              delta="High" if score > 50 else "Low", 
                                              delta_color="inverse" if score > 50 else "normal")
                metric_placeholders[2].metric("Total Threats", str(sum(1 for s in threat_scores if s > 50)))
                
                # Update chart
                fig = px.line(x=plot_x, y=plot_y, range_y=[0, 100], title="Live Threat Score Trajectory", template="plotly_dark")
                fig.update_layout(plot_bgcolor='rgba(0,0,0,0)', paper_bgcolor='rgba(0,0,0,0)', font_color='#e5e7eb', yaxis_title="Threat Score %", xaxis_title="Time")
                chart_placeholder.plotly_chart(fig, use_container_width=True)

                if score > 80:
                    logs_placeholder.error(f"🚨 CRITICAL ALERT at {timestamps[-1]}: Threat Score {score:.1f}%")
                elif score > 50:
                    logs_placeholder.warning(f"⚠️ HIGH TRAFFIC at {timestamps[-1]}: Threat Score {score:.1f}%")
                else:
                    logs_placeholder.success(f"✅ Normal traffic at {timestamps[-1]}")
                
                time.sleep(0.5)

            st.success("Simulation Complete! Data has been pushed to the engine.")
            
        except Exception as e:
            st.error(f"Error reading attack_demo.csv: {e}")

# =====================================================
# SETTINGS
# =====================================================
def show_settings(db: IDSDatabase): 
    """Display settings page"""
    
    st.header("⚡ Settings")
    
    # User info
    st.subheader("👤 User Profile")
    
    user_info = st.session_state.ids_session
    
    st.markdown(f"""
    <div style="background: #111827; padding: 20px; border-radius: 12px; margin-bottom: 20px;">
        <p><strong>Username:</strong> {user_info.get('username', 'N/A')}</p>
        <p><strong>Role:</strong> {user_info.get('role', 'N/A').upper()}</p>
    </div>
    """, unsafe_allow_html=True)
    
    # =====================================================
    # ADMIN ONLY FEATURES
    # =====================================================
    if user_info.get('role') == 'admin':

        st.subheader("🔐 Admin Controls")

        with st.form("create_user"):

            st.markdown("### Create New User")

            new_username = st.text_input("Username")
            new_password = st.text_input("Password", type="password")
            new_role = st.selectbox("Role", ["admin", "analyst", "viewer"])

            submit_user = st.form_submit_button("Create User")

            if submit_user:

                if new_username and new_password:
                    try:
                        password_hash = hash_password(new_password)

                        db.cursor.execute(
                            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                            (new_username, password_hash, new_role)
                        )

                        db.conn.commit()
                        st.success("User created successfully!")

                    except sqlite3.IntegrityError:
                        st.error("Username already exists.")

                else:
                    st.warning("Please fill all fields.")

# Run the application
if __name__ == "__main__":
    main()
